using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using System.Net.Mail;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using TAMIU_IRB_Tracking.Authorization;
using TAMIU_IRB_Tracking.Data;
using TAMIU_IRB_Tracking.Helpers;
using TAMIU_IRB_Tracking.Models;

namespace TAMIU_IRB_Tracking.Controllers
{
    public class AccountController : Controller
    {
        private readonly MongoUserService _userService;
        private readonly MongoAuditService _audit;
        private readonly MongoNotificationService _notifications;
        private readonly IConfiguration _config;
        private readonly ILogger<AccountController> _logger;

        public AccountController(MongoUserService userService, MongoAuditService audit,
            MongoNotificationService notifications, IConfiguration config, ILogger<AccountController> logger)
        {
            _userService = userService;
            _audit = audit;
            _notifications = notifications;
            _config = config;
            _logger = logger;
        }

        // returnUrl is set automatically when a signed-out user tries to open a protected page.
        [HttpGet]
        [AllowAnonymous]
        public IActionResult Login(string? returnUrl = null)
        {
            if (User.Identity?.IsAuthenticated == true)
            {
                return RedirectToAction("Index", "Dashboard");
            }

            ViewData["ReturnUrl"] = returnUrl;
            return View();
        }

        // Password guessing is stopped per account: after MongoUserService.MaxFailedLogins wrong
        // passwords in a row, that account is locked for LockoutDuration. Successful sign-ins are never
        // counted, and other people's accounts are never affected.
        [HttpPost]
        [AllowAnonymous]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Login(
            string email,
            string password,
            string? returnUrl = null)
        {
            var user = string.IsNullOrWhiteSpace(email)
                ? null
                : await _userService.GetUserByEmailAsync(email);

            // A locked account isn't even checked, so guessing can't continue while it's locked.
            if (user?.LockoutEndUtc is DateTime lockedUntil && lockedUntil > DateTime.UtcNow)
            {
                _logger.LogWarning("Login for locked account {Email} from {Ip}", email, HttpContext.Connection.RemoteIpAddress);
                await _audit.LogAsync(null, AuditActions.LoginFailed, details: $"{email?.Trim()} (account locked)");
                return LoginError(LockedMessage(lockedUntil), email, returnUrl);
            }

            // Same message for every failure so nobody can tell which emails have accounts.
            if (user == null || !user.IsActive || string.IsNullOrEmpty(password) || !_userService.VerifyPassword(user, password))
            {
                _logger.LogWarning("Failed login for {Email} from {Ip}", email, HttpContext.Connection.RemoteIpAddress);
                await _audit.LogAsync(null, AuditActions.LoginFailed, details: email?.Trim());

                // Only a real wrong password counts toward the lock.
                if (user?.Id != null && user.IsActive && !string.IsNullOrEmpty(password)
                    && await _userService.RecordFailedLoginAsync(user.Id) is DateTime newLock)
                {
                    _logger.LogWarning("Account {Email} locked after {Count} failed logins", user.Email, MongoUserService.MaxFailedLogins);
                    return LoginError(LockedMessage(newLock), email, returnUrl);
                }

                return LoginError("Invalid email or password.", email, returnUrl);
            }

            if (user.FailedLoginCount > 0 || user.LockoutEndUtc != null)
                await _userService.ClearFailedLoginsAsync(user.Id!);

            var principal = IrbClaims.CreatePrincipal(user);

            await HttpContext.SignInAsync(
                CookieAuthenticationDefaults.AuthenticationScheme,
                principal);

            await _audit.LogAsync(principal, AuditActions.Login);

            // Only follow local URLs, so a crafted link can't send users to another site after login.
            if (!string.IsNullOrEmpty(returnUrl) && Url.IsLocalUrl(returnUrl))
            {
                return LocalRedirect(returnUrl);
            }

            return RedirectToAction("Index", "Dashboard");
        }

        private IActionResult LoginError(string message, string? email, string? returnUrl)
        {
            ViewData["Error"] = message;
            ViewData["Email"] = email;
            ViewData["ReturnUrl"] = returnUrl;
            return View();
        }

        private static string LockedMessage(DateTime lockedUntil)
        {
            int minutes = Math.Max(1, (int)Math.Ceiling((lockedUntil - DateTime.UtcNow).TotalMinutes));
            return $"Too many wrong passwords for this account. Try again in {minutes} minute{(minutes == 1 ? "" : "s")}, " +
                   "or use \"Forgot your password?\" to reset it.";
        }

        [HttpGet]
        public async Task<IActionResult> Logout()
        {
            await _audit.LogAsync(User, AuditActions.Logout);

            await HttpContext.SignOutAsync(
                CookieAuthenticationDefaults.AuthenticationScheme);

            return RedirectToAction("Index", "Home");
        }

        // ---------- Create Account ----------
        // 1. The user enters their name, TAMIU email and a password.
        // 2. The account is saved as "Unverified" and they're signed in; their dashboard says
        //    "awaiting verification".
        // 3. Every ORSP admin is notified (in the app and by email).
        // 4. An admin verifies the account and chooses its role (AdminController.UpdateUser).
        // Nobody can choose their own role, so signing up never gives access by itself.

        private const int MaxNameLength = 50;

        [HttpGet]
        [AllowAnonymous]
        public IActionResult Register()
        {
            if (User.Identity?.IsAuthenticated == true)
                return RedirectToAction("Index", "Dashboard");

            return View(new RegisterViewModel { AllowedDomains = AllowedDomains() });
        }

        [HttpPost]
        [AllowAnonymous]
        [ValidateAntiForgeryToken]
        [EnableRateLimiting("register")]
        public async Task<IActionResult> Register(string? firstName, string? lastName, string? email,
            string? password, string? confirmPassword)
        {
            if (User.Identity?.IsAuthenticated == true)
                return RedirectToAction("Index", "Dashboard");

            var model = new RegisterViewModel
            {
                FirstName = firstName?.Trim(),
                LastName = lastName?.Trim(),
                Email = email?.Trim().ToLowerInvariant(),
                AllowedDomains = AllowedDomains()
            };

            string? problem = CheckNewAccount(model) ?? PasswordRules.Check(password, confirmPassword, model.Email!);
            if (problem == null && await _userService.GetUserByEmailAsync(model.Email!) != null)
                problem = "An account with this email already exists. Sign in, or use \"Forgot your password?\" on the login page.";

            if (problem != null)
            {
                model.Error = problem;
                return View(model);
            }

            var user = new MongoUser
            {
                FirstName = model.FirstName!,
                LastName = model.LastName!,
                Email = model.Email!,
                Role = IrbRoles.Unverified,
                IsActive = true,
                CreatedDate = DateTime.UtcNow
            };
            // The database refuses a second account with the same email, even if two sign-ups
            // arrive at the same instant and both passed the check above.
            if (!await _userService.CreateUserAsync(user, password!))
            {
                model.Error = "An account with this email already exists. Sign in, or use \"Forgot your password?\" on the login page.";
                return View(model);
            }
            _logger.LogInformation("New account created for {Email}", user.Email);

            var principal = IrbClaims.CreatePrincipal(user);
            await _audit.LogAsync(principal, AuditActions.AccountCreated, details: user.Email, targetUserId: user.Id);

            var admins = (await _userService.GetAllAsync())
                .Where(u => u.IsActive && IrbRoles.Normalize(u.Role) == IrbRoles.Admin && u.Id != null)
                .Select(u => u.Id!)
                .ToList();
            if (admins.Count > 0)
            {
                await _notifications.NotifyAsync(admins, "New account awaiting verification",
                    $"{user.FullName} ({user.Email}) created an account. Verify it and choose a role on the Accounts page.");
            }

            await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal);
            return RedirectToAction("Index", "Dashboard");
        }

        private IReadOnlyList<string> AllowedDomains() =>
            (_config.GetSection("Accounts:AllowedEmailDomains").Get<string[]>() ?? Array.Empty<string>())
                .Select(d => d.Trim().TrimStart('@').ToLowerInvariant())
                .Where(d => d.Length > 0)
                .ToList();

        // Returns a message for the user, or null if the name and email are acceptable.
        private static string? CheckNewAccount(RegisterViewModel m)
        {
            if (string.IsNullOrEmpty(m.FirstName) || string.IsNullOrEmpty(m.LastName))
                return "Enter your first and last name.";

            if (m.FirstName.Length > MaxNameLength || m.LastName.Length > MaxNameLength)
                return $"Names can be at most {MaxNameLength} characters.";

            if (string.IsNullOrEmpty(m.Email) || m.Email.Length > 254
                || !MailAddress.TryCreate(m.Email, out var address) || address.Address != m.Email)
                return "Enter a valid email address.";

            // An empty list allows any domain; otherwise the domain or one of its subdomains.
            string domain = address.Host;
            if (m.AllowedDomains.Count > 0
                && !m.AllowedDomains.Any(d => domain == d || domain.EndsWith("." + d, StringComparison.Ordinal)))
                return $"Use your TAMIU email address (ending in {string.Join(" or ", m.AllowedDomains.Select(d => "@" + d))}).";

            return null;
        }

        [HttpGet]
        [AllowAnonymous]
        public IActionResult AccessDenied()
        {
            return View();
        }
    }
}
