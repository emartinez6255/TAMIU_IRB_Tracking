using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using TAMIU_IRB_Tracking.Authorization;
using TAMIU_IRB_Tracking.Data;
using TAMIU_IRB_Tracking.Models;

namespace TAMIU_IRB_Tracking.Controllers
{
    public class AccountController : Controller
    {
        private readonly MongoUserService _userService;
        private readonly MongoAuditService _audit;
        private readonly ILogger<AccountController> _logger;

        public AccountController(MongoUserService userService, MongoAuditService audit, ILogger<AccountController> logger)
        {
            _userService = userService;
            _audit = audit;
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

        // At most 10 attempts per IP address every 15 minutes (the "login" policy in Program.cs),
        // which makes password guessing impractical.
        [HttpPost]
        [AllowAnonymous]
        [ValidateAntiForgeryToken]
        [EnableRateLimiting("login")]
        public async Task<IActionResult> Login(
            string email,
            string password,
            string? returnUrl = null)
        {
            var user = string.IsNullOrWhiteSpace(email)
                ? null
                : await _userService.GetUserByEmailAsync(email);

            // Same message for every failure so nobody can tell which emails have accounts.
            if (user == null || !user.IsActive || string.IsNullOrEmpty(password) || !_userService.VerifyPassword(user, password))
            {
                _logger.LogWarning("Failed login for {Email} from {Ip}", email, HttpContext.Connection.RemoteIpAddress);
                await _audit.LogAsync(null, AuditActions.LoginFailed, details: email?.Trim());

                ViewData["Error"] = "Invalid email or password.";
                ViewData["Email"] = email;
                ViewData["ReturnUrl"] = returnUrl;
                return View();
            }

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

        [HttpGet]
        public async Task<IActionResult> Logout()
        {
            await _audit.LogAsync(User, AuditActions.Logout);

            await HttpContext.SignOutAsync(
                CookieAuthenticationDefaults.AuthenticationScheme);

            return RedirectToAction("Index", "Home");
        }

        [HttpGet]
        [AllowAnonymous]
        public IActionResult AccessDenied()
        {
            return View();
        }
    }
}
