using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using TAMIU_IRB_Tracking.Data;
using TAMIU_IRB_Tracking.Email;
using TAMIU_IRB_Tracking.Models;

namespace TAMIU_IRB_Tracking.Controllers
{
    // IRB Account Recovery: the "Forgot your password?" pages.
    //
    //   1. /PasswordReset/ForgotPassword   the user enters their TAMIU email
    //   2. an email with a one-time link (valid 30 minutes) is sent to that address
    //   3. /PasswordReset/ResetPassword?token=...   the user picks a new password
    //   4. /PasswordReset/Done   confirmation, with a button to the login page
    //
    // The pages are public ([AllowAnonymous]) because a user who forgot their password can't
    // sign in. The two POST actions share the login rate limit from Program.cs (10 per IP
    // address every 15 minutes), so the form can't be used to flood someone's inbox.
    // Every request and every reset is written to the audit log.
    [AllowAnonymous]
    public class PasswordResetController : Controller
    {
        private const int MinPasswordLength = 8;
        private const int MaxPasswordLength = 128;

        private readonly MongoUserService _users;
        private readonly PasswordResetService _resets;
        private readonly MongoAuditService _audit;
        private readonly IrbEmailSender _email;
        private readonly IWebHostEnvironment _environment;
        private readonly ILogger<PasswordResetController> _logger;

        public PasswordResetController(
            MongoUserService users,
            PasswordResetService resets,
            MongoAuditService audit,
            IrbEmailSender email,
            IWebHostEnvironment environment,
            ILogger<PasswordResetController> logger)
        {
            _users = users;
            _resets = resets;
            _audit = audit;
            _email = email;
            _environment = environment;
            _logger = logger;
        }

        // ---------- Step 1: ask for a link ----------

        [HttpGet]
        public IActionResult ForgotPassword()
        {
            NoStore();
            return View(new ForgotPasswordViewModel());
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        [EnableRateLimiting("login")]
        public async Task<IActionResult> ForgotPassword(string? email)
        {
            NoStore();
            email = email?.Trim();

            if (string.IsNullOrEmpty(email) || email.Length > 254 || !email.Contains('@'))
                return View(new ForgotPasswordViewModel { Email = email, Error = "Enter the TAMIU email address you use to sign in." });

            var model = new ForgotPasswordViewModel { Email = email, Submitted = true };

            try
            {
                var user = await _users.GetUserByEmailAsync(email);

                // Only active accounts get a link. Everyone sees the same message either way.
                if (user?.Id != null && user.IsActive)
                {
                    string token = await _resets.CreateAsync(user, HttpContext.Connection.RemoteIpAddress?.ToString());
                    string? link = BuildResetLink(token);
                    if (link == null)
                    {
                        _logger.LogError("Password reset link not sent: set Email:AppBaseUrl to the site's address (e.g. https://irb.tamiu.edu).");
                        await _audit.LogAsync(null, "PasswordResetRequested", details: "link not sent: Email:AppBaseUrl missing", targetUserId: user.Id);
                        return View(model);
                    }

                    string html = IrbEmailSender.BuildHtml(
                        "Reset your IRB Tracking password",
                        user.FullName,
                        new[]
                        {
                            "We received a request to reset the password for your TAMIU IRB Tracking account.",
                            $"The button below works once and expires in {(int)PasswordResetService.LinkLifetime.TotalMinutes} minutes.",
                            "If you didn't ask for this, you can ignore this email. Your password stays the same.",
                        },
                        "Choose a new password",
                        link);

                    bool sent = await _email.SendAsync(user.Email, "[TAMIU IRB] Reset your password", html);

                    // Demo mode: on a developer's computer with no email server set up, show the
                    // link on the page instead. This never happens on the real (Production) site.
                    if (!sent && _environment.IsDevelopment())
                        model.DevelopmentLink = link;

                    await _audit.LogAsync(null, "PasswordResetRequested", details: sent ? "link emailed" : "link not emailed", targetUserId: user.Id);
                }
                else
                {
                    await _audit.LogAsync(null, "PasswordResetRequested", details: $"no active account for {email}");
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Password reset request for {Email} failed", email);
                return View(new ForgotPasswordViewModel { Email = email, Error = "Something went wrong. Please try again in a few minutes." });
            }

            return View(model);
        }

        // ---------- Step 2: choose a new password ----------

        [HttpGet]
        public async Task<IActionResult> ResetPassword(string? token)
        {
            NoStore();

            var user = await _resets.FindUserForTokenAsync(token);
            if (user == null)
                return View(new ResetPasswordViewModel { LinkValid = false });

            return View(new ResetPasswordViewModel { Token = token!, AccountEmail = user.Email });
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        [EnableRateLimiting("login")]
        public async Task<IActionResult> ResetPassword(string? token, string? newPassword, string? confirmPassword)
        {
            NoStore();

            var user = await _resets.FindUserForTokenAsync(token);
            if (user == null)
                return View(new ResetPasswordViewModel { LinkValid = false });

            string? problem = CheckNewPassword(newPassword, confirmPassword, user.Email);
            if (problem != null)
                return View(new ResetPasswordViewModel { Token = token!, AccountEmail = user.Email, Error = problem });

            var updated = await _resets.ResetPasswordAsync(token, newPassword!);
            if (updated == null)
                return View(new ResetPasswordViewModel { LinkValid = false });

            await _audit.LogAsync(null, "PasswordReset", details: "password changed with an emailed link", targetUserId: updated.Id);
            _logger.LogInformation("Password reset completed for {Email}", updated.Email);

            // Tell the account owner, in case it wasn't them.
            string html = IrbEmailSender.BuildHtml(
                "Your password was changed",
                updated.FullName,
                new[]
                {
                    "The password for your TAMIU IRB Tracking account was just changed using a password reset link.",
                    "If this was you, there's nothing else to do.",
                    "If it wasn't you, contact the ORSP office right away.",
                });
            await _email.SendAsync(updated.Email, "[TAMIU IRB] Your password was changed", html);

            return RedirectToAction(nameof(Done));
        }

        // ---------- Step 3: confirmation ----------

        [HttpGet]
        public IActionResult Done()
        {
            return View();
        }

        private static string? CheckNewPassword(string? password, string? confirm, string email)
        {
            if (string.IsNullOrEmpty(password) || password.Length < MinPasswordLength)
                return $"Your new password must be at least {MinPasswordLength} characters long.";

            if (password.Length > MaxPasswordLength)
                return $"Your new password can't be longer than {MaxPasswordLength} characters.";

            if (!password.Any(char.IsLetter) || !password.Any(char.IsDigit))
                return "Use at least one letter and one number in your new password.";

            if (string.Equals(password, email, StringComparison.OrdinalIgnoreCase))
                return "Your password can't be the same as your email address.";

            if (password != confirm)
                return "The two passwords don't match.";

            return null;
        }

        // The emailed link must point at our own site. The request's Host header can be forged
        // (AllowedHosts is "*"), so building the link from it would let an attacker get a victim
        // a real reset email whose link leads to the attacker's site ("password reset poisoning").
        // Use the configured Email:AppBaseUrl; fall back to the request only on a developer's computer.
        private string? BuildResetLink(string token)
        {
            string path = Url.Action(nameof(ResetPassword), "PasswordReset", new { token })!;

            if (!string.IsNullOrWhiteSpace(_email.AppBaseUrl))
                return _email.AppBaseUrl + path;

            return _environment.IsDevelopment()
                ? Url.Action(nameof(ResetPassword), "PasswordReset", new { token }, Request.Scheme)
                : null;
        }

        // Pages with reset links must not be kept in the browser cache on shared computers.
        private void NoStore() => Response.Headers.CacheControl = "no-store";
    }
}
