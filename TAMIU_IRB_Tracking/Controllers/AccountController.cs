using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using System.Security.Claims;
using TAMIU_IRB_Tracking.Data;

namespace TAMIU_IRB_Tracking.Controllers
{
    public class AccountController : Controller
    {
        private readonly MongoUserService _userService;

        // TEMP DEV LOGIN BYPASS: remove these two fields, the constructor parameters,
        // DevBypassEnabled, the bypass block in Login, and "DevLoginBypass" in appsettings.Development.json.
        private readonly IWebHostEnvironment _env;
        private readonly IConfiguration _config;

        public AccountController(MongoUserService userService, IWebHostEnvironment env, IConfiguration config)
        {
            _userService = userService;
            _env = env;
            _config = config;
        }

        // TEMP DEV LOGIN BYPASS: only ever on when running locally in Development with the flag set.
        private bool DevBypassEnabled =>
            _env.IsDevelopment() && _config.GetValue<bool>("DevLoginBypass");

        [HttpGet]
        [AllowAnonymous]
        public IActionResult Login()
        {
            ViewData["DevBypass"] = DevBypassEnabled;
            return View();
        }

        [HttpPost]
        [AllowAnonymous]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Login(
            string email,
            string password,
            string? devRole)
        {
            // TEMP DEV LOGIN BYPASS: skips MongoDB and signs in as a fake user with the chosen role.
            if (DevBypassEnabled)
            {
                string role = devRole is "PI" or "CoPI" or "Reviewer" or "Admin" ? devRole : "PI";
                string devEmail = string.IsNullOrWhiteSpace(email) ? "dev@tamiu.edu" : email;

                var devClaims = new List<Claim>
                {
                    new Claim(ClaimTypes.NameIdentifier, $"dev-{role}"),
                    new Claim(ClaimTypes.Name, $"Dev Tester ({role})"),
                    new Claim(ClaimTypes.Email, devEmail),
                    new Claim(ClaimTypes.Role, role)
                };

                await HttpContext.SignInAsync(
                    CookieAuthenticationDefaults.AuthenticationScheme,
                    new ClaimsPrincipal(new ClaimsIdentity(devClaims, CookieAuthenticationDefaults.AuthenticationScheme)));

                return RedirectToAction("Index", "Dashboard");
            }

            var user = await _userService.GetUserByEmailAsync(email);

            if (user == null || !user.IsActive)
            {
                return Content("Invalid email or password.");
            }

            if (!_userService.VerifyPassword(user, password))
            {
                return Content("Invalid email or password.");
            }

            var claims = new List<Claim>
            {
                new Claim(
                    ClaimTypes.NameIdentifier,
                    user.Id ?? user.Email),

                new Claim(
                    ClaimTypes.Name,
                    $"{user.FirstName} {user.LastName}"),

                new Claim(
                    ClaimTypes.Email,
                    user.Email),

                new Claim(
                    ClaimTypes.Role,
                    user.Role)
            };

            var identity = new ClaimsIdentity(
                claims,
                CookieAuthenticationDefaults.AuthenticationScheme);

            var principal = new ClaimsPrincipal(identity);

            await HttpContext.SignInAsync(
                CookieAuthenticationDefaults.AuthenticationScheme,
                principal);

            return Content(
                $"Login successful! Welcome {user.FirstName}. Role: {user.Role}");
        }

        [HttpGet]
        public async Task<IActionResult> Logout()
        {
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