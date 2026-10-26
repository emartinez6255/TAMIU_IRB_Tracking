using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.Cookies;
using TAMIU_IRB_Tracking.Models;

namespace TAMIU_IRB_Tracking.Authorization
{
    // Builds the login cookie's identity from a users-collection document.
    // Used at login and again by the cookie re-check in Program.cs, so both always agree.
    public static class IrbClaims
    {
        public static ClaimsPrincipal CreatePrincipal(MongoUser user)
        {
            var claims = new List<Claim>
            {
                new Claim(ClaimTypes.NameIdentifier, user.Id ?? user.Email),
                new Claim(ClaimTypes.Name, $"{user.FirstName} {user.LastName}".Trim()),
                new Claim(ClaimTypes.Email, user.Email),
                new Claim(ClaimTypes.Role, user.Role ?? string.Empty)
            };

            var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
            return new ClaimsPrincipal(identity);
        }

        public static string UserId(ClaimsPrincipal user) => user.FindFirstValue(ClaimTypes.NameIdentifier) ?? string.Empty;
        public static string UserName(ClaimsPrincipal user) => user.FindFirstValue(ClaimTypes.Name) ?? string.Empty;
        public static string UserEmail(ClaimsPrincipal user) => user.FindFirstValue(ClaimTypes.Email) ?? string.Empty;
    }
}
