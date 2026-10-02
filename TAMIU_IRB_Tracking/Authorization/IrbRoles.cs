using System.Security.Claims;

namespace TAMIU_IRB_Tracking.Authorization
{
    // Role names and authorization policies used across the app.
    // Use the policy names with [Authorize(Policy = IrbRoles.AdminPolicy)] on controllers/actions.
    public static class IrbRoles
    {
        public const string PI = "PI";
        public const string CoPI = "CoPI";
        public const string Reviewer = "Reviewer";
        public const string Admin = "Admin";

        public const string AdminPolicy = "AdminOnly";
        public const string ReviewerPolicy = "ReviewerOnly";
        public const string PIPolicy = "PIOnly";
        public const string ResearcherPolicy = "PIOrCoPI";

        // Maps whatever is stored in the users collection to one of: PI, CoPI, Reviewer, Admin.
        // Returns null for unknown roles so they get no access.
        // TODO: replace with exact role names once they're finalized in MongoDB.
        public static string? Normalize(string? role)
        {
            if (string.IsNullOrWhiteSpace(role)) return null;

            string r = role.Replace("-", "").Replace(" ", "").ToLowerInvariant();

            if (r.Contains("admin") || r.Contains("orsp") || r.Contains("osrp")) return Admin;
            if (r.Contains("reviewer")) return Reviewer;
            if (r.Contains("copi")) return CoPI;
            if (r == "pi" || r.Contains("principal")) return PI;
            return null;
        }

        public static string? GetRole(ClaimsPrincipal user) =>
            Normalize(user.FindFirstValue(ClaimTypes.Role));

        public static bool IsInAnyRole(ClaimsPrincipal user, params string[] roles)
        {
            string? role = GetRole(user);
            return role != null && roles.Contains(role);
        }
    }
}
