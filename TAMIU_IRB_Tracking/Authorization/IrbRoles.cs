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

        // Stored in the users collection for an account no admin has verified yet.
        // Normalize() returns null for it, so the user only sees "awaiting verification".
        public const string Unverified = "Unverified";

        // The values an ORSP Admin can pick on the Accounts page. They're stored as-is in the
        // users collection; Normalize() maps them (and older spellings) to the four roles above.
        public static readonly (string Value, string Label)[] AssignableRoles =
        {
            ("PI", "Principal Investigator (PI)"),
            ("Co-PI", "Co-PI"),
            ("IRB Reviewer", "IRB Reviewer"),
            ("ORSP Admin", "ORSP Admin"),
        };

        // Maps whatever is stored in the users collection to one of: PI, CoPI, Reviewer, Admin.
        // Returns null for unknown roles so they get no access.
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

        // Text shown for a role, e.g. in the Accounts table.
        public static string Label(string? storedRole) => Normalize(storedRole) switch
        {
            PI => "PI",
            CoPI => "Co-PI",
            Reviewer => "IRB Reviewer",
            Admin => "ORSP Admin",
            _ => "Not verified"
        };

        public static string? GetRole(ClaimsPrincipal user) =>
            Normalize(user.FindFirstValue(ClaimTypes.Role));

        public static bool IsInAnyRole(ClaimsPrincipal user, params string[] roles)
        {
            string? role = GetRole(user);
            return role != null && roles.Contains(role);
        }
    }
}
