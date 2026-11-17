namespace TAMIU_IRB_Tracking.Models
{
    // Data for Views/Account/Register.cshtml (Create Account use case).
    // Passwords are never sent back to the page.
    public class RegisterViewModel
    {
        public string? FirstName { get; set; }
        public string? LastName { get; set; }
        public string? Email { get; set; }
        public string? Error { get; set; }

        // e.g. "tamiu.edu", shown in the email hint.
        public IReadOnlyList<string> AllowedDomains { get; set; } = Array.Empty<string>();
    }
}
