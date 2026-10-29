namespace TAMIU_IRB_Tracking.Models
{
    // Data for Views/PasswordReset/ForgotPassword.cshtml (IRB Account Recovery).
    public class ForgotPasswordViewModel
    {
        public string? Email { get; set; }

        // True after the form was sent. The page then shows the same message whether or not
        // the email has an account, so the form can't be used to find out who has one.
        public bool Submitted { get; set; }

        public string? Error { get; set; }

        // Development only, when no email server is configured: the reset link is shown on the
        // page so the feature can still be demonstrated. Never set in Production.
        public string? DevelopmentLink { get; set; }
    }

    // Data for Views/PasswordReset/ResetPassword.cshtml.
    public class ResetPasswordViewModel
    {
        public string Token { get; set; } = string.Empty;

        // Shown so the user can see which account they're changing. Not posted back.
        public string? AccountEmail { get; set; }

        public string? Error { get; set; }

        // False when the link is unknown, expired or already used: the page offers a new link instead.
        public bool LinkValid { get; set; } = true;
    }
}
