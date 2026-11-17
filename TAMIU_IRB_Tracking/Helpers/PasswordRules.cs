namespace TAMIU_IRB_Tracking.Helpers
{
    // Password rules shared by Create Account and IRB Account Recovery (reset password).
    public static class PasswordRules
    {
        public const int MinLength = 8;
        public const int MaxLength = 128;

        // Text shown under password boxes.
        public const string Hint = "At least 8 characters, with at least one letter and one number.";

        // Returns a message for the user, or null if the password is acceptable.
        public static string? Check(string? password, string? confirm, string email)
        {
            if (string.IsNullOrEmpty(password) || password.Length < MinLength)
                return $"Your password must be at least {MinLength} characters long.";

            if (password.Length > MaxLength)
                return $"Your password can't be longer than {MaxLength} characters.";

            if (!password.Any(char.IsLetter) || !password.Any(char.IsDigit))
                return "Use at least one letter and one number in your password.";

            if (string.Equals(password, email, StringComparison.OrdinalIgnoreCase))
                return "Your password can't be the same as your email address.";

            if (password != confirm)
                return "The two passwords don't match.";

            return null;
        }
    }
}
