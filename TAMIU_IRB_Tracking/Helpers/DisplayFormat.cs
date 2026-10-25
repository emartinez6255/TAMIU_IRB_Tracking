namespace TAMIU_IRB_Tracking.Helpers
{
    // Formatting shared by the views. Dates are stored in UTC and shown in Laredo time.
    public static class DisplayFormat
    {
        private static readonly TimeZoneInfo Central = FindCentral();

        private static TimeZoneInfo FindCentral()
        {
            try { return TimeZoneInfo.FindSystemTimeZoneById("America/Chicago"); }
            catch (TimeZoneNotFoundException) { return TimeZoneInfo.Utc; }
        }

        public static DateTime ToCentral(DateTime utc) =>
            TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc, DateTimeKind.Utc), Central);

        public static string Date(DateTime utc) => ToCentral(utc).ToString("MMM d, yyyy");

        public static string DateAndTime(DateTime utc) => ToCentral(utc).ToString("MMM d, yyyy h:mm tt");

        public static string FileSize(long bytes) =>
            bytes >= 1024 * 1024 ? $"{bytes / (1024.0 * 1024):0.0} MB" : $"{Math.Max(1, bytes / 1024)} KB";

        public static string ReviewType(string? value) => value switch
        {
            "Exempt" => "Exempt",
            "Expedited" => "Expedited",
            "FullBoard" => "Full board",
            _ => "Not specified (ORSP will decide)"
        };

        public static string DocumentCategory(string category) => category switch
        {
            "ProtocolNarrative" => "Protocol narrative",
            "ConsentForm" => "Informed consent form",
            "Recruitment" => "Recruitment material",
            _ => "Other supporting document"
        };
    }
}
