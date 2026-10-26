namespace TAMIU_IRB_Tracking.Models
{
    // The filters on the admin Search page. Property names match the query string
    // (?q=...&status=...&reviewType=...&from=...&to=...&monitoredOnly=true).
    public class ProtocolSearch
    {
        public string? Q { get; set; }
        public string? Status { get; set; }
        public string? ReviewType { get; set; }
        public DateTime? From { get; set; }
        public DateTime? To { get; set; }
        public bool MonitoredOnly { get; set; }

        public bool IsEmpty =>
            string.IsNullOrWhiteSpace(Q) && string.IsNullOrEmpty(Status) && string.IsNullOrEmpty(ReviewType)
            && From == null && To == null && !MonitoredOnly;
    }

    // Data for Views/Search/Index.cshtml.
    public class SearchViewModel
    {
        public ProtocolSearch Search { get; init; } = new();
        public List<MongoProtocol> Results { get; init; } = new();
        public string CurrentUserId { get; init; } = string.Empty;
        public bool LoadFailed { get; init; }
    }
}
