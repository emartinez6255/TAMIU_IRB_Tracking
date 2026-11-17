namespace TAMIU_IRB_Tracking.Models
{
    // Data for the PI dashboard (Views/Dashboard/_PiDashboard.cshtml).
    public class PiDashboardViewModel
    {
        public List<MongoProtocol> Protocols { get; init; } = new();
        public string CurrentUserId { get; init; } = string.Empty;

        public List<MongoNotification> Notifications { get; init; } = new();

        // True when the database couldn't be reached; the page shows a message instead of empty lists.
        public bool LoadFailed { get; init; }

        public int Total => Protocols.Count;

        public int AwaitingReview => Protocols.Count(p => p.CurrentStatus == ProtocolStatuses.Submitted);

        public int InReview => Protocols.Count(p => p.CurrentStatus is
            ProtocolStatuses.ReviewerAssigned or ProtocolStatuses.UnderReview or ProtocolStatuses.ReviewCompleted);

        public int NeedsRevisions => Protocols.Count(p => p.CurrentStatus == ProtocolStatuses.RevisionsRequested);

        public int Accepted => Protocols.Count(p => p.CurrentStatus == ProtocolStatuses.Accepted);

        // The 5 most recently submitted proposals (Protocols is already newest first).
        public IEnumerable<MongoProtocol> Recent => Protocols.Take(5);

        // The latest status changes across all of the user's proposals.
        public IEnumerable<(MongoProtocol Protocol, ProtocolStatusChange Change)> RecentActivity =>
            Protocols
                .SelectMany(p => p.StatusHistory.Select(h => (Protocol: p, Change: h)))
                .OrderByDescending(x => x.Change.ChangedDate)
                .Take(5);
    }
}
