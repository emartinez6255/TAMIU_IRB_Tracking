namespace TAMIU_IRB_Tracking.Models
{
    // Data for the ORSP Admin dashboard (Views/Dashboard/_AdminDashboard.cshtml).
    public class AdminDashboardViewModel
    {
        // Proposals this admin added with "Monitor Proposal", most recently updated first.
        public List<MongoProtocol> Monitored { get; init; } = new();

        // Active accounts whose role isn't recognized yet (Create Account step 4: admin verifies them).
        public List<MongoUser> PendingUsers { get; init; } = new();

        public List<MongoNotification> Notifications { get; init; } = new();

        // True when the database couldn't be reached; the page shows a message instead of empty lists.
        public bool LoadFailed { get; init; }

        public int NeedReviewer => Monitored.Count(p => !p.IsDecided && !p.ActiveReviewers().Any());

        public int ReadyForDecision => Monitored.Count(p => p.CurrentStatus == ProtocolStatuses.ReviewCompleted);
    }

    // Data for the IRB Reviewer dashboard (Views/Dashboard/_ReviewerDashboard.cshtml).
    public class ReviewerDashboardViewModel
    {
        public string CurrentUserId { get; init; } = string.Empty;

        // Every protocol this reviewer has been assigned to (pending, accepted or declined).
        public List<MongoProtocol> Assigned { get; init; } = new();

        public List<MongoNotification> Notifications { get; init; } = new();
        public bool LoadFailed { get; init; }

        // Assignments waiting for an Accept/Decline answer.
        public IEnumerable<MongoProtocol> Pending =>
            Assigned.Where(p => p.ReviewerEntry(CurrentUserId)?.Status == ReviewerAssignmentStatuses.Pending);

        // Assignments the reviewer accepted: these are the proposals they can open and review.
        public IEnumerable<MongoProtocol> Accepted =>
            Assigned.Where(p => p.HasAcceptedReviewer(CurrentUserId));

        public int UnderReview => Accepted.Count(p => p.CurrentStatus == ProtocolStatuses.UnderReview);
        public int ReviewCompleted => Accepted.Count(p => p.CurrentStatus == ProtocolStatuses.ReviewCompleted);
    }

    // Data for the admin's Accounts page (Views/Admin/Users.cshtml).
    public class AdminUsersViewModel
    {
        public List<MongoUser> Users { get; init; } = new();
        public string CurrentUserId { get; init; } = string.Empty;

        public IEnumerable<MongoUser> PendingVerification =>
            Users.Where(u => u.IsActive && Authorization.IrbRoles.Normalize(u.Role) == null);

        public IEnumerable<MongoUser> Verified =>
            Users.Where(u => !(u.IsActive && Authorization.IrbRoles.Normalize(u.Role) == null));
    }
}
