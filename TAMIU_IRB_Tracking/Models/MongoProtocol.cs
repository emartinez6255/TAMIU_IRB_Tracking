using MongoDB.Bson;
using MongoDB.Bson.Serialization.Attributes;

namespace TAMIU_IRB_Tracking.Models
{
    // One IRB proposal, stored in the MongoDB "protocols" collection.
    // The uploaded files themselves are stored in GridFS (collections protocolFiles.files
    // and protocolFiles.chunks). Each file is listed in Documents so we know which
    // protocol it belongs to.
    //
    // Older documents in Atlas may not have the Reviewers / MonitoredByUserIds / Feedback
    // fields yet. They load as empty lists, so nothing needs to be migrated.
    [BsonIgnoreExtraElements]
    public class MongoProtocol
    {
        [BsonId]
        [BsonRepresentation(BsonType.ObjectId)]
        public string? Id { get; set; }

        // The SubmissionKey of the form that created it (unique), so a repeated form isn't saved twice.
        [BsonIgnoreIfNull]
        public string? SubmissionKey { get; set; }

        // Human-friendly number, e.g. "2026-001".
        public string ProtocolNumber { get; set; } = string.Empty;

        public string Title { get; set; } = string.Empty;
        public string Description { get; set; } = string.Empty;
        public string Department { get; set; } = string.Empty;
        public string? ReviewType { get; set; }

        [BsonDateTimeOptions(DateOnly = true)]
        public DateTime? StartDate { get; set; }

        [BsonDateTimeOptions(DateOnly = true)]
        public DateTime? EndDate { get; set; }

        public int? ParticipantCount { get; set; }
        public string? Population { get; set; }
        public List<string> VulnerableGroups { get; set; } = new();

        // The PI who submitted it (values come from the login cookie).
        public string PIUserId { get; set; } = string.Empty;
        public string PIName { get; set; } = string.Empty;
        public string PIEmail { get; set; } = string.Empty;

        // Users added later as Co-PIs. They can see the protocol and its files.
        public List<string> CoPIUserIds { get; set; } = new();

        public string CurrentStatus { get; set; } = ProtocolStatuses.Submitted;
        public DateTime SubmissionDate { get; set; }
        public DateTime LastUpdated { get; set; }

        public List<ProtocolFileRef> Documents { get; set; } = new();
        public List<ProtocolStatusChange> StatusHistory { get; set; } = new();

        // IRB Reviewers an ORSP Admin has assigned (Assign Reviewer use case). Each one accepts
        // or declines the assignment; only reviewers who accepted can open the protocol and its files.
        public List<ProtocolReviewer> Reviewers { get; set; } = new();

        // ORSP Admins who clicked "Monitor Proposal". The admin actions in the pop-up
        // (assign reviewer, accept/deny, feedback, remove Co-PI) require monitoring first.
        public List<string> MonitoredByUserIds { get; set; } = new();

        // Feedback written by ORSP Admins. Shown to the PI and Co-PIs only.
        public List<ProtocolFeedback> Feedback { get; set; } = new();

        // Revise and resubmit: one entry per time ORSP asked for changes, oldest first.
        // The original submission is round 1, so the first revision is round 2.
        public List<ProtocolRevision> Revisions { get; set; } = new();

        // ----- Access helpers (not stored) -----

        [BsonIgnore]
        public bool IsDecided => CurrentStatus is ProtocolStatuses.Accepted or ProtocolStatuses.Denied;

        // The comment the PI and Co-PIs may see for a status change. Reviewer notes are confidential.
        // Older entries (saved before ReviewerNote existed) kept the reviewer's words in Comments,
        // so a status change a reviewer made is shown with a neutral line instead.
        public string? CommentForResearchers(ProtocolStatusChange change)
        {
            if (change.ReviewerNote != null || !ProtocolStatuses.ReviewerCanSet.Contains(change.Status))
                return change.Comments;

            bool byReviewer = Reviewers.Any(r => r.ReviewerUserId == change.ChangedByUserId);
            if (!byReviewer || change.Comments == $"{change.ChangedByName} accepted the review assignment.")
                return change.Comments;

            return $"Status set to \"{change.Status}\" by the assigned reviewer.";
        }

        // The revision request still waiting for the PI to resubmit, or null.
        public ProtocolRevision? OpenRevision() =>
            Revisions.LastOrDefault(r => r.SubmittedDate == null);

        // Round of the newest files: 1 for the original submission, +1 per resubmission.
        public int CurrentRound() =>
            1 + Revisions.Count(r => r.SubmittedDate != null);

        public bool IsOwnedBy(string userId) =>
            !string.IsNullOrEmpty(userId) && (PIUserId == userId || CoPIUserIds.Contains(userId));

        public bool IsMonitoredBy(string userId) =>
            !string.IsNullOrEmpty(userId) && MonitoredByUserIds.Contains(userId);

        // The latest assignment for this reviewer (a reviewer who declined can be assigned again later).
        public ProtocolReviewer? ReviewerEntry(string userId) =>
            Reviewers.Where(r => r.ReviewerUserId == userId)
                     .OrderByDescending(r => r.AssignedDate)
                     .FirstOrDefault();

        public bool HasAcceptedReviewer(string userId) =>
            ReviewerEntry(userId)?.Status == ReviewerAssignmentStatuses.Accepted;

        // Reviewers who are assigned and haven't declined.
        public IEnumerable<ProtocolReviewer> ActiveReviewers() =>
            Reviewers.Where(r => r.Status != ReviewerAssignmentStatuses.Declined);

        // Everyone who should be told when something changes: PI, Co-PIs, reviewers who
        // accepted, and the admins monitoring the proposal.
        public IEnumerable<string> UserIdsWithAccess() =>
            new[] { PIUserId }
                .Concat(CoPIUserIds)
                .Concat(Reviewers.Where(r => r.Status == ReviewerAssignmentStatuses.Accepted).Select(r => r.ReviewerUserId))
                .Concat(MonitoredByUserIds)
                .Where(id => !string.IsNullOrEmpty(id))
                .Distinct();
    }

    // Points to one file stored in GridFS.
    [BsonIgnoreExtraElements]
    public class ProtocolFileRef
    {
        [BsonRepresentation(BsonType.ObjectId)]
        public string FileId { get; set; } = string.Empty;

        public string FileName { get; set; } = string.Empty;

        // ProtocolNarrative, ConsentForm, Recruitment or Other.
        public string Category { get; set; } = string.Empty;

        public string ContentType { get; set; } = string.Empty;
        public long Length { get; set; }

        // SHA-256 of the file contents, so a download can be checked against what was uploaded.
        public string? Sha256 { get; set; }

        public string UploadedByUserId { get; set; } = string.Empty;
        public string UploadedByName { get; set; } = string.Empty;
        public DateTime UploadDate { get; set; }

        // 1 = original submission, 2+ = uploaded with a resubmission. Older files without
        // this field load as 1.
        public int Round { get; set; } = 1;
    }

    // ORSP asked for changes (RequestedXxx), and the PI's answer (SubmittedXxx, empty until resubmitted).
    [BsonIgnoreExtraElements]
    public class ProtocolRevision
    {
        public int Round { get; set; }

        public string RequestedByUserId { get; set; } = string.Empty;
        public string RequestedByName { get; set; } = string.Empty;
        public DateTime RequestedDate { get; set; }
        public string RequestText { get; set; } = string.Empty;

        public DateTime? SubmittedDate { get; set; }
        public string? SubmittedByName { get; set; }
        public string? ResponseText { get; set; }
    }

    [BsonIgnoreExtraElements]
    public class ProtocolStatusChange
    {
        public string Status { get; set; } = string.Empty;
        public string ChangedByUserId { get; set; } = string.Empty;
        public string ChangedByName { get; set; } = string.Empty;
        public DateTime ChangedDate { get; set; }

        // Shown to everyone with access, including the PI and Co-PIs.
        public string? Comments { get; set; }

        // The reviewer's own note. Confidential: only ORSP admins and reviewers see it, never the PI or Co-PIs.
        public string? ReviewerNote { get; set; }
    }

    // One review assignment (Assign Reviewer / Accept-Deny Review Assignment use cases).
    [BsonIgnoreExtraElements]
    public class ProtocolReviewer
    {
        public string ReviewerUserId { get; set; } = string.Empty;
        public string ReviewerName { get; set; } = string.Empty;
        public string ReviewerEmail { get; set; } = string.Empty;

        // Pending, Accepted or Declined (see ReviewerAssignmentStatuses).
        public string Status { get; set; } = ReviewerAssignmentStatuses.Pending;

        public string AssignedByUserId { get; set; } = string.Empty;
        public string AssignedByName { get; set; } = string.Empty;
        public DateTime AssignedDate { get; set; }
        public DateTime? RespondedDate { get; set; }
    }

    // One piece of feedback from the ORSP office (Provide Feedback use case).
    [BsonIgnoreExtraElements]
    public class ProtocolFeedback
    {
        [BsonRepresentation(BsonType.ObjectId)]
        public string Id { get; set; } = ObjectId.GenerateNewId().ToString();

        public string AuthorUserId { get; set; } = string.Empty;
        public string AuthorName { get; set; } = string.Empty;
        public string Text { get; set; } = string.Empty;
        public DateTime CreatedDate { get; set; }
    }

    public static class ReviewerAssignmentStatuses
    {
        public const string Pending = "Pending";
        public const string Accepted = "Accepted";
        public const string Declined = "Declined";
    }

    public static class ProtocolStatuses
    {
        public const string Submitted = "Submitted";
        public const string ReviewerAssigned = "Reviewer assigned";
        public const string UnderReview = "Under review";
        public const string ReviewCompleted = "Review completed";
        public const string RevisionsRequested = "Revisions requested";
        public const string Accepted = "Accepted";
        public const string Denied = "Denied";

        public static readonly string[] All =
        {
            Submitted, ReviewerAssigned, UnderReview, ReviewCompleted, RevisionsRequested, Accepted, Denied
        };

        // ORSP can ask for revisions at any point before a final decision, except while
        // a request is already waiting for the PI.
        public static readonly string[] CanRequestRevisionsFrom = { Submitted, ReviewerAssigned, UnderReview, ReviewCompleted };

        // Statuses an IRB Reviewer may set (Review Proposal use case). Accepted/Denied is the admin's decision.
        public static readonly string[] ReviewerCanSet = { UnderReview, ReviewCompleted };

        // Statuses an ORSP Admin may set (Accept/Deny use case).
        public static readonly string[] AdminCanSet = { Accepted, Denied };

        // CSS class used by the status badges in site.css.
        public static string CssClass(string status) => status switch
        {
            Submitted => "status-submitted",
            ReviewerAssigned => "status-assigned",
            UnderReview => "status-under-review",
            ReviewCompleted => "status-review-completed",
            RevisionsRequested => "status-revisions",
            Accepted => "status-accepted",
            Denied => "status-denied",
            _ => "status-draft"
        };
    }
}
