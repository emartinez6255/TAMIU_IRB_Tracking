using MongoDB.Bson;
using MongoDB.Bson.Serialization.Attributes;

namespace TAMIU_IRB_Tracking.Models
{
    // One IRB proposal, stored in the MongoDB "protocols" collection.
    // The uploaded files themselves are stored in GridFS (collections protocolFiles.files
    // and protocolFiles.chunks). Each file is listed in Documents so we know which
    // protocol it belongs to.
    public class MongoProtocol
    {
        [BsonId]
        [BsonRepresentation(BsonType.ObjectId)]
        public string? Id { get; set; }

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
    }

    // Points to one file stored in GridFS.
    public class ProtocolFileRef
    {
        [BsonRepresentation(BsonType.ObjectId)]
        public string FileId { get; set; } = string.Empty;

        public string FileName { get; set; } = string.Empty;

        // ProtocolNarrative, ConsentForm, Recruitment or Other.
        public string Category { get; set; } = string.Empty;

        public string ContentType { get; set; } = string.Empty;
        public long Length { get; set; }
        public string UploadedByUserId { get; set; } = string.Empty;
        public string UploadedByName { get; set; } = string.Empty;
        public DateTime UploadDate { get; set; }
    }

    public class ProtocolStatusChange
    {
        public string Status { get; set; } = string.Empty;
        public string ChangedByUserId { get; set; } = string.Empty;
        public string ChangedByName { get; set; } = string.Empty;
        public DateTime ChangedDate { get; set; }
        public string? Comments { get; set; }
    }

    public static class ProtocolStatuses
    {
        public const string Submitted = "Submitted";
        public const string ReviewerAssigned = "Reviewer assigned";
        public const string UnderReview = "Under review";
        public const string ReviewCompleted = "Review completed";
        public const string Accepted = "Accepted";
        public const string Denied = "Denied";

        // CSS class used by the status badges in site.css.
        public static string CssClass(string status) => status switch
        {
            Submitted => "status-submitted",
            ReviewerAssigned => "status-assigned",
            UnderReview => "status-under-review",
            ReviewCompleted => "status-review-completed",
            Accepted => "status-accepted",
            Denied => "status-denied",
            _ => "status-draft"
        };
    }
}
