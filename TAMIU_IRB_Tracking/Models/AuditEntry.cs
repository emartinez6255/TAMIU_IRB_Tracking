using MongoDB.Bson;
using MongoDB.Bson.Serialization.Attributes;

namespace TAMIU_IRB_Tracking.Models
{
    // One line of the audit trail, stored in the MongoDB "auditLog" collection.
    // Records who did what to which proposal or account, and from which address.
    // IRB records must be traceable, so every admin/reviewer action and every
    // upload and download writes one of these.
    [BsonIgnoreExtraElements]
    public class AuditEntry
    {
        [BsonId]
        [BsonRepresentation(BsonType.ObjectId)]
        public string? Id { get; set; }

        public DateTime Date { get; set; }

        public string ActorUserId { get; set; } = string.Empty;
        public string ActorName { get; set; } = string.Empty;
        public string ActorRole { get; set; } = string.Empty;

        // One of the AuditActions constants.
        public string Action { get; set; } = string.Empty;

        public string? ProtocolId { get; set; }
        public string? ProtocolNumber { get; set; }
        public string? TargetUserId { get; set; }
        public string? Details { get; set; }
        public string? IpAddress { get; set; }
    }

    public static class AuditActions
    {
        public const string Login = "Login";
        public const string LoginFailed = "LoginFailed";
        public const string Logout = "Logout";
        public const string ProtocolSubmitted = "ProtocolSubmitted";
        public const string UploadRejected = "UploadRejected";
        public const string FileDownloaded = "FileDownloaded";
        public const string CoPIAdded = "CoPIAdded";
        public const string CoPIRemoved = "CoPIRemoved";
        public const string MonitorStarted = "MonitorStarted";
        public const string MonitorStopped = "MonitorStopped";
        public const string ReviewerAssigned = "ReviewerAssigned";
        public const string AssignmentAccepted = "AssignmentAccepted";
        public const string AssignmentDeclined = "AssignmentDeclined";
        public const string StatusChanged = "StatusChanged";
        public const string FeedbackAdded = "FeedbackAdded";
        public const string RevisionsRequested = "RevisionsRequested";
        public const string ProtocolResubmitted = "ProtocolResubmitted";
        public const string UserUpdated = "UserUpdated";
        public const string AccountCreated = "AccountCreated";
    }
}
