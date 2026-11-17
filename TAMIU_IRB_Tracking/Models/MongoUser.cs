using MongoDB.Bson;
using MongoDB.Bson.Serialization.Attributes;

namespace TAMIU_IRB_Tracking.Models
{
    // Fields this class doesn't know (e.g. ones a newer version of the app added to the shared
    // database) are ignored. Without this, one such field makes the whole account unreadable:
    // that user can't sign in and every page that lists accounts fails.
    [BsonIgnoreExtraElements]
    public class MongoUser
    {
        [BsonId]
        [BsonRepresentation(BsonType.ObjectId)]
        public string? Id { get; set; }

        public string FirstName { get; set; } = string.Empty;

        public string LastName { get; set; } = string.Empty;

        public string Email { get; set; } = string.Empty;

        public string PasswordHash { get; set; } = string.Empty;

        public string Role { get; set; } = string.Empty;

        public DateTime CreatedDate { get; set; } = DateTime.UtcNow;

        public bool IsActive { get; set; } = true;

        // Wrong passwords in a row (AccountController.Login). Reaching MongoUserService.MaxFailedLogins
        // locks only this account until LockoutEndUtc; a successful sign-in or password reset clears both.
        public int FailedLoginCount { get; set; }

        public DateTime? LockoutEndUtc { get; set; }

        // "First Last" for messages and pages. Not stored in MongoDB.
        [BsonIgnore]
        public string FullName => $"{FirstName} {LastName}".Trim();
    }
}