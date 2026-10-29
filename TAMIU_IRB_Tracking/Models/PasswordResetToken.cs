using MongoDB.Bson;
using MongoDB.Bson.Serialization.Attributes;

namespace TAMIU_IRB_Tracking.Models
{
    // One "forgot password" request, stored in the MongoDB "passwordResets" collection
    // (IRB Account Recovery). Kept separate from the users collection so MongoUser doesn't change.
    //
    // Only a SHA-256 hash of the token is stored. The token itself exists only in the emailed
    // link, so someone who can read the database still can't use it to reset a password.
    // Expired requests are deleted automatically by a TTL index on ExpiresAt.
    [BsonIgnoreExtraElements]
    public class PasswordResetToken
    {
        [BsonId]
        [BsonRepresentation(BsonType.ObjectId)]
        public string? Id { get; set; }

        // The account the link is for (id from the users collection).
        public string UserId { get; set; } = string.Empty;

        // SHA-256 of the token in the link, as lowercase hex.
        public string TokenHash { get; set; } = string.Empty;

        public DateTime CreatedDate { get; set; }
        public DateTime ExpiresAt { get; set; }

        // Set when the link is used. A link works only once.
        public DateTime? UsedDate { get; set; }

        public string? RequestIp { get; set; }
    }
}
