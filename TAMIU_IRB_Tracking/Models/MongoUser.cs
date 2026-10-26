using MongoDB.Bson;
using MongoDB.Bson.Serialization.Attributes;

namespace TAMIU_IRB_Tracking.Models
{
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

        // "First Last" for messages and pages. Not stored in MongoDB.
        [BsonIgnore]
        public string FullName => $"{FirstName} {LastName}".Trim();
    }
}