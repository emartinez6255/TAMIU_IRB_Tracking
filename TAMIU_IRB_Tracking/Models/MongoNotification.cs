using MongoDB.Bson;
using MongoDB.Bson.Serialization.Attributes;

namespace TAMIU_IRB_Tracking.Models
{
    // An in-app notification, stored in the MongoDB "notifications" collection.
    // Created when something a user cares about happens (review assigned, status changed,
    // feedback added, ...) and shown on their dashboard.
    [BsonIgnoreExtraElements]
    public class MongoNotification
    {
        [BsonId]
        [BsonRepresentation(BsonType.ObjectId)]
        public string? Id { get; set; }

        // The user who should see it.
        public string UserId { get; set; } = string.Empty;

        public string? ProtocolId { get; set; }
        public string? ProtocolNumber { get; set; }

        public string Title { get; set; } = string.Empty;
        public string Message { get; set; } = string.Empty;

        public DateTime CreatedDate { get; set; }
        public bool IsRead { get; set; }
        public DateTime? ReadDate { get; set; }
    }
}
