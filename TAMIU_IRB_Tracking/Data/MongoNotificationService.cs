using MongoDB.Driver;
using TAMIU_IRB_Tracking.Models;

namespace TAMIU_IRB_Tracking.Data
{
    // In-app notifications ("notifications" collection). The use cases say people are
    // "notified" when a reviewer is assigned, a status changes, feedback arrives, etc.
    // Each dashboard shows the user's latest notifications.
    public class MongoNotificationService
    {
        private readonly IMongoCollection<MongoNotification> _notifications;

        public MongoNotificationService(MongoDbService mongoDbService)
        {
            _notifications = mongoDbService.Database.GetCollection<MongoNotification>("notifications");
        }

        public Task NotifyAsync(string userId, string title, string message, MongoProtocol? protocol = null) =>
            NotifyAsync(new[] { userId }, title, message, protocol);

        // One notification per distinct user id. Empty ids are skipped.
        public async Task NotifyAsync(IEnumerable<string> userIds, string title, string message, MongoProtocol? protocol = null)
        {
            var now = DateTime.UtcNow;
            var docs = userIds
                .Where(id => !string.IsNullOrWhiteSpace(id))
                .Distinct()
                .Select(id => new MongoNotification
                {
                    UserId = id,
                    ProtocolId = protocol?.Id,
                    ProtocolNumber = protocol?.ProtocolNumber,
                    Title = title,
                    Message = message,
                    CreatedDate = now,
                })
                .ToList();

            if (docs.Count > 0)
                await _notifications.InsertManyAsync(docs);
        }

        // Newest first.
        public Task<List<MongoNotification>> GetRecentAsync(string userId, int limit = 10) =>
            _notifications.Find(n => n.UserId == userId)
                          .SortByDescending(n => n.CreatedDate)
                          .Limit(limit)
                          .ToListAsync();

        public Task<long> CountUnreadAsync(string userId) =>
            _notifications.CountDocumentsAsync(n => n.UserId == userId && !n.IsRead);

        public Task MarkAllReadAsync(string userId) =>
            _notifications.UpdateManyAsync(
                n => n.UserId == userId && !n.IsRead,
                Builders<MongoNotification>.Update
                    .Set(n => n.IsRead, true)
                    .Set(n => n.ReadDate, DateTime.UtcNow));
    }
}
