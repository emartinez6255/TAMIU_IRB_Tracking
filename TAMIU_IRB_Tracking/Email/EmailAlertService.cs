using MongoDB.Bson;
using MongoDB.Driver;
using TAMIU_IRB_Tracking.Data;
using TAMIU_IRB_Tracking.Models;

namespace TAMIU_IRB_Tracking.Email
{
    // IRB Progress Mail: automatic assignment and progress emails.
    //
    // The app already writes an in-app notification (MongoNotificationService) every time
    // something happens to a proposal: a reviewer is assigned, a reviewer accepts or declines,
    // the status changes, ORSP adds feedback or records a decision, a Co-PI is added, an account
    // is verified. This background service watches the "notifications" collection and emails
    // each new notification to the person it was written for.
    //
    // Because it reads the notifications instead of being called from the controllers, none of
    // the existing controllers or services had to change.
    //
    // Each notification is "claimed" with one atomic database update before it is emailed, so
    // when several copies of the app share the same Atlas database, every email still goes out
    // only once. The claim is stored in extra fields (EmailStatus, EmailDate) that the existing
    // MongoNotification class ignores ([BsonIgnoreExtraElements]).
    //
    // When email isn't configured (no Email:Host), the service stops right away and claims
    // nothing, so a teammate without SMTP settings never "uses up" someone else's emails.
    public sealed class EmailAlertService : BackgroundService
    {
        private const string StatusField = "EmailStatus";
        private const string DateField = "EmailDate";

        private readonly IServiceProvider _services;
        private readonly IrbEmailSender _email;
        private readonly IConfiguration _configuration;
        private readonly ILogger<EmailAlertService> _logger;

        public EmailAlertService(IServiceProvider services, IrbEmailSender email, IConfiguration configuration, ILogger<EmailAlertService> logger)
        {
            _services = services;
            _email = email;
            _configuration = configuration;
            _logger = logger;
        }

        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            if (!_email.IsConfigured)
            {
                _logger.LogInformation("IRB Progress Mail is off: Email:Host or Email:FromAddress is not set.");
                return;
            }

            bool enabled = !bool.TryParse(_configuration["Email:AlertsEnabled"], out bool on) || on;   // default: on
            if (!enabled)
            {
                _logger.LogInformation("IRB Progress Mail is off: Email:AlertsEnabled is false.");
                return;
            }

            var interval = TimeSpan.FromSeconds(
                int.TryParse(_configuration["Email:PollSeconds"], out int s) && s >= 10 ? s : 30);

            // Only notifications newer than this are emailed, so the first start doesn't send
            // the whole history and a restart only catches up on recent ones.
            var maxAge = TimeSpan.FromMinutes(
                int.TryParse(_configuration["Email:MaxAgeMinutes"], out int m) && m > 0 ? m : 60);

            IMongoCollection<MongoNotification> notifications;
            IMongoCollection<MongoUser> users;
            try
            {
                // Resolved here (not in the constructor) so a missing MongoDB connection string
                // can never stop the website from starting.
                var mongo = _services.GetRequiredService<MongoDbService>();
                notifications = mongo.Database.GetCollection<MongoNotification>("notifications");
                users = mongo.Database.GetCollection<MongoUser>("users");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "IRB Progress Mail could not connect to MongoDB and is off.");
                return;
            }

            _logger.LogInformation("IRB Progress Mail is on: checking for new notifications every {Seconds} s.", interval.TotalSeconds);

            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    await SendPendingAsync(notifications, users, maxAge, stoppingToken);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    // Never let an error stop the website; try again on the next round.
                    _logger.LogError(ex, "IRB Progress Mail: a round of emails failed; retrying later.");
                }

                try
                {
                    await Task.Delay(interval, stoppingToken);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }

        private async Task SendPendingAsync(
            IMongoCollection<MongoNotification> notifications,
            IMongoCollection<MongoUser> users,
            TimeSpan maxAge,
            CancellationToken token)
        {
            var fb = Builders<MongoNotification>.Filter;
            var unclaimed = fb.Exists(StatusField, false) & fb.Gte(n => n.CreatedDate, DateTime.UtcNow - maxAge);

            var claim = Builders<MongoNotification>.Update
                .Set(StatusField, "Sending")
                .Set(DateField, DateTime.UtcNow);

            var options = new FindOneAndUpdateOptions<MongoNotification>
            {
                Sort = Builders<MongoNotification>.Sort.Ascending(n => n.CreatedDate),
                ReturnDocument = ReturnDocument.After,
            };

            // At most 25 emails per round, so a burst of activity is spread out.
            for (int i = 0; i < 25 && !token.IsCancellationRequested; i++)
            {
                var notification = await notifications.FindOneAndUpdateAsync(unclaimed, claim, options, token);
                if (notification == null) return;   // nothing new

                string result = await EmailOneAsync(notification, users, token);

                await notifications.UpdateOneAsync(
                    fb.Eq(n => n.Id, notification.Id),
                    Builders<MongoNotification>.Update.Set(StatusField, result).Set(DateField, DateTime.UtcNow),
                    cancellationToken: token);
            }
        }

        // Returns what happened, stored on the notification: Sent, Failed or Skipped.
        private async Task<string> EmailOneAsync(MongoNotification notification, IMongoCollection<MongoUser> users, CancellationToken token)
        {
            if (!ObjectId.TryParse(notification.UserId, out _))
                return "Skipped";

            var user = await users.Find(u => u.Id == notification.UserId).FirstOrDefaultAsync(token);
            if (user == null || !user.IsActive || string.IsNullOrWhiteSpace(user.Email))
                return "Skipped";

            string subject = string.IsNullOrWhiteSpace(notification.ProtocolNumber)
                ? $"[TAMIU IRB] {notification.Title}"
                : $"[TAMIU IRB] {notification.Title} (Protocol {notification.ProtocolNumber})";

            var paragraphs = new List<string> { notification.Message };
            if (!string.IsNullOrWhiteSpace(notification.ProtocolNumber))
                paragraphs.Add($"Protocol number: {notification.ProtocolNumber}");
            paragraphs.Add("Sign in to the TAMIU IRB Tracking System to see the details and any next steps on your dashboard.");

            string? dashboardUrl = string.IsNullOrWhiteSpace(_email.AppBaseUrl) ? null : $"{_email.AppBaseUrl}/Dashboard";

            string html = IrbEmailSender.BuildHtml(
                notification.Title,
                user.FullName,
                paragraphs,
                dashboardUrl == null ? null : "Open the IRB Tracking System",
                dashboardUrl);

            bool sent = await _email.SendAsync(user.Email, subject, html, token);
            return sent ? "Sent" : "Failed";
        }
    }
}
