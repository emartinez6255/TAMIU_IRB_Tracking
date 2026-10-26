using System.Security.Claims;
using MongoDB.Driver;
using TAMIU_IRB_Tracking.Authorization;
using TAMIU_IRB_Tracking.Models;

namespace TAMIU_IRB_Tracking.Data
{
    // Writes the audit trail ("auditLog" collection): who did what, to which proposal or
    // account, when and from where. A failed audit write is logged but never breaks the
    // action itself.
    public class MongoAuditService
    {
        private readonly IMongoCollection<AuditEntry> _audit;
        private readonly IHttpContextAccessor _httpContext;
        private readonly ILogger<MongoAuditService> _logger;

        public MongoAuditService(MongoDbService mongoDbService, IHttpContextAccessor httpContext, ILogger<MongoAuditService> logger)
        {
            _audit = mongoDbService.Database.GetCollection<AuditEntry>("auditLog");
            _httpContext = httpContext;
            _logger = logger;
        }

        // user = null for anonymous events such as a failed login.
        public async Task LogAsync(
            ClaimsPrincipal? user,
            string action,
            string? details = null,
            MongoProtocol? protocol = null,
            string? targetUserId = null)
        {
            var entry = new AuditEntry
            {
                Date = DateTime.UtcNow,
                ActorUserId = user == null ? string.Empty : IrbClaims.UserId(user),
                ActorName = user == null ? "anonymous" : IrbClaims.UserName(user),
                ActorRole = user == null ? string.Empty : (IrbRoles.GetRole(user) ?? "unverified"),
                Action = action,
                ProtocolId = protocol?.Id,
                ProtocolNumber = protocol?.ProtocolNumber,
                TargetUserId = targetUserId,
                Details = details,
                IpAddress = _httpContext.HttpContext?.Connection.RemoteIpAddress?.ToString(),
            };

            try
            {
                await _audit.InsertOneAsync(entry);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Audit entry {Action} by {Actor} could not be saved", action, entry.ActorName);
            }
        }

        // Newest first. For a future admin "Activity" page.
        public Task<List<AuditEntry>> GetRecentAsync(int limit = 100) =>
            _audit.Find(FilterDefinition<AuditEntry>.Empty)
                  .SortByDescending(a => a.Date)
                  .Limit(limit)
                  .ToListAsync();
    }
}
