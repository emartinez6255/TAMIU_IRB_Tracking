using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using MongoDB.Bson;
using MongoDB.Driver;
using TAMIU_IRB_Tracking.Models;

namespace TAMIU_IRB_Tracking.Data
{
    // IRB Account Recovery: creates, checks and uses one-time password reset links.
    //
    //   - the token is 32 random bytes (256 bits) from a cryptographic random generator
    //   - only its SHA-256 hash is saved ("passwordResets" collection)
    //   - a link expires after LinkLifetime and works only once
    //   - asking for a new link cancels the older unused ones for that account
    //   - the new password is hashed with the same IPasswordHasher<MongoUser> the login uses
    public class PasswordResetService
    {
        public static readonly TimeSpan LinkLifetime = TimeSpan.FromMinutes(30);

        private readonly IMongoCollection<PasswordResetToken> _resets;
        private readonly IMongoCollection<MongoUser> _users;
        private readonly IPasswordHasher<MongoUser> _passwordHasher;
        private readonly ILogger<PasswordResetService> _logger;

        private static int _indexesCreated;

        public PasswordResetService(MongoDbService mongoDbService, IPasswordHasher<MongoUser> passwordHasher, ILogger<PasswordResetService> logger)
        {
            _resets = mongoDbService.Database.GetCollection<PasswordResetToken>("passwordResets");
            _users = mongoDbService.Database.GetCollection<MongoUser>("users");
            _passwordHasher = passwordHasher;
            _logger = logger;
        }

        // Creates the indexes once per app start: fast lookups by token hash, and automatic
        // deletion of expired requests (TTL index). Creating an index that already exists is harmless.
        private async Task EnsureIndexesAsync()
        {
            if (Interlocked.Exchange(ref _indexesCreated, 1) == 1) return;

            try
            {
                await _resets.Indexes.CreateManyAsync(new[]
                {
                    new CreateIndexModel<PasswordResetToken>(
                        Builders<PasswordResetToken>.IndexKeys.Ascending(r => r.TokenHash),
                        new CreateIndexOptions { Name = "tokenHash" }),
                    new CreateIndexModel<PasswordResetToken>(
                        Builders<PasswordResetToken>.IndexKeys.Ascending(r => r.ExpiresAt),
                        new CreateIndexOptions { Name = "expiresAt_ttl", ExpireAfter = TimeSpan.Zero }),
                });
            }
            catch (Exception ex)
            {
                // The feature still works without the indexes; expired links are refused either way.
                _logger.LogWarning(ex, "Could not create the passwordResets indexes");
                Interlocked.Exchange(ref _indexesCreated, 0);
            }
        }

        // Makes a new link for this account and returns the token to put in the URL.
        public async Task<string> CreateAsync(MongoUser user, string? requestIp)
        {
            await EnsureIndexesAsync();

            var now = DateTime.UtcNow;

            // Older links for this account stop working.
            await _resets.UpdateManyAsync(
                r => r.UserId == user.Id && r.UsedDate == null,
                Builders<PasswordResetToken>.Update.Set(r => r.UsedDate, now));

            string token = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));

            await _resets.InsertOneAsync(new PasswordResetToken
            {
                UserId = user.Id!,
                TokenHash = Hash(token),
                CreatedDate = now,
                ExpiresAt = now.Add(LinkLifetime),
                RequestIp = requestIp,
            });

            return token;
        }

        // The account a still-valid link belongs to, or null (unknown, expired, already used,
        // or the account was deactivated). Doesn't use up the link.
        public async Task<MongoUser?> FindUserForTokenAsync(string? token)
        {
            if (!LooksLikeToken(token)) return null;

            var reset = await _resets.Find(ValidFilter(Hash(token!))).FirstOrDefaultAsync();
            if (reset == null || !ObjectId.TryParse(reset.UserId, out _)) return null;

            var user = await _users.Find(u => u.Id == reset.UserId).FirstOrDefaultAsync();
            return user is { IsActive: true } ? user : null;
        }

        // Uses up the link and saves the new password. Returns the account, or null if the link
        // is no longer valid. Marking the link used is a single atomic update, so the same link
        // can't be used twice even by two requests at the same moment.
        public async Task<MongoUser?> ResetPasswordAsync(string? token, string newPassword)
        {
            if (!LooksLikeToken(token)) return null;

            var reset = await _resets.FindOneAndUpdateAsync(
                ValidFilter(Hash(token!)),
                Builders<PasswordResetToken>.Update.Set(r => r.UsedDate, DateTime.UtcNow));

            if (reset == null || !ObjectId.TryParse(reset.UserId, out _)) return null;

            var user = await _users.Find(u => u.Id == reset.UserId).FirstOrDefaultAsync();
            if (user is not { IsActive: true }) return null;

            string newHash = _passwordHasher.HashPassword(user, newPassword);

            await _users.UpdateOneAsync(
                u => u.Id == user.Id,
                Builders<MongoUser>.Update.Set(u => u.PasswordHash, newHash));

            return user;
        }

        private static FilterDefinition<PasswordResetToken> ValidFilter(string tokenHash)
        {
            var fb = Builders<PasswordResetToken>.Filter;
            return fb.Eq(r => r.TokenHash, tokenHash)
                 & fb.Eq(r => r.UsedDate, null)
                 & fb.Gt(r => r.ExpiresAt, DateTime.UtcNow);
        }

        // 32 bytes in base64url is 43 characters; anything very different is rejected without a database call.
        private static bool LooksLikeToken(string? token) =>
            !string.IsNullOrWhiteSpace(token) && token.Length is >= 40 and <= 64;

        private static string Hash(string token) =>
            Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
    }
}
