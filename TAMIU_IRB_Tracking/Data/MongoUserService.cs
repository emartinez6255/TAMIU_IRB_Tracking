using Microsoft.AspNetCore.Identity;
using MongoDB.Bson;
using MongoDB.Driver;
using TAMIU_IRB_Tracking.Authorization;
using TAMIU_IRB_Tracking.Models;

namespace TAMIU_IRB_Tracking.Data
{
    public class MongoUserService
    {
        private readonly IMongoCollection<MongoUser> _users;
        private readonly IPasswordHasher<MongoUser> _passwordHasher;

        public MongoUserService(
            MongoDbService mongoDbService,
            IPasswordHasher<MongoUser> passwordHasher)
        {
            _users = mongoDbService.Database
                .GetCollection<MongoUser>("users");

            _passwordHasher = passwordHasher;
        }

        // Emails are matched case-insensitively ("TestPi@tamiu.edu" == "testpi@tamiu.edu").
        private static readonly FindOptions CaseInsensitive = new()
        {
            Collation = new Collation("en", strength: CollationStrength.Secondary)
        };

        // Password hashes never leave the database unless we're checking a login.
        private static readonly ProjectionDefinition<MongoUser> WithoutPasswordHash =
            Builders<MongoUser>.Projection.Exclude(u => u.PasswordHash);

        public async Task<MongoUser?> GetUserByEmailAsync(string email)
        {
            string normalized = email.Trim();

            return await _users
                .Find(u => u.Email == normalized, CaseInsensitive)
                .FirstOrDefaultAsync();
        }

        public async Task<MongoUser?> GetUserByIdAsync(string id)
        {
            if (!ObjectId.TryParse(id, out _)) return null;
            return await _users.Find(u => u.Id == id).FirstOrDefaultAsync();
        }

        // Used to show the names of a protocol's Co-PIs.
        public async Task<List<MongoUser>> GetUsersByIdsAsync(IEnumerable<string> ids)
        {
            var valid = ids.Where(id => ObjectId.TryParse(id, out _)).Distinct().ToList();
            if (valid.Count == 0) return new List<MongoUser>();

            return await _users.Find(u => valid.Contains(u.Id!))
                               .Project<MongoUser>(WithoutPasswordHash)
                               .ToListAsync();
        }

        // Every account, for the admin Accounts page. Sorted by last name.
        public Task<List<MongoUser>> GetAllAsync() =>
            _users.Find(FilterDefinition<MongoUser>.Empty)
                  .Project<MongoUser>(WithoutPasswordHash)
                  .SortBy(u => u.LastName).ThenBy(u => u.FirstName)
                  .ToListAsync();

        // Active accounts whose stored role isn't one the app recognizes
        // (Create Account step 4: an admin has to verify them by assigning a role).
        public async Task<List<MongoUser>> GetPendingVerificationAsync()
        {
            var all = await GetAllAsync();
            return all.Where(u => u.IsActive && IrbRoles.Normalize(u.Role) == null).ToList();
        }

        // Admin "Verify" / "Remove": sets the role and whether the account may sign in.
        // Returns false if no such user exists.
        public async Task<bool> UpdateRoleAndStatusAsync(string id, string role, bool isActive)
        {
            if (!ObjectId.TryParse(id, out _)) return false;

            var result = await _users.UpdateOneAsync(
                u => u.Id == id,
                Builders<MongoUser>.Update
                    .Set(u => u.Role, role)
                    .Set(u => u.IsActive, isActive));

            return result.MatchedCount == 1;
        }

        public async Task CreateUserAsync(
            MongoUser user,
            string password)
        {
            user.Email = user.Email.Trim().ToLowerInvariant();
            user.PasswordHash =
                _passwordHasher.HashPassword(user, password);

            await _users.InsertOneAsync(user);
        }

        public bool VerifyPassword(
            MongoUser user,
            string password)
        {
            var result = _passwordHasher.VerifyHashedPassword(
                user,
                user.PasswordHash,
                password);

            return result == PasswordVerificationResult.Success ||
                   result == PasswordVerificationResult.SuccessRehashNeeded;
        }
    }
}
