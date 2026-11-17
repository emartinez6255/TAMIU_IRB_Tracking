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
        private readonly ILogger<MongoUserService> _logger;

        public MongoUserService(
            MongoDbService mongoDbService,
            IPasswordHasher<MongoUser> passwordHasher,
            ILogger<MongoUserService> logger)
        {
            _users = mongoDbService.Database
                .GetCollection<MongoUser>("users");

            _passwordHasher = passwordHasher;
            _logger = logger;
        }

        private static int _indexCreated;

        // One active account per email, enforced by the database itself (case-insensitive), so two
        // sign-ups at the same instant can't both succeed. Deactivated accounts are left out of the
        // rule, so older duplicates that were already removed don't stop the index from being built.
        // Created once per app start; creating an index that already exists is harmless.
        public async Task EnsureUniqueEmailIndexAsync()
        {
            if (Interlocked.Exchange(ref _indexCreated, 1) == 1) return;

            try
            {
                await _users.Indexes.CreateOneAsync(new CreateIndexModel<MongoUser>(
                    Builders<MongoUser>.IndexKeys.Ascending(u => u.Email),
                    new CreateIndexOptions<MongoUser>
                    {
                        Name = "email_unique_active",
                        Unique = true,
                        Collation = new Collation("en", strength: CollationStrength.Secondary),
                        PartialFilterExpression = Builders<MongoUser>.Filter.Eq(u => u.IsActive, true)
                    }));
            }
            catch (Exception ex)
            {
                // Most likely two ACTIVE accounts already share an email: deactivate one on the Accounts page.
                // Sign-up still checks for an existing email first, so only same-instant sign-ups slip through.
                _logger.LogError(ex, "Could not create the unique email index on users. Are two active accounts using the same email?");
                Interlocked.Exchange(ref _indexCreated, 0);
            }
        }

        private static bool IsDuplicateKey(MongoWriteException ex) =>
            ex.WriteError?.Category == ServerErrorCategory.DuplicateKey;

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
        // Throws DuplicateEmailException when reactivating would give an email two active accounts.
        public async Task<bool> UpdateRoleAndStatusAsync(string id, string role, bool isActive)
        {
            if (!ObjectId.TryParse(id, out _)) return false;

            await EnsureUniqueEmailIndexAsync();
            try
            {
                var result = await _users.UpdateOneAsync(
                    u => u.Id == id,
                    Builders<MongoUser>.Update
                        .Set(u => u.Role, role)
                        .Set(u => u.IsActive, isActive));

                return result.MatchedCount == 1;
            }
            catch (MongoWriteException ex) when (IsDuplicateKey(ex))
            {
                throw new DuplicateEmailException();
            }
        }

        // Returns false (and saves nothing) if an active account already uses this email.
        public async Task<bool> CreateUserAsync(
            MongoUser user,
            string password)
        {
            user.Email = user.Email.Trim().ToLowerInvariant();
            user.PasswordHash =
                _passwordHasher.HashPassword(user, password);

            await EnsureUniqueEmailIndexAsync();
            try
            {
                await _users.InsertOneAsync(user);
                return true;
            }
            catch (MongoWriteException ex) when (IsDuplicateKey(ex))
            {
                return false;
            }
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

        // ---------- Failed sign-in lockout ----------
        // Counted per account, never per IP address, so one person's wrong passwords (or someone
        // guessing at their account) can't lock anyone else out, even on shared campus Wi-Fi.

        public const int MaxFailedLogins = 5;
        public static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(15);

        // Counts one wrong password. The MaxFailedLogins-th in a row locks the account for
        // LockoutDuration and starts the count over. Returns when the lock ends, or null if not locked.
        public async Task<DateTime?> RecordFailedLoginAsync(string userId)
        {
            // One atomic increment, so two wrong attempts at the same moment are both counted.
            var updated = await _users.FindOneAndUpdateAsync(
                Builders<MongoUser>.Filter.Eq(u => u.Id, userId),
                Builders<MongoUser>.Update.Inc(u => u.FailedLoginCount, 1),
                new FindOneAndUpdateOptions<MongoUser> { ReturnDocument = ReturnDocument.After });

            if (updated == null || updated.FailedLoginCount < MaxFailedLogins)
                return null;

            DateTime lockoutEnd = DateTime.UtcNow + LockoutDuration;
            await _users.UpdateOneAsync(
                u => u.Id == userId,
                Builders<MongoUser>.Update
                    .Set(u => u.FailedLoginCount, 0)
                    .Set(u => u.LockoutEndUtc, lockoutEnd));
            return lockoutEnd;
        }

        // After a successful sign-in or password reset: clears the count and any lock.
        public async Task ClearFailedLoginsAsync(string userId)
        {
            await _users.UpdateOneAsync(
                u => u.Id == userId,
                Builders<MongoUser>.Update
                    .Set(u => u.FailedLoginCount, 0)
                    .Set(u => u.LockoutEndUtc, null));
        }
    }
}

namespace TAMIU_IRB_Tracking.Data
{
    // Another active account already uses this email.
    public class DuplicateEmailException : Exception
    {
        public DuplicateEmailException() : base("Another active account already uses this email.") { }
    }
}
