using Microsoft.AspNetCore.Identity;
using MongoDB.Driver;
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

        public async Task<MongoUser?> GetUserByEmailAsync(string email)
        {
            string normalized = email.Trim();

            return await _users
                .Find(u => u.Email == normalized, CaseInsensitive)
                .FirstOrDefaultAsync();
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