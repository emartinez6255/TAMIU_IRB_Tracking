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

        public async Task<MongoUser?> GetUserByEmailAsync(string email)
        {
            return await _users
                .Find(u => u.Email == email)
                .FirstOrDefaultAsync();
        }

        public async Task CreateUserAsync(
            MongoUser user,
            string password)
        {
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