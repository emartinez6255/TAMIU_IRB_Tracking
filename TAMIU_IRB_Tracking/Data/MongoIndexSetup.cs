namespace TAMIU_IRB_Tracking.Data
{
    // Creates the unique indexes before the site starts taking requests. Creating them on first
    // use isn't enough: requests arriving at that same moment (e.g. a double-clicked Create account)
    // would all get in before the index exists. If the database can't be reached, the app still
    // starts and each service tries again the next time it's used.
    public class MongoIndexSetup : IHostedService
    {
        private readonly IServiceProvider _services;
        private readonly ILogger<MongoIndexSetup> _logger;

        public MongoIndexSetup(IServiceProvider services, ILogger<MongoIndexSetup> logger)
        {
            _services = services;
            _logger = logger;
        }

        public async Task StartAsync(CancellationToken cancellationToken)
        {
            try
            {
                using var scope = _services.CreateScope();
                var setup = Task.WhenAll(
                    scope.ServiceProvider.GetRequiredService<MongoUserService>().EnsureUniqueEmailIndexAsync(),
                    scope.ServiceProvider.GetRequiredService<MongoProtocolService>().EnsureSubmissionKeyIndexAsync());

                // Don't hold up startup for long if Atlas is slow or unreachable.
                await setup.WaitAsync(TimeSpan.FromSeconds(30), cancellationToken);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Database indexes weren't set up at startup; they'll be retried on first use");
            }
        }

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
