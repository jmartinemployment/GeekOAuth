using GeekOAuth.Abstractions.Repositories;

namespace GeekOAuth.Server.Infrastructure;

/// <summary>
/// Once the app has started: every account that still has two-factor off gets it on, so everyone signs in with a second step
/// and nobody has to find a setting. Registration turns it on for new accounts; this covers the ones from before. A failure is
/// logged and does not stop the app; the next start tries again.
/// </summary>
public class TwoFactorForEveryone(
    IServiceScopeFactory scopeFactory,
    IHostApplicationLifetime lifetime,
    ILogger<TwoFactorForEveryone> logger) : ApplicationStartedHostedService(lifetime)
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        try
        {
            await using var scope = scopeFactory.CreateAsyncScope();
            var changed = await scope.ServiceProvider.GetRequiredService<IUserRepository>().EnableTwoFactorForEveryoneAsync();
            logger.LogInformation("Two-factor turned on for {Count} account(s) that had it off", changed);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Turning two-factor on for every account failed; the next start tries again");
        }
    }
}
