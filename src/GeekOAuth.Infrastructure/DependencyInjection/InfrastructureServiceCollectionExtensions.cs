using Dapper;
using GeekOAuth.Abstractions.Data;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Repositories;
using GeekOAuth.Abstractions.Security;
using GeekOAuth.Abstractions.Services;
using GeekOAuth.Infrastructure.Repositories;
using GeekOAuth.Infrastructure.Security;
using GeekOAuth.Infrastructure.Sms;
using Microsoft.Extensions.Configuration;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace GeekOAuth.Infrastructure.DependencyInjection;

public static class InfrastructureServiceCollectionExtensions
{
    static InfrastructureServiceCollectionExtensions() =>
        DefaultTypeMap.MatchNamesWithUnderscores = true;

    public static IServiceCollection AddGeekOAuthInfrastructure(
        this IServiceCollection services,
        NpgsqlDataSource dataSource)
    {
        services.AddSingleton(dataSource);
        services.AddSingleton<IDbConnectionFactory>(_ => new NpgsqlConnectionFactory(dataSource));
        services.AddSingleton<ITwoFactorSecretProtector, TwoFactorSecretProtector>();
        services.AddSingleton(sp => TwilioSettings.FromConfiguration(sp.GetRequiredService<IConfiguration>()));
        services.AddHttpClient<TwilioClient>(client => client.Timeout = TimeSpan.FromSeconds(10));
        services.AddTransient<IPhoneVerificationService>(sp => sp.GetRequiredService<TwilioClient>());
        services.AddTransient<ISmsSender>(sp => sp.GetRequiredService<TwilioClient>());
        services.AddScoped<IUserRepository, UserRepository>();
        services.AddScoped<GeekOAuth.Abstractions.Repositories.IBusinessMembershipRepository, BusinessMembershipRepository>();
        services.AddScoped<IUserStore<ApplicationUser>, DapperUserStore>();
        services.AddScoped<IRoleStore<IdentityRole>, NoOpRoleStore>();

        return services;
    }
}
