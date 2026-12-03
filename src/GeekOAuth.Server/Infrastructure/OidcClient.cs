using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace GeekOAuth.Server.Infrastructure;

/// <summary>One application that signs people in with an authorization code and PKCE.</summary>
/// <param name="Origins">
/// Every host the application is served from. OpenIddict matches a redirect URI exactly, with no prefix patterns, unlike the CSP
/// host allowlist in SecurityHeadersMiddleware: a host that is missing here fails sign-in with ID2043. Vercel hosts are the stable
/// project aliases, never per-deployment URLs, which carry a build hash and change with every push.
/// </param>
internal sealed record OidcClient(string ClientId, string DisplayName, params string[] Origins)
{
    private static readonly string[] SignInPermissions =
    [
        Permissions.Endpoints.Authorization,
        Permissions.Endpoints.Token,
        Permissions.Endpoints.EndSession,
        Permissions.GrantTypes.AuthorizationCode,
        Permissions.GrantTypes.RefreshToken,
        Permissions.ResponseTypes.Code,
        Permissions.Prefixes.Scope + Scopes.OpenId,
        Permissions.Scopes.Profile,
        Permissions.Scopes.Email,
        Permissions.Prefixes.Scope + Scopes.OfflineAccess,
    ];

    public string CallbackPath { get; init; } = "/auth/callback";

    /// <summary>Where signing out returns to. Null for an application that is never sent back after it.</summary>
    public string? SignedOutPath { get; init; } = "/";

    /// <summary>
    /// True for an application installed on a person's computer. It is sent back to a free port of that computer, so OpenIddict
    /// ignores the port of a loopback address for it, and it keeps its own refresh token, so it may revoke it.
    /// </summary>
    public bool Native { get; init; }

    /// <summary>
    /// True for an application whose server keeps the person's refresh token and revokes it at sign-out, though it is not installed
    /// on a computer. A native application may revoke without it.
    /// </summary>
    public bool Revokes { get; init; }

    /// <summary>What this application may ask for beyond signing in. Granted to an application that already exists as well as to a new one.</summary>
    public IReadOnlyList<string> OwnScopes { get; init; } = [];

    /// <summary>True for an application that is created once and, when it exists, left exactly as it is.</summary>
    public bool OnlyCreated { get; init; }

    /// <summary>
    /// Addresses are replaced and own scopes added on every start, so a change in the list reaches an environment where the
    /// application already exists, not only a fresh one.
    /// </summary>
    public void Reconcile(OpenIddictApplicationDescriptor descriptor)
    {
        descriptor.RedirectUris.Clear();
        descriptor.RedirectUris.UnionWith(Origins.Select(origin => new Uri(origin + CallbackPath)));
        descriptor.PostLogoutRedirectUris.Clear();
        if (SignedOutPath is not null)
            descriptor.PostLogoutRedirectUris.UnionWith(Origins.Select(origin => new Uri(origin + SignedOutPath)));
        descriptor.Permissions.UnionWith(OwnScopes.Select(scope => Permissions.Prefixes.Scope + scope));
        if (Revokes) descriptor.Permissions.Add(Permissions.Endpoints.Revocation);
    }

    /// <summary>Everything about the application that the list decides, its type aside.</summary>
    public void Describe(OpenIddictApplicationDescriptor descriptor)
    {
        descriptor.ClientId = ClientId;
        descriptor.DisplayName = DisplayName;
        descriptor.ConsentType = ConsentTypes.Implicit;
        descriptor.Permissions.UnionWith(SignInPermissions);
        if (Native)
        {
            descriptor.ApplicationType = ApplicationTypes.Native;
            descriptor.Permissions.Add(Permissions.Endpoints.Revocation);
        }

        descriptor.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);
        Reconcile(descriptor);
    }
}
