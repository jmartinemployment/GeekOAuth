using System.Text;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace GeekOAuth.IntegrationTests.Helpers;

/// <summary>Everything about a client that decides who may sign in and where they are sent, as lines that can be compared.</summary>
internal static class ClientSummary
{
    public static string Of(IEnumerable<OpenIddictApplicationDescriptor> clients)
    {
        var text = new StringBuilder();
        foreach (var client in clients.OrderBy(c => c.ClientId, StringComparer.Ordinal))
        {
            text.Append(client.ClientId).Append(" | ").Append(client.DisplayName).Append(" | ").Append(client.ClientType)
                .Append(" | ").Append(client.ConsentType).Append(" | ").AppendJoin(' ', client.Requirements.Order(StringComparer.Ordinal))
                .Append(client.ApplicationType == ApplicationTypes.Native ? " | native" : "").Append('\n');
            foreach (var uri in client.RedirectUris.Select(u => u.OriginalString).Order(StringComparer.Ordinal))
                text.Append("  back ").Append(uri).Append('\n');
            foreach (var uri in client.PostLogoutRedirectUris.Select(u => u.OriginalString).Order(StringComparer.Ordinal))
                text.Append("  out  ").Append(uri).Append('\n');
            text.Append("  may  ").AppendJoin(' ', client.Permissions.Order(StringComparer.Ordinal)).Append('\n');
        }

        return text.ToString();
    }
}
