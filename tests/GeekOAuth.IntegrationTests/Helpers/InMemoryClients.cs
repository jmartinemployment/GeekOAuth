using System.Reflection;
using OpenIddict.Abstractions;

namespace GeekOAuth.IntegrationTests.Helpers;

/// <summary>
/// The five operations the client seeds use, over a dictionary, so the list of clients can be compared without a database.
/// Anything else the seeds might start calling fails the test. The same list is compared against PostgreSQL by the Docker test.
/// </summary>
public class InMemoryClients : DispatchProxy
{
    public Dictionary<string, OpenIddictApplicationDescriptor> Clients { get; } = new(StringComparer.Ordinal);

    public static (IOpenIddictApplicationManager Manager, Dictionary<string, OpenIddictApplicationDescriptor> Clients) Create()
    {
        var manager = DispatchProxy.Create<IOpenIddictApplicationManager, InMemoryClients>();
        return (manager, ((InMemoryClients)(object)manager).Clients);
    }

    protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
    {
        switch (targetMethod?.Name, args)
        {
            case ("FindByClientIdAsync", [string clientId, ..]):
                return new ValueTask<object?>(Clients.GetValueOrDefault(clientId));
            case ("PopulateAsync", [OpenIddictApplicationDescriptor target, OpenIddictApplicationDescriptor stored, ..]):
                Copy(stored, target);
                return ValueTask.CompletedTask;
            case ("CreateAsync", [OpenIddictApplicationDescriptor created, CancellationToken]):
                Clients.Add(created.ClientId!, created);
                return new ValueTask<object>(created);
            case ("UpdateAsync", [OpenIddictApplicationDescriptor stored, OpenIddictApplicationDescriptor changed, ..]):
                Copy(changed, stored);
                return ValueTask.CompletedTask;
            case ("DeleteAsync", [OpenIddictApplicationDescriptor stored, ..]):
                Clients.Remove(stored.ClientId!);
                return ValueTask.CompletedTask;
            default:
                throw new NotSupportedException($"The client seeds called {targetMethod?.Name}, which this test does not stand in for.");
        }
    }

    private static void Copy(OpenIddictApplicationDescriptor from, OpenIddictApplicationDescriptor to)
    {
        to.ClientId = from.ClientId;
        to.ClientSecret = from.ClientSecret;
        to.ClientType = from.ClientType;
        to.ApplicationType = from.ApplicationType;
        to.ConsentType = from.ConsentType;
        to.DisplayName = from.DisplayName;
        Replace(to.RedirectUris, from.RedirectUris);
        Replace(to.PostLogoutRedirectUris, from.PostLogoutRedirectUris);
        Replace(to.Permissions, from.Permissions);
        Replace(to.Requirements, from.Requirements);
    }

    private static void Replace<T>(HashSet<T> target, HashSet<T> source)
    {
        var values = source.ToArray();
        target.Clear();
        target.UnionWith(values);
    }
}
