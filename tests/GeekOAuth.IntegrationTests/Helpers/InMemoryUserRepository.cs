using System.Reflection;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Repositories;

namespace GeekOAuth.IntegrationTests.Helpers;

/// <summary>
/// The repository calls the admin page and the grant-role command make, answered from an <see cref="InMemoryUsers"/>, so they see
/// the same accounts and roles as the UserManager over it. Anything else throws, so a new call shows up here.
/// </summary>
public class InMemoryUserRepository : DispatchProxy
{
    private InMemoryUsers _users = null!;

    internal static IUserRepository Over(InMemoryUsers users)
    {
        var repository = Create<IUserRepository, InMemoryUserRepository>();
        ((InMemoryUserRepository)(object)repository)._users = users;
        return repository;
    }

    protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
    {
        var a = args!;
        switch (targetMethod!.Name)
        {
            case nameof(IUserRepository.FindByIdAsync):
                return Task.FromResult(_users.All.FirstOrDefault(u => u.Id == (string)a[0]!));
            case nameof(IUserRepository.FindByEmailAsync):
                return Task.FromResult(_users.All.FirstOrDefault(u => u.NormalizedEmail == (string)a[0]!));
            case nameof(IUserRepository.ListUsersAsync):
                return Task.FromResult<IReadOnlyList<ApplicationUser>>(
                    [.. _users.All.OrderBy(u => u.NormalizedEmail is null).ThenBy(u => u.NormalizedEmail, StringComparer.Ordinal).ThenBy(u => u.Id, StringComparer.Ordinal)]);
            case nameof(IUserRepository.GetAllUserRolesAsync):
                return Task.FromResult(_users.AllUserRoles());
            case nameof(IUserRepository.EnsureRolesAsync):
                _users.EnsureRoles((IEnumerable<string>)a[0]!);
                return Task.CompletedTask;
            case nameof(IUserRepository.RoleExistsAsync):
                return Task.FromResult(_users.RoleExists((string)a[0]!));
            case nameof(IUserRepository.GetRolesAsync):
                return Task.FromResult(_users.RolesOf((string)a[0]!));
            case nameof(IUserRepository.IsInRoleAsync):
                return Task.FromResult(_users.IsInRole((string)a[0]!, (string)a[1]!));
            case nameof(IUserRepository.AddToRoleAsync):
                try
                {
                    _users.AddToRole((string)a[0]!, (string)a[1]!);
                    return Task.CompletedTask;
                }
                catch (InvalidOperationException ex)
                {
                    return Task.FromException(ex);
                }
            case nameof(IUserRepository.RemoveFromRoleAsync):
                _users.RemoveFromRole((string)a[0]!, (string)a[1]!);
                return Task.CompletedTask;
            default:
                throw new NotSupportedException($"{targetMethod.Name} is not used by the admin page or the grant-role command.");
        }
    }
}
