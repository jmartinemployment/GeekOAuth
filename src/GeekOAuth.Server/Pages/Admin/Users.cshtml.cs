using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Repositories;
using GeekOAuth.Abstractions.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Serilog;

namespace GeekOAuth.Pages.Admin;

/// <summary>
/// Every account and the roles it holds, as tick boxes, with a Save per account. Only an admin may open it or save: that is asked of
/// the store on every request, never read from the sign-in cookie, so taking admin away takes effect at once. Nobody can take admin
/// away from themselves, so there is always one admin left to open this page.
/// </summary>
[Authorize]
public class UsersModel(UserManager<ApplicationUser> userManager, IUserRepository users) : PageModel
{
    public const string StatusTempDataKey = "AdminUsersStatus";
    public const string ErrorTempDataKey = "AdminUsersError";

    // Production logs Information only for GeekOAuth's own sources (appsettings.Production.json); this is one.
    private static readonly Serilog.ILogger RoleLog = Log.ForContext<UsersModel>();

    public IReadOnlyList<GeekRole> Roles => GeekRoles.All;
    public IReadOnlyList<AccountRow> Accounts { get; private set; } = [];

    /// <summary>True when a signed-in account that is not an admin asked for the page; it is then answered with 403.</summary>
    public bool Refused { get; private set; }

    public string? StatusMessage { get; private set; }
    public string? ErrorMessage { get; private set; }

    /// <summary>The account whose Save was pressed.</summary>
    [BindProperty] public string? UserId { get; set; }

    /// <summary>The roles ticked on that account's row; a role left unticked is taken away.</summary>
    [BindProperty] public List<string> Ticked { get; set; } = [];

    public async Task<IActionResult> OnGetAsync()
    {
        var admin = await userManager.GetUserAsync(User);
        if (admin is null) return RedirectToPage("/Account/Login");
        if (!await IsPlatformAdminAsync(admin)) return Refuse();

        StatusMessage = TempData[StatusTempDataKey] as string;
        ErrorMessage = TempData[ErrorTempDataKey] as string;
        await LoadAsync(admin);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var admin = await userManager.GetUserAsync(User);
        if (admin is null) return RedirectToPage("/Account/Login");
        if (!await IsPlatformAdminAsync(admin)) return Refuse();

        var account = string.IsNullOrEmpty(UserId) ? null : await users.FindByIdAsync(UserId);
        if (account is null)
        {
            TempData[ErrorTempDataKey] = "That account no longer exists.";
            return RedirectToPage();
        }

        var held = (await users.GetRolesAsync(account.Id)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var ticked = Ticked.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var give = GeekRoles.Names.Where(role => ticked.Contains(role) && !held.Contains(role)).ToList();
        var takeAway = GeekRoles.Names.Where(role => !ticked.Contains(role) && held.Contains(role)).ToList();
        var who = account.Email ?? account.UserName ?? account.Id;

        if (account.Id == admin.Id && takeAway.Contains(GeekRoles.Admin))
        {
            TempData[ErrorTempDataKey] = "You can't take admin away from yourself. Another admin can. Nothing was changed.";
            return RedirectToPage();
        }
        if (account.Id == admin.Id && takeAway.Contains(GeekRoles.SuperUser))
        {
            TempData[ErrorTempDataKey] = "You can't take superuser away from yourself. Another admin can. Nothing was changed.";
            return RedirectToPage();
        }

        foreach (var role in give)
        {
            await users.AddToRoleAsync(account.Id, userManager.NormalizeName(role));
            RoleLog.Information("Role {Role} given to {UserEmail} ({UserId}) by admin {AdminEmail} ({AdminId})",
                role, account.Email, account.Id, admin.Email, admin.Id);
        }

        foreach (var role in takeAway)
        {
            await users.RemoveFromRoleAsync(account.Id, userManager.NormalizeName(role));
            RoleLog.Information("Role {Role} taken from {UserEmail} ({UserId}) by admin {AdminEmail} ({AdminId})",
                role, account.Email, account.Id, admin.Email, admin.Id);
        }

        TempData[StatusTempDataKey] = (give.Count, takeAway.Count) switch
        {
            (0, 0) => $"Nothing changed for {who}.",
            (_, 0) => $"{who} now has {string.Join(" and ", give)}.",
            (0, _) => $"{who} no longer has {string.Join(" or ", takeAway)}.",
            _ => $"{who} now has {string.Join(" and ", give)}, and no longer has {string.Join(" or ", takeAway)}.",
        };
        return RedirectToPage();
    }

    private async Task<bool> IsPlatformAdminAsync(ApplicationUser user) =>
        await userManager.IsInRoleAsync(user, GeekRoles.Admin)
        || await userManager.IsInRoleAsync(user, GeekRoles.SuperUser);

    private PageResult Refuse()
    {
        Refused = true;
        Response.StatusCode = StatusCodes.Status403Forbidden;
        return Page();
    }

    private async Task LoadAsync(ApplicationUser admin)
    {
        var roles = (await users.GetAllUserRolesAsync()).ToLookup(row => row.UserId, row => row.RoleName);
        Accounts = [.. (await users.ListUsersAsync()).Select(user => new AccountRow(
            user.Id,
            user.Email ?? user.UserName ?? user.Id,
            NameOf(user),
            user.EmailConfirmed,
            roles[user.Id].ToHashSet(StringComparer.OrdinalIgnoreCase),
            user.Id == admin.Id))];
    }

    private static string? NameOf(ApplicationUser user)
    {
        var name = $"{user.FirstName} {user.LastName}".Trim();
        if (name.Length > 0) return name;
        return string.IsNullOrWhiteSpace(user.DisplayName) ? null : user.DisplayName.Trim();
    }

    /// <summary>One account as the page lists it.</summary>
    public sealed record AccountRow(string Id, string Email, string? Name, bool EmailConfirmed, IReadOnlySet<string> Roles, bool IsYou)
    {
        public bool Has(string role) => Roles.Contains(role);
    }
}
