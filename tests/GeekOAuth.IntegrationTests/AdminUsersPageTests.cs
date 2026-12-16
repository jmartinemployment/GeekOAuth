using System.Reflection;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Security;
using GeekOAuth.IntegrationTests.Helpers;
using GeekOAuth.Pages.Admin;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace GeekOAuth.IntegrationTests;

// No Docker needed: the Accounts page (/Admin/Users) over users and roles held in memory, with the real UserManager.
public sealed class AdminUsersPageTests
{
    private static async Task<(TestAccounts Accounts, ApplicationUser Admin)> WithAdminAsync()
    {
        var accounts = new TestAccounts();
        await accounts.Repository.EnsureRolesAsync(GeekRoles.Names);
        var admin = await accounts.AddUserAsync("admin@test.local");
        await accounts.Repository.AddToRoleAsync(admin.Id, "ADMIN");
        return (accounts, admin);
    }

    private static async Task<IList<string>> RolesOf(TestAccounts accounts, ApplicationUser user) =>
        await accounts.Repository.GetRolesAsync(user.Id);

    private static UsersModel Saving(TestAccounts accounts, ApplicationUser signedIn, ApplicationUser account, params string[] ticked)
    {
        var page = accounts.Page<UsersModel>(signedIn);
        page.UserId = account.Id;
        page.Ticked = [.. ticked];
        return page;
    }

    [Fact]
    public void Someone_not_signed_in_is_sent_to_sign_in()
    {
        // [Authorize] sends a request with no sign-in to the cookie's LoginPath, /Account/Login, with the page as ReturnUrl.
        Assert.NotNull(typeof(UsersModel).GetCustomAttribute<AuthorizeAttribute>());
        Assert.Null(typeof(UsersModel).GetCustomAttribute<AllowAnonymousAttribute>());
    }

    [Fact]
    public async Task An_account_that_is_not_an_admin_is_answered_403_and_sees_no_account()
    {
        var (accounts, _) = await WithAdminAsync();
        var someone = await accounts.AddUserAsync("someone@test.local");
        var page = accounts.Page<UsersModel>(someone);

        var result = await page.OnGetAsync();

        Assert.IsType<PageResult>(result);
        Assert.Equal(403, page.Response.StatusCode);
        Assert.True(page.Refused);
        Assert.Empty(page.Accounts);
    }

    [Fact]
    public async Task An_account_that_is_not_an_admin_cannot_give_itself_a_role_by_posting()
    {
        var (accounts, _) = await WithAdminAsync();
        var someone = await accounts.AddUserAsync("someone@test.local");
        var page = Saving(accounts, someone, someone, GeekRoles.Admin, GeekRoles.Operator);

        var result = await page.OnPostAsync();

        Assert.IsType<PageResult>(result);
        Assert.Equal(403, page.Response.StatusCode);
        Assert.Empty(await RolesOf(accounts, someone));
    }

    [Fact]
    public async Task Admin_is_asked_of_the_store_on_every_request_so_taking_it_away_closes_the_page_at_once()
    {
        var (accounts, admin) = await WithAdminAsync();
        var other = await accounts.AddUserAsync("other@test.local");
        await accounts.Repository.AddToRoleAsync(other.Id, "ADMIN");
        Assert.IsType<PageResult>(await accounts.Page<UsersModel>(other).OnGetAsync());

        await Saving(accounts, admin, other).OnPostAsync();

        var page = accounts.Page<UsersModel>(other);
        await page.OnGetAsync();
        Assert.Equal(403, page.Response.StatusCode);
    }

    [Fact]
    public async Task An_admin_sees_every_account_by_email_with_its_name_and_its_roles_ticked()
    {
        var (accounts, admin) = await WithAdminAsync();
        var zoe = await accounts.AddUserAsync("zoe@test.local");
        zoe.DisplayName = "Zo";
        var bob = await accounts.AddUserAsync("Bob@test.local");
        bob.FirstName = "Bob";
        bob.LastName = "Builder";
        bob.EmailConfirmed = true;
        await accounts.Repository.AddToRoleAsync(bob.Id, "OPERATOR");
        var page = accounts.Page<UsersModel>(admin);

        Assert.IsType<PageResult>(await page.OnGetAsync());

        Assert.Equal(200, page.Response.StatusCode);
        Assert.Equal(["admin@test.local", "Bob@test.local", "zoe@test.local"], page.Accounts.Select(a => a.Email));
        var (you, b, z) = (page.Accounts[0], page.Accounts[1], page.Accounts[2]);
        Assert.True(you.IsYou);
        Assert.True(you.Has(GeekRoles.Admin));
        Assert.False(you.Has(GeekRoles.Operator));
        Assert.Equal("Bob Builder", b.Name);
        Assert.True(b.EmailConfirmed);
        Assert.True(b.Has(GeekRoles.Operator));
        Assert.False(b.IsYou);
        Assert.Equal("Zo", z.Name);
        Assert.False(z.EmailConfirmed);
        Assert.Empty(z.Roles);
        Assert.Equal(GeekRoles.Names, page.Roles.Select(r => r.Name));
    }

    [Fact]
    public async Task An_admin_gives_a_role_and_takes_it_away()
    {
        var (accounts, admin) = await WithAdminAsync();
        var jeff = await accounts.AddUserAsync("jeff@test.local");

        var giving = Saving(accounts, admin, jeff, GeekRoles.Operator);
        Assert.IsType<RedirectToPageResult>(await giving.OnPostAsync());
        Assert.Equal([GeekRoles.Operator], await RolesOf(accounts, jeff));
        Assert.Equal("jeff@test.local now has operator.", giving.TempData[UsersModel.StatusTempDataKey]);

        var takingAway = Saving(accounts, admin, jeff);
        Assert.IsType<RedirectToPageResult>(await takingAway.OnPostAsync());
        Assert.Empty(await RolesOf(accounts, jeff));
        Assert.Equal("jeff@test.local no longer has operator.", takingAway.TempData[UsersModel.StatusTempDataKey]);
    }

    [Fact]
    public async Task Saving_a_row_as_it_is_changes_nothing_and_says_so()
    {
        var (accounts, admin) = await WithAdminAsync();
        var jeff = await accounts.AddUserAsync("jeff@test.local");

        var page = Saving(accounts, admin, jeff);
        await page.OnPostAsync();

        Assert.Empty(await RolesOf(accounts, jeff));
        Assert.Equal("Nothing changed for jeff@test.local.", page.TempData[UsersModel.StatusTempDataKey]);
    }

    [Fact]
    public async Task An_admin_cannot_take_admin_away_from_themselves_and_nothing_else_on_the_row_changes()
    {
        var (accounts, admin) = await WithAdminAsync();

        var page = Saving(accounts, admin, admin, GeekRoles.Operator);
        Assert.IsType<RedirectToPageResult>(await page.OnPostAsync());

        Assert.Equal([GeekRoles.Admin], await RolesOf(accounts, admin));
        Assert.Equal("You can't take admin away from yourself. Another admin can. Nothing was changed.",
            page.TempData[UsersModel.ErrorTempDataKey]);
        Assert.Null(page.TempData[UsersModel.StatusTempDataKey]);
    }

    [Fact]
    public async Task An_admin_may_give_themselves_another_role_while_keeping_admin()
    {
        var (accounts, admin) = await WithAdminAsync();

        await Saving(accounts, admin, admin, GeekRoles.Admin, GeekRoles.Operator).OnPostAsync();

        Assert.Equal([GeekRoles.Admin, GeekRoles.Operator], (await RolesOf(accounts, admin)).Order());
    }

    [Fact]
    public async Task An_admin_can_take_admin_away_from_another_admin()
    {
        var (accounts, admin) = await WithAdminAsync();
        var other = await accounts.AddUserAsync("other@test.local");
        await accounts.Repository.AddToRoleAsync(other.Id, "ADMIN");

        await Saving(accounts, admin, other).OnPostAsync();

        Assert.Empty(await RolesOf(accounts, other));
    }

    [Fact]
    public async Task A_ticked_name_that_is_not_a_role_is_ignored()
    {
        var (accounts, admin) = await WithAdminAsync();
        var jeff = await accounts.AddUserAsync("jeff@test.local");

        await Saving(accounts, admin, jeff, "nonexistent-role", GeekRoles.Operator).OnPostAsync();

        Assert.Equal([GeekRoles.Operator], await RolesOf(accounts, jeff));
    }

    [Fact]
    public async Task Saving_an_account_that_is_gone_says_so()
    {
        var (accounts, admin) = await WithAdminAsync();
        var page = accounts.Page<UsersModel>(admin);
        page.UserId = "no-such-id";
        page.Ticked = [GeekRoles.Operator];

        Assert.IsType<RedirectToPageResult>(await page.OnPostAsync());

        Assert.Equal("That account no longer exists.", page.TempData[UsersModel.ErrorTempDataKey]);
    }

    [Fact]
    public void The_defined_roles_each_have_a_line_saying_what_they_do()
    {
        // GeekAPI reads "operator" and "superuser", and Geek-POS reads "geek-pos.admin" from the token's role claim.
        Assert.Equal(["admin", "superuser", "operator", "geek-pos.admin"], GeekRoles.Names);
        Assert.All(GeekRoles.All, role => Assert.False(string.IsNullOrWhiteSpace(role.Description)));
    }
}
