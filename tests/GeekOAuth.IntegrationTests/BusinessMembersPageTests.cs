using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Repositories;
using GeekOAuth.Abstractions.Security;
using GeekOAuth.IntegrationTests.Helpers;
using GeekOAuth.Pages.Business;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace GeekOAuth.IntegrationTests;

// No Docker needed: a Geek-Cater business's People page over accounts and memberships held in memory.
public sealed class BusinessMembersPageTests
{
    private static readonly Guid Business = Guid.Parse("c0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11");

    private static async Task<(TestAccounts Accounts, IBusinessMembershipRepository Store)> SetUpAsync()
    {
        var accounts = new TestAccounts();
        await accounts.Repository.EnsureRolesAsync(GeekRoles.Names);
        return (accounts, accounts.Resolve<IBusinessMembershipRepository>());
    }

    private static MembersModel Page(TestAccounts accounts, ApplicationUser signedIn, string? target = null, params string[] ticked)
    {
        var page = accounts.Page<MembersModel>(signedIn);
        page.BusinessId = Business;
        page.UserId = target;
        page.Ticked = [.. ticked];
        return page;
    }

    [Fact]
    public async Task Someone_who_is_neither_a_business_admin_nor_a_platform_admin_is_refused()
    {
        var (accounts, store) = await SetUpAsync();
        var cook = await accounts.AddUserAsync("cook@test.local");
        await store.UpsertAsync(cook.Id, Business, [CateringScopes.Kitchen], null);

        var page = Page(accounts, cook);
        Assert.IsType<PageResult>(await page.OnGetAsync());
        Assert.Equal(403, page.Response.StatusCode);
        Assert.Empty(page.Members);
    }

    [Fact]
    public async Task A_platform_admin_opens_a_business_with_no_members_and_adds_its_admin()
    {
        var (accounts, store) = await SetUpAsync();
        var platform = await accounts.AddUserAsync("platform@test.local");
        await accounts.Repository.AddToRoleAsync(platform.Id, "ADMIN");
        var owner = await accounts.AddUserAsync("owner@test.local");

        var open = Page(accounts, platform);
        Assert.IsType<PageResult>(await open.OnGetAsync());
        Assert.True(open.IsPlatformAdmin);

        var add = Page(accounts, platform, null, CateringScopes.Admin);
        add.Email = "owner@test.local";
        await add.OnPostAddAsync();
        Assert.Equal([CateringScopes.Admin], (await store.FindAsync(owner.Id, Business))!.Scopes);
    }

    [Fact]
    public async Task A_business_admin_cannot_add_directly_and_cannot_remove_suspend_or_demote_themselves()
    {
        var (accounts, store) = await SetUpAsync();
        var owner = await accounts.AddUserAsync("owner@test.local");
        await accounts.AddUserAsync("someone@test.local");
        await store.UpsertAsync(owner.Id, Business, [CateringScopes.Admin], null);

        var add = Page(accounts, owner, null, CateringScopes.Sales);
        add.Email = "someone@test.local";
        await add.OnPostAddAsync();
        Assert.Single(await store.ListForBusinessAsync(Business));

        await Page(accounts, owner, owner.Id).OnPostRemoveAsync();
        await Page(accounts, owner, owner.Id).OnPostSuspendAsync();
        await Page(accounts, owner, owner.Id, CateringScopes.Sales).OnPostSaveAsync();
        var still = (await store.FindAsync(owner.Id, Business))!;
        Assert.Equal(BusinessMemberStatus.Active, still.Status);
        Assert.Equal([CateringScopes.Admin], still.Scopes);
    }

    [Fact]
    public async Task Only_a_platform_admin_can_remove_or_suspend_a_businesss_last_active_admin()
    {
        var (accounts, store) = await SetUpAsync();
        var platform = await accounts.AddUserAsync("platform@test.local");
        await accounts.Repository.AddToRoleAsync(platform.Id, "ADMIN");
        var owner = await accounts.AddUserAsync("owner@test.local");
        await store.UpsertAsync(owner.Id, Business, [CateringScopes.Admin], null);

        await Page(accounts, platform, owner.Id).OnPostSuspendAsync();
        Assert.Equal(BusinessMemberStatus.Suspended, (await store.FindAsync(owner.Id, Business))!.Status);

        await Page(accounts, platform, owner.Id).OnPostRestoreAsync();
        Assert.Equal(BusinessMemberStatus.Active, (await store.FindAsync(owner.Id, Business))!.Status);

        await Page(accounts, platform, owner.Id).OnPostRemoveAsync();
        Assert.Null(await store.FindAsync(owner.Id, Business));
    }

    [Fact]
    public async Task A_business_admin_manages_another_members_scopes()
    {
        var (accounts, store) = await SetUpAsync();
        var owner = await accounts.AddUserAsync("owner@test.local");
        var cook = await accounts.AddUserAsync("cook@test.local");
        await store.UpsertAsync(owner.Id, Business, [CateringScopes.Admin], null);
        await store.UpsertAsync(cook.Id, Business, [CateringScopes.Kitchen], null);

        await Page(accounts, owner, cook.Id, CateringScopes.Kitchen, CateringScopes.Driver).OnPostSaveAsync();
        Assert.Equal([CateringScopes.Kitchen, CateringScopes.Driver], (await store.FindAsync(cook.Id, Business))!.Scopes);

        await Page(accounts, owner, cook.Id).OnPostSuspendAsync();
        Assert.Equal(BusinessMemberStatus.Suspended, (await store.FindAsync(cook.Id, Business))!.Status);
    }
}
