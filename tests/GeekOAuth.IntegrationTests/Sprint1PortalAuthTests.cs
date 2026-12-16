using System.Security.Claims;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Repositories;
using GeekOAuth.Abstractions.Security;
using GeekOAuth.Controllers;
using GeekOAuth.IntegrationTests.Helpers;
using GeekOAuth.Pages.Business;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace GeekOAuth.IntegrationTests;

public sealed class Sprint1PortalAuthTests
{
    private static readonly Guid BusinessId = Guid.Parse("c0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11");

    [Fact]
    public void Predefined_roles_and_catering_scopes_include_superuser_geekpos_admin_and_demo()
    {
        Assert.Contains(GeekRoles.SuperUser, GeekRoles.Names);
        Assert.Contains(GeekRoles.GeekPosAdmin, GeekRoles.Names);
        Assert.Contains(CateringScopes.Demo, CateringScopes.All);
        Assert.DoesNotContain(CateringScopes.Demo, CateringScopes.Staff);
        Assert.Equal("Portal Admin", CateringScopes.Label(CateringScopes.Admin));
        Assert.NotEmpty(CateringScopes.Describe(CateringScopes.Admin));
    }

    [Fact]
    public void Catering_membership_claims_are_gated_to_catering_scopes()
    {
        Assert.False(AuthorizationController.HasCateringScope(["openid", "profile", "email", "geekcrm.manage"]));
        Assert.False(AuthorizationController.HasCateringScope(["openid", "pos.admin", "roles"]));
        Assert.True(AuthorizationController.HasCateringScope(["openid", "catering.admin"]));
        Assert.True(AuthorizationController.HasCateringScope(["openid", "catering.client"]));
        Assert.True(AuthorizationController.HasCateringScope(["openid", "catering.demo"]));
    }

    [Fact]
    public async Task Accepting_staff_invitation_preserves_client_scope_and_reactivates_suspended_member()
    {
        var accounts = new TestAccounts();
        var store = accounts.Resolve<IBusinessMembershipRepository>();
        var admin = await accounts.AddUserAsync("admin@test.local");
        var user = await accounts.AddUserAsync("buyer@test.local");

        await store.UpsertAsync(user.Id, BusinessId, [CateringScopes.Client], null);
        await store.SetStatusAsync(user.Id, BusinessId, BusinessMemberStatus.Suspended);

        var hash = MembersModel.Hash("invite-token-" + Guid.NewGuid());
        var now = DateTime.UtcNow;
        await store.CreateInvitationAsync(BusinessId, user.NormalizedEmail!, [CateringScopes.Sales], hash, now.AddDays(7), admin.Id);

        Assert.True(await store.AcceptInvitationAsync(hash, user.Id, now));
        var updated = await store.FindAsync(user.Id, BusinessId);
        Assert.NotNull(updated);
        Assert.Equal(BusinessMemberStatus.Active, updated!.Status);
        Assert.Contains(CateringScopes.Client, updated.Scopes);
        Assert.Contains(CateringScopes.Sales, updated.Scopes);
    }

    [Fact]
    public async Task Internal_invitation_endpoint_requires_geekapi_and_creates_single_use_invite()
    {
        var accounts = new TestAccounts();
        var store = accounts.Resolve<IBusinessMembershipRepository>();
        var controller = new CateringMembershipsController(store, accounts.Repository);

        static ClaimsPrincipal Principal(string clientId, string scope)
        {
            var identity = new ClaimsIdentity("test");
            identity.AddClaim(new Claim(Claims.ClientId, clientId));
            identity.SetScopes([scope]);
            return new ClaimsPrincipal(identity);
        }

        controller.ControllerContext = new ControllerContext
        {
            HttpContext = new DefaultHttpContext { User = Principal("geek-pos", "internal.api") },
        };
        var forbidden = await controller.CreateInvitation(BusinessId, new("owner@acme.test", [CateringScopes.Admin]));
        Assert.IsType<ForbidResult>(forbidden);

        controller.ControllerContext = new ControllerContext
        {
            HttpContext = new DefaultHttpContext { User = Principal("geekapi", "internal.api") },
        };
        var created = await controller.CreateInvitation(BusinessId, new("owner@acme.test", [CateringScopes.Admin]));
        var result = Assert.IsType<CreatedResult>(created);
        Assert.NotNull(result.Value);
        var pending = await store.ListPendingInvitationsAsync(BusinessId, DateTime.UtcNow);
        Assert.Single(pending);
        Assert.Equal("OWNER@ACME.TEST", pending[0].Email);
        Assert.Equal([CateringScopes.Admin], pending[0].Scopes);
    }

    [Fact]
    public async Task SuperUser_can_open_business_members_page_with_friendly_business_name()
    {
        var accounts = new TestAccounts();
        await accounts.Repository.EnsureRolesAsync(GeekRoles.Names);
        var superUser = await accounts.AddUserAsync("super@test.local");
        await accounts.Repository.AddToRoleAsync(superUser.Id, "SUPERUSER");

        var page = accounts.Page<MembersModel>(superUser);
        page.BusinessId = BusinessId;
        page.BusinessName = "Brickell Table Catering";

        Assert.IsType<PageResult>(await page.OnGetAsync());
        Assert.False(page.Refused);
        Assert.True(page.IsPlatformAdmin);
        Assert.Equal("Brickell Table Catering", page.DisplayBusinessName);
    }
}
