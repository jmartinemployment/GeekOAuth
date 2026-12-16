using System.Security.Cryptography;
using System.Text;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Repositories;
using GeekOAuth.Abstractions.Security;
using GeekOAuth.Abstractions.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Serilog;

namespace GeekOAuth.Pages.Business;

/// <summary>
/// A Geek-Cater business's people (P1.2). Opened by an active member holding catering.admin in this business, or by a GeekOAuth
/// platform admin (<see cref="GeekRoles.Admin"/>, checked as /Admin/Users checks it) to recover a business: add an account, restore a
/// suspended member, or change scopes. Both are asked of the store on every request. The platform role opens this page only; it never
/// stands in for a catering_membership claim in GeekAPI.
/// A business never loses its last active catering.admin to a remove, a suspend, or a scope change, unless a platform admin does it.
/// A change reaches Geek-Cater at the person's next token renewal.
/// </summary>
[Authorize]
public class MembersModel(
    UserManager<ApplicationUser> userManager,
    IBusinessMembershipRepository memberships,
    IAuthEmailService mail,
    TimeProvider clock) : PageModel
{
    public static readonly TimeSpan InvitationLifetime = TimeSpan.FromDays(7);
    public const string StatusKey = "BusinessMembersStatus";
    public const string ErrorKey = "BusinessMembersError";
    private const string LastAdmin = "That would leave the business with no active catering.admin. A GeekOAuth admin can do it. Nothing was changed.";

    private static readonly Serilog.ILogger Audit = Log.ForContext<MembersModel>();

    [FromRoute] public Guid BusinessId { get; set; }
    [FromQuery] public string? BusinessName { get; set; }

    public string DisplayBusinessName =>
        string.IsNullOrWhiteSpace(BusinessName) ? "Geek-Cater Portal" : BusinessName.Trim()[..Math.Min(120, BusinessName.Trim().Length)];

    public IReadOnlyList<string> Scopes => CateringScopes.Staff;
    public IReadOnlyList<BusinessMember> Members { get; private set; } = [];
    public IReadOnlyList<BusinessInvitation> Pending { get; private set; } = [];
    public string? CurrentUserId { get; private set; }
    public bool IsPlatformAdmin { get; private set; }
    public bool Refused { get; private set; }
    public string? StatusMessage { get; private set; }
    public string? ErrorMessage { get; private set; }

    [BindProperty] public string? UserId { get; set; }
    [BindProperty] public List<string> Ticked { get; set; } = [];
    [BindProperty] public string? Email { get; set; }
    [BindProperty] public Guid InvitationId { get; set; }

    private sealed record Actor(ApplicationUser User, bool Platform);

    public async Task<IActionResult> OnGetAsync()
    {
        var actor = await ActorAsync();
        if (actor is null) return Refuse();
        StatusMessage = TempData[StatusKey] as string;
        ErrorMessage = TempData[ErrorKey] as string;
        CurrentUserId = actor.User.Id;
        IsPlatformAdmin = actor.Platform;
        // Staff only: clients are granted, approved and removed in Geek-Cater, which links each to their account.
        Members = (await memberships.ListForBusinessAsync(BusinessId)).Where(m => m.Scopes.Any(CateringScopes.IsStaff)).ToList();
        Pending = await memberships.ListPendingInvitationsAsync(BusinessId, clock.GetUtcNow().UtcDateTime);
        return Page();
    }

    public async Task<IActionResult> OnPostSaveAsync()
    {
        var actor = await ActorAsync();
        if (actor is null) return Refuse();
        var member = string.IsNullOrEmpty(UserId) ? null : await memberships.FindAsync(UserId, BusinessId);
        if (member is null) return Done(error: "That person is no longer in this business.");
        var scopes = Picked();
        if (scopes.Count == 0) return Done(error: "Tick at least one scope, or remove the person instead. Nothing was changed.");
        var losesAdmin = member.Scopes.Contains(CateringScopes.Admin) && !scopes.Contains(CateringScopes.Admin);
        if (losesAdmin && !actor.Platform)
        {
            if (member.UserId == actor.User.Id)
                return Done(error: "You can't take catering.admin away from yourself. Another admin can. Nothing was changed.");
            if (await IsLastActiveAdminAsync(member)) return Done(error: LastAdmin);
        }
        // A person who is also a client of the business keeps that; this page sets staff roles only.
        await memberships.UpsertAsync(member.UserId, BusinessId, [.. scopes, .. member.Scopes.Where(s => !CateringScopes.IsStaff(s))], member.InvitedByUserId);
        Record("scopes set", actor, member.UserId, scopes);
        return Done(status: $"{member.Email ?? member.UserId} now has {string.Join(", ", scopes)}.");
    }

    public async Task<IActionResult> OnPostRemoveAsync()
    {
        var actor = await ActorAsync();
        if (actor is null) return Refuse();
        var member = string.IsNullOrEmpty(UserId) ? null : await memberships.FindAsync(UserId, BusinessId);
        if (member is null) return Done(error: "That person is no longer in this business.");
        if (!actor.Platform)
        {
            if (member.UserId == actor.User.Id) return Done(error: "You can't remove yourself. Another admin can.");
            if (await IsLastActiveAdminAsync(member)) return Done(error: LastAdmin);
        }
        var client = member.Scopes.Where(s => !CateringScopes.IsStaff(s)).ToList();
        if (client.Count > 0) await memberships.UpsertAsync(member.UserId, BusinessId, client, member.InvitedByUserId);
        else if (!await memberships.RemoveAsync(member.UserId, BusinessId)) return Done(error: "That person is no longer in this business.");
        Record("removed", actor, member.UserId, member.Scopes);
        return Done(status: $"{member.Email ?? member.UserId} was removed.");
    }

    public async Task<IActionResult> OnPostSuspendAsync()
    {
        var actor = await ActorAsync();
        if (actor is null) return Refuse();
        var member = string.IsNullOrEmpty(UserId) ? null : await memberships.FindAsync(UserId, BusinessId);
        if (member is null) return Done(error: "That person is no longer in this business.");
        if (!actor.Platform)
        {
            if (member.UserId == actor.User.Id) return Done(error: "You can't suspend yourself. Another admin can.");
            if (await IsLastActiveAdminAsync(member)) return Done(error: LastAdmin);
        }
        await memberships.SetStatusAsync(member.UserId, BusinessId, BusinessMemberStatus.Suspended);
        Record("suspended", actor, member.UserId, member.Scopes);
        return Done(status: $"{member.Email ?? member.UserId} is suspended.");
    }

    public async Task<IActionResult> OnPostRestoreAsync()
    {
        var actor = await ActorAsync();
        if (actor is null) return Refuse();
        var member = string.IsNullOrEmpty(UserId) ? null : await memberships.FindAsync(UserId, BusinessId);
        if (member is null) return Done(error: "That person is no longer in this business.");
        await memberships.SetStatusAsync(member.UserId, BusinessId, BusinessMemberStatus.Active);
        Record("restored", actor, member.UserId, member.Scopes);
        return Done(status: $"{member.Email ?? member.UserId} is active again.");
    }

    /// <summary>Platform admins only: add an existing GeekOAuth account directly, for a business that has no admin left to invite anyone.</summary>
    public async Task<IActionResult> OnPostAddAsync()
    {
        var actor = await ActorAsync();
        if (actor is null) return Refuse();
        if (!actor.Platform) return Done(error: "Invite people by email instead.");
        var scopes = Picked();
        if (scopes.Count == 0) return Done(error: "Tick at least one scope for the person you add.");
        var account = string.IsNullOrWhiteSpace(Email) ? null : await userManager.FindByEmailAsync(Email.Trim());
        if (account is null) return Done(error: "No GeekOAuth account has that email address. Invite them instead.");
        var existing = await memberships.FindAsync(account.Id, BusinessId);
        await memberships.UpsertAsync(account.Id, BusinessId, [.. scopes, .. (existing?.Scopes ?? []).Where(s => !CateringScopes.IsStaff(s))], actor.User.Id);
        await memberships.SetStatusAsync(account.Id, BusinessId, BusinessMemberStatus.Active);
        Record("added", actor, account.Id, scopes);
        return Done(status: $"{account.Email} now has {string.Join(", ", scopes)}.");
    }

    public async Task<IActionResult> OnPostInviteAsync()
    {
        var actor = await ActorAsync();
        if (actor is null) return Refuse();
        var email = (Email ?? "").Trim();
        if (email.Length is 0 or > 254 || !email.Contains('@', StringComparison.Ordinal)) return Done(error: "Enter the email address to invite.");
        var scopes = Picked();
        if (scopes.Count == 0) return Done(error: "Tick at least one scope for the person you invite.");
        if (!mail.IsDeliveryAvailable) return Done(error: "Email can't be sent from here right now, so no invitation was made.");

        var token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var now = clock.GetUtcNow().UtcDateTime;
        await memberships.CreateInvitationAsync(BusinessId, userManager.NormalizeEmail(email), scopes, Hash(token), now + InvitationLifetime, actor.User.Id);
        var link = Url.Page("/Business/Invite", pageHandler: null, values: new { token }, protocol: Request.Scheme)!;
        await mail.SendBusinessInvitationAsync(email, link, HttpContext.RequestAborted);
        Audit.Information("Business {BusinessId}: invitation with {Scopes} sent by {ActorId} (platform admin: {Platform})",
            BusinessId, scopes, actor.User.Id, actor.Platform);
        return Done(status: $"Invitation sent to {email}.");
    }

    public async Task<IActionResult> OnPostRevokeAsync()
    {
        var actor = await ActorAsync();
        if (actor is null) return Refuse();
        var revoked = await memberships.RevokeInvitationAsync(BusinessId, InvitationId, clock.GetUtcNow().UtcDateTime);
        if (revoked)
            Audit.Information("Business {BusinessId}: invitation {InvitationId} withdrawn by {ActorId} (platform admin: {Platform})",
                BusinessId, InvitationId, actor.User.Id, actor.Platform);
        return revoked ? Done(status: "The invitation was withdrawn.") : Done(error: "That invitation was already used, withdrawn, or expired.");
    }

    /// <summary>SHA-256 of the emailed token; only the hash is stored.</summary>
    public static string Hash(string token) => Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    private List<string> Picked() => Ticked.Where(CateringScopes.IsStaff).Distinct(StringComparer.Ordinal).ToList();

    /// <summary>True when <paramref name="member"/> is the business's only active catering.admin.</summary>
    private async Task<bool> IsLastActiveAdminAsync(BusinessMember member)
    {
        if (member.Status != BusinessMemberStatus.Active || !member.Scopes.Contains(CateringScopes.Admin)) return false;
        var admins = (await memberships.ListForBusinessAsync(BusinessId))
            .Count(m => m.Status == BusinessMemberStatus.Active && m.Scopes.Contains(CateringScopes.Admin));
        return admins <= 1;
    }

    /// <summary>The business's own catering.admin, or a GeekOAuth platform admin; anyone else is refused.</summary>
    private async Task<Actor?> ActorAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null || BusinessId == Guid.Empty) return null;
        if (await userManager.IsInRoleAsync(user, GeekRoles.Admin) || await userManager.IsInRoleAsync(user, GeekRoles.SuperUser))
            return new Actor(user, Platform: true);
        var member = await memberships.FindAsync(user.Id, BusinessId);
        return member is { Status: BusinessMemberStatus.Active } && member.Scopes.Contains(CateringScopes.Admin) ? new Actor(user, Platform: false) : null;
    }

    private void Record(string action, Actor actor, string targetUserId, IEnumerable<string> scopes) =>
        Audit.Information("Business {BusinessId}: {TargetUserId} {Action} with {Scopes} by {ActorId} (platform admin: {Platform})",
            BusinessId, targetUserId, action, scopes, actor.User.Id, actor.Platform);

    private RedirectToPageResult Done(string? status = null, string? error = null)
    {
        if (status is not null) TempData[StatusKey] = status;
        if (error is not null) TempData[ErrorKey] = error;
        return RedirectToPage(new { BusinessId, BusinessName = string.IsNullOrWhiteSpace(BusinessName) ? null : BusinessName.Trim() });
    }

    private PageResult Refuse()
    {
        Refused = true;
        Response.StatusCode = StatusCodes.Status403Forbidden;
        return Page();
    }
}
