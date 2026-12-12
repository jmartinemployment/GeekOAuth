using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Repositories;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Serilog;

namespace GeekOAuth.Pages.Business;

/// <summary>
/// Accepting an invitation to a Geek-Cater business. The person signs in (or registers) with the invited address, which must be
/// confirmed, and accepts once. The token works once and expires in 7 days.
/// </summary>
[Authorize]
public class InviteModel(UserManager<ApplicationUser> userManager, IBusinessMembershipRepository memberships, TimeProvider clock) : PageModel
{
    private static readonly Serilog.ILogger Audit = Log.ForContext<InviteModel>();

    [BindProperty(SupportsGet = true)] public string? Token { get; set; }

    public string? Problem { get; private set; }
    public bool Accepted { get; private set; }
    public string? InvitedEmail { get; private set; }

    public async Task<IActionResult> OnGetAsync()
    {
        var (_, problem, invitation) = await CheckAsync();
        Problem = problem;
        InvitedEmail = invitation?.Email;
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var (user, problem, invitation) = await CheckAsync();
        if (problem is not null || user is null || invitation is null)
        {
            Problem = problem ?? "This invitation can't be used.";
            return Page();
        }
        if (!await memberships.AcceptInvitationAsync(MembersModel.Hash(Token!), user.Id, clock.GetUtcNow().UtcDateTime))
        {
            Problem = "This invitation was already used, withdrawn, or has expired.";
            return Page();
        }
        Audit.Information("Business {BusinessId}: invitation accepted by {UserId}", invitation.BusinessId, user.Id);
        Accepted = true;
        return Page();
    }

    private async Task<(ApplicationUser? User, string? Problem, BusinessInvitation? Invitation)> CheckAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null) return (null, "Sign in to accept this invitation.", null);
        if (string.IsNullOrEmpty(Token)) return (user, "This invitation link is incomplete.", null);
        var invitation = await memberships.FindInvitationByTokenHashAsync(MembersModel.Hash(Token));
        var now = clock.GetUtcNow().UtcDateTime;
        if (invitation is null || invitation.AcceptedAt is not null || invitation.RevokedAt is not null || invitation.ExpiresAt <= now)
            return (user, "This invitation was already used, withdrawn, or has expired.", invitation);
        if (!string.Equals(user.NormalizedEmail, invitation.Email, StringComparison.Ordinal))
            return (user, "This invitation was sent to a different email address. Sign in with that address to accept it.", invitation);
        if (!user.EmailConfirmed)
            return (user, "Confirm your email address first, then open this link again.", invitation);
        return (user, null, invitation);
    }
}
