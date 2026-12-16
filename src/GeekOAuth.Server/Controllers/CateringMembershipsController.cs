using System.Security.Cryptography;
using GeekOAuth.Abstractions.Repositories;
using GeekOAuth.Abstractions.Security;
using GeekOAuth.Pages.Business;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace GeekOAuth.Controllers;

/// <summary>
/// Internal: GeekAPI records a Geek-Cater membership after it creates a business, so the creator holds catering.admin from the first
/// token. Only the geekapi machine client with internal.api may call it. GeekOAuth never calls GeekAPI; it stores what it is told.
/// </summary>
[ApiController]
[Route("api/internal/catering/businesses/{businessId:guid}/members/{userId}")]
[Authorize(AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme)]
public class CateringMembershipsController(IBusinessMembershipRepository memberships, IUserRepository users, TimeProvider? clock = null) : ControllerBase
{
    public const string CallerClientId = "geekapi";
    public const string RequiredScope = "internal.api";

    public sealed record GrantRequest(IReadOnlyList<string>? Scopes);
    public sealed record CreateInvitationRequest(string? Email, IReadOnlyList<string>? Scopes, string? InvitedByUserId = null);

    /// <summary>Idempotent: the same call twice leaves one membership with these scopes. 404 when the person does not exist.</summary>
    [HttpPut]
    public async Task<IActionResult> Put(Guid businessId, string userId, [FromBody] GrantRequest? body)
    {
        if (!IsGeekApi()) return Forbid(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
        if (businessId == Guid.Empty) return BadRequest("A business is required.");
        var scopes = body?.Scopes ?? [];
        if (scopes.Count == 0 || scopes.Any(s => !CateringScopes.IsKnown(s)))
            return BadRequest($"Scopes must be one or more of: {string.Join(", ", CateringScopes.All)}.");
        if (await users.FindByIdAsync(userId) is null) return NotFound("That person does not exist.");

        var member = await memberships.UpsertAsync(userId, businessId, scopes, invitedByUserId: null);
        return Ok(new { member.UserId, member.BusinessId, member.Scopes, member.Status });
    }

    /// <summary>
    /// Adds catering.client to the person's membership, keeping any staff roles they hold; a new membership starts active. Geek-Cater
    /// calls it when a client is invited in or approved. Idempotent. 404 when the person does not exist.
    /// </summary>
    [HttpPut("client")]
    public async Task<IActionResult> PutClient(Guid businessId, string userId)
    {
        if (!IsGeekApi()) return Forbid(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
        if (businessId == Guid.Empty) return BadRequest("A business is required.");
        if (await users.FindByIdAsync(userId) is null) return NotFound("That person does not exist.");
        var existing = await memberships.FindAsync(userId, businessId);
        var member = await memberships.UpsertAsync(userId, businessId, [.. existing?.Scopes ?? [], CateringScopes.Client], existing?.InvitedByUserId);
        return Ok(new { member.UserId, member.BusinessId, member.Scopes, member.Status });
    }

    /// <summary>
    /// Takes catering.client away, keeping any staff roles; the membership goes when nothing is left. Idempotent: 204 either way.
    /// </summary>
    [HttpDelete("client")]
    public async Task<IActionResult> DeleteClient(Guid businessId, string userId)
    {
        if (!IsGeekApi()) return Forbid(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
        var existing = await memberships.FindAsync(userId, businessId);
        if (existing is null || !existing.Scopes.Contains(CateringScopes.Client)) return NoContent();
        var rest = existing.Scopes.Where(s => s != CateringScopes.Client).ToList();
        if (rest.Count == 0) await memberships.RemoveAsync(userId, businessId);
        else await memberships.UpsertAsync(userId, businessId, rest, existing.InvitedByUserId);
        return NoContent();
    }

    /// <summary>
    /// Internal: creates a single-use 7-day staff invitation (for scripted SaaS provisioning or SuperUser onboarding).
    /// Returns the raw token once so GeekAPI can include the accept URL in its onboarding email; only its SHA-256 hash is stored.
    /// </summary>
    [HttpPost("/api/internal/catering/businesses/{businessId:guid}/invitations")]
    public async Task<IActionResult> CreateInvitation(Guid businessId, [FromBody] CreateInvitationRequest? body)
    {
        if (!IsGeekApi()) return Forbid(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
        if (businessId == Guid.Empty) return BadRequest("A business is required.");
        var email = (body?.Email ?? string.Empty).Trim();
        if (email.Length is 0 or > 254 || !email.Contains('@', StringComparison.Ordinal))
            return BadRequest("A valid email address is required.");
        var scopes = (body?.Scopes ?? []).Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()).Distinct(StringComparer.Ordinal).ToList();
        if (scopes.Count == 0 || scopes.Any(s => !CateringScopes.IsStaff(s)))
            return BadRequest($"Scopes must be one or more staff roles: {string.Join(", ", CateringScopes.Staff)}.");

        var token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var now = (clock ?? TimeProvider.System).GetUtcNow().UtcDateTime;
        var expiresAt = now + MembersModel.InvitationLifetime;
        var invitedBy = string.IsNullOrWhiteSpace(body?.InvitedByUserId) ? "system:saas" : body.InvitedByUserId.Trim();
        var invitation = await memberships.CreateInvitationAsync(
            businessId,
            email.ToUpperInvariant(),
            scopes,
            MembersModel.Hash(token),
            expiresAt,
            invitedBy);

        return Created(
            $"/Business/Invite?token={Uri.EscapeDataString(token)}",
            new { invitation.Id, invitation.BusinessId, Email = email, invitation.Scopes, Token = token, invitation.ExpiresAt });
    }

    private bool IsGeekApi() =>
        User.HasScope(RequiredScope)
        && string.Equals(User.GetClaim(Claims.ClientId), CallerClientId, StringComparison.Ordinal);
}
