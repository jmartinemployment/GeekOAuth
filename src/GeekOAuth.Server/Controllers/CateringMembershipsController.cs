using GeekOAuth.Abstractions.Repositories;
using GeekOAuth.Abstractions.Security;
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
public class CateringMembershipsController(IBusinessMembershipRepository memberships, IUserRepository users) : ControllerBase
{
    public const string CallerClientId = "geekapi";
    public const string RequiredScope = "internal.api";

    public sealed record GrantRequest(IReadOnlyList<string>? Scopes);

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

    private bool IsGeekApi() =>
        User.HasScope(RequiredScope)
        && string.Equals(User.GetClaim(Claims.ClientId), CallerClientId, StringComparison.Ordinal);
}
