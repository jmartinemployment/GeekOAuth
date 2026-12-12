using GeekOAuth.Abstractions.Models;

namespace GeekOAuth.Abstractions.Repositories;

/// <summary>Who belongs to which Geek-Cater business, with which scopes, and the invitations that add people. GeekOAuth owns it.</summary>
public interface IBusinessMembershipRepository
{
    /// <summary>Creates the two tables where they are missing. Safe to run on every start.</summary>
    Task EnsureSchemaAsync();

    Task<BusinessMember?> FindAsync(string userId, Guid businessId);
    Task<IReadOnlyList<BusinessMember>> ListForUserAsync(string userId);
    Task<IReadOnlyList<BusinessMember>> ListForBusinessAsync(Guid businessId);

    /// <summary>Adds the person, or replaces their scopes when they already belong. Scopes outside <c>CateringScopes.All</c> are refused.</summary>
    Task<BusinessMember> UpsertAsync(string userId, Guid businessId, IReadOnlyCollection<string> scopes, string? invitedByUserId);

    Task<bool> SetStatusAsync(string userId, Guid businessId, string status);
    Task<bool> RemoveAsync(string userId, Guid businessId);

    /// <summary>Stores an invitation that expires at <paramref name="expiresAt"/>. <paramref name="tokenHash"/> is the SHA-256 of the emailed token.</summary>
    Task<BusinessInvitation> CreateInvitationAsync(Guid businessId, string normalizedEmail, IReadOnlyCollection<string> scopes, string tokenHash,
        DateTime expiresAt, string invitedByUserId);

    Task<BusinessInvitation?> FindInvitationByTokenHashAsync(string tokenHash);
    Task<IReadOnlyList<BusinessInvitation>> ListPendingInvitationsAsync(Guid businessId, DateTime now);
    Task<bool> RevokeInvitationAsync(Guid businessId, Guid invitationId, DateTime now);

    /// <summary>
    /// Accepts the invitation for the person in one step: marks it accepted and adds the membership. False when it is unknown, expired,
    /// revoked, or already accepted, so a token works once.
    /// </summary>
    Task<bool> AcceptInvitationAsync(string tokenHash, string userId, DateTime now);
}
