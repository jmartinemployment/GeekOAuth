using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Repositories;
using GeekOAuth.Abstractions.Security;

namespace GeekOAuth.IntegrationTests.Helpers;

/// <summary>Geek-Cater memberships and invitations held in memory, for page tests that need no Docker.</summary>
internal sealed class InMemoryBusinessMemberships(InMemoryUsers users) : IBusinessMembershipRepository
{
    private readonly Dictionary<(Guid, string), (string[] Scopes, string Status, string? InvitedBy)> _members = [];
    private readonly List<BusinessInvitation> _invitations = [];

    public Task EnsureSchemaAsync() => Task.CompletedTask;

    private async Task<BusinessMember> ToModel(Guid business, string user)
    {
        var (scopes, status, invitedBy) = _members[(business, user)];
        var account = await users.FindByIdAsync(user, CancellationToken.None);
        return new BusinessMember(user, business, account?.Email, scopes, status, DateTime.UnixEpoch, invitedBy);
    }

    public async Task<BusinessMember?> FindAsync(string userId, Guid businessId) =>
        _members.ContainsKey((businessId, userId)) ? await ToModel(businessId, userId) : null;

    public async Task<IReadOnlyList<BusinessMember>> ListForUserAsync(string userId)
    {
        var list = new List<BusinessMember>();
        foreach (var key in _members.Keys.Where(k => k.Item2 == userId)) list.Add(await ToModel(key.Item1, key.Item2));
        return list;
    }

    public async Task<IReadOnlyList<BusinessMember>> ListForBusinessAsync(Guid businessId)
    {
        var list = new List<BusinessMember>();
        foreach (var key in _members.Keys.Where(k => k.Item1 == businessId)) list.Add(await ToModel(key.Item1, key.Item2));
        return list;
    }

    public async Task<BusinessMember> UpsertAsync(string userId, Guid businessId, IReadOnlyCollection<string> scopes, string? invitedByUserId)
    {
        if (scopes.Count == 0 || scopes.Any(s => !CateringScopes.IsKnown(s))) throw new ArgumentException("Bad scopes.", nameof(scopes));
        var status = _members.TryGetValue((businessId, userId), out var current) ? current.Status : BusinessMemberStatus.Active;
        _members[(businessId, userId)] = ([.. scopes.Distinct()], status, current.InvitedBy ?? invitedByUserId);
        return await ToModel(businessId, userId);
    }

    public Task<bool> SetStatusAsync(string userId, Guid businessId, string status)
    {
        if (!_members.TryGetValue((businessId, userId), out var current)) return Task.FromResult(false);
        _members[(businessId, userId)] = (current.Scopes, status, current.InvitedBy);
        return Task.FromResult(true);
    }

    public Task<bool> RemoveAsync(string userId, Guid businessId) => Task.FromResult(_members.Remove((businessId, userId)));

    public Task<BusinessInvitation> CreateInvitationAsync(Guid businessId, string normalizedEmail, IReadOnlyCollection<string> scopes, string tokenHash,
        DateTime expiresAt, string invitedByUserId)
    {
        var invitation = new BusinessInvitation(Guid.NewGuid(), businessId, normalizedEmail, [.. scopes], expiresAt, DateTime.UtcNow, invitedByUserId, null, null, null);
        _invitations.Add(invitation);
        Hashes[invitation.Id] = tokenHash;
        return Task.FromResult(invitation);
    }

    public Dictionary<Guid, string> Hashes { get; } = [];

    public Task<BusinessInvitation?> FindInvitationByTokenHashAsync(string tokenHash) =>
        Task.FromResult(_invitations.FirstOrDefault(i => Hashes[i.Id] == tokenHash));

    public Task<IReadOnlyList<BusinessInvitation>> ListPendingInvitationsAsync(Guid businessId, DateTime now) =>
        Task.FromResult<IReadOnlyList<BusinessInvitation>>(_invitations
            .Where(i => i.BusinessId == businessId && i.AcceptedAt is null && i.RevokedAt is null && i.ExpiresAt > now).ToList());

    public Task<bool> RevokeInvitationAsync(Guid businessId, Guid invitationId, DateTime now)
    {
        var i = _invitations.FindIndex(x => x.Id == invitationId && x.BusinessId == businessId && x.AcceptedAt is null && x.RevokedAt is null);
        if (i < 0) return Task.FromResult(false);
        _invitations[i] = _invitations[i] with { RevokedAt = now };
        return Task.FromResult(true);
    }

    public async Task<bool> AcceptInvitationAsync(string tokenHash, string userId, DateTime now)
    {
        var i = _invitations.FindIndex(x => Hashes[x.Id] == tokenHash && x.AcceptedAt is null && x.RevokedAt is null && x.ExpiresAt > now);
        if (i < 0) return false;
        _invitations[i] = _invitations[i] with { AcceptedAt = now, AcceptedByUserId = userId };
        var existing = await FindAsync(userId, _invitations[i].BusinessId);
        var preservedNonStaff = (existing?.Scopes ?? []).Where(s => !CateringScopes.IsStaff(s));
        await UpsertAsync(userId, _invitations[i].BusinessId, [.. _invitations[i].Scopes, .. preservedNonStaff], _invitations[i].InvitedByUserId);
        await SetStatusAsync(userId, _invitations[i].BusinessId, BusinessMemberStatus.Active);
        return true;
    }
}
