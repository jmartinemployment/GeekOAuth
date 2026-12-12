namespace GeekOAuth.Abstractions.Models;

/// <summary>One person's membership of one Geek-Cater business, with the catering.* scopes that business has granted them.</summary>
public sealed record BusinessMember(string UserId, Guid BusinessId, string? Email, IReadOnlyList<string> Scopes, string Status, DateTime JoinedAt, string? InvitedByUserId);

/// <summary>An invitation to join a business. The raw token is emailed and never stored; only its SHA-256 is.</summary>
public sealed record BusinessInvitation(Guid Id, Guid BusinessId, string Email, IReadOnlyList<string> Scopes, DateTime ExpiresAt, DateTime CreatedAt,
    string InvitedByUserId, DateTime? AcceptedAt, string? AcceptedByUserId, DateTime? RevokedAt);

public static class BusinessMemberStatus
{
    public const string Active = "active";
    public const string Suspended = "suspended";
}
