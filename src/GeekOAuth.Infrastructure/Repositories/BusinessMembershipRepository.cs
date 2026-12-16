using System.Data;
using Dapper;
using GeekOAuth.Abstractions.Data;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Repositories;
using GeekOAuth.Abstractions.Security;

namespace GeekOAuth.Infrastructure.Repositories;

public class BusinessMembershipRepository(IDbConnectionFactory connectionFactory) : IBusinessMembershipRepository
{
    private IDbConnection Connect() => connectionFactory.CreateConnection();

    public async Task EnsureSchemaAsync()
    {
        using var db = Connect();
        await db.ExecuteAsync("""
            CREATE TABLE IF NOT EXISTS business_members (
                user_id              TEXT        NOT NULL REFERENCES asp_net_users(id) ON DELETE CASCADE,
                business_id          UUID        NOT NULL,
                scopes               TEXT[]      NOT NULL,
                status               TEXT        NOT NULL DEFAULT 'active',
                joined_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
                invited_by_user_id   TEXT,
                PRIMARY KEY (business_id, user_id),
                CONSTRAINT ck_business_members_status CHECK (status IN ('active', 'suspended'))
            );
            CREATE INDEX IF NOT EXISTS idx_business_members_user ON business_members (user_id);

            CREATE TABLE IF NOT EXISTS business_invitations (
                id                   UUID        PRIMARY KEY,
                business_id          UUID        NOT NULL,
                email                TEXT        NOT NULL,
                scopes               TEXT[]      NOT NULL,
                token_hash           TEXT        NOT NULL UNIQUE,
                expires_at           TIMESTAMPTZ NOT NULL,
                created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
                invited_by_user_id   TEXT        NOT NULL,
                accepted_at          TIMESTAMPTZ,
                accepted_by_user_id  TEXT,
                revoked_at           TIMESTAMPTZ
            );
            CREATE INDEX IF NOT EXISTS idx_business_invitations_business ON business_invitations (business_id);
            """);
    }

    private const string MemberSelect = """
        SELECT m.user_id AS UserId, m.business_id AS BusinessId, u.email AS Email, m.scopes AS Scopes, m.status AS Status,
               m.joined_at AS JoinedAt, m.invited_by_user_id AS InvitedByUserId
        FROM business_members m JOIN asp_net_users u ON u.id = m.user_id
        """;

    public async Task<BusinessMember?> FindAsync(string userId, Guid businessId)
    {
        using var db = Connect();
        var row = await db.QuerySingleOrDefaultAsync<MemberRow>(MemberSelect + " WHERE m.user_id = @userId AND m.business_id = @businessId", new { userId, businessId });
        return row?.ToModel();
    }

    public async Task<IReadOnlyList<BusinessMember>> ListForUserAsync(string userId)
    {
        using var db = Connect();
        return (await db.QueryAsync<MemberRow>(MemberSelect + " WHERE m.user_id = @userId ORDER BY m.joined_at", new { userId })).Select(r => r.ToModel()).ToList();
    }

    public async Task<IReadOnlyList<BusinessMember>> ListForBusinessAsync(Guid businessId)
    {
        using var db = Connect();
        return (await db.QueryAsync<MemberRow>(MemberSelect + " WHERE m.business_id = @businessId ORDER BY u.email", new { businessId })).Select(r => r.ToModel()).ToList();
    }

    public async Task<BusinessMember> UpsertAsync(string userId, Guid businessId, IReadOnlyCollection<string> scopes, string? invitedByUserId)
    {
        var clean = Clean(scopes);
        using var db = Connect();
        await db.ExecuteAsync("""
            INSERT INTO business_members (user_id, business_id, scopes, invited_by_user_id)
            VALUES (@userId, @businessId, @scopes, @invitedByUserId)
            ON CONFLICT (business_id, user_id) DO UPDATE SET scopes = EXCLUDED.scopes
            """, new { userId, businessId, scopes = clean, invitedByUserId });
        return (await FindAsync(userId, businessId))!;
    }

    public async Task<bool> SetStatusAsync(string userId, Guid businessId, string status)
    {
        using var db = Connect();
        return await db.ExecuteAsync("UPDATE business_members SET status = @status WHERE user_id = @userId AND business_id = @businessId",
            new { userId, businessId, status }) == 1;
    }

    public async Task<bool> RemoveAsync(string userId, Guid businessId)
    {
        using var db = Connect();
        return await db.ExecuteAsync("DELETE FROM business_members WHERE user_id = @userId AND business_id = @businessId", new { userId, businessId }) == 1;
    }

    public async Task<BusinessInvitation> CreateInvitationAsync(Guid businessId, string normalizedEmail, IReadOnlyCollection<string> scopes, string tokenHash,
        DateTime expiresAt, string invitedByUserId)
    {
        var id = Guid.NewGuid();
        using var db = Connect();
        await db.ExecuteAsync("""
            INSERT INTO business_invitations (id, business_id, email, scopes, token_hash, expires_at, invited_by_user_id)
            VALUES (@id, @businessId, @normalizedEmail, @scopes, @tokenHash, @expiresAt, @invitedByUserId)
            """, new { id, businessId, normalizedEmail, scopes = Clean(scopes), tokenHash, expiresAt, invitedByUserId });
        return (await FindInvitationByIdAsync(db, id))!;
    }

    public async Task<BusinessInvitation?> FindInvitationByTokenHashAsync(string tokenHash)
    {
        using var db = Connect();
        return (await db.QuerySingleOrDefaultAsync<InvitationRow>(InvitationSelect + " WHERE token_hash = @tokenHash", new { tokenHash }))?.ToModel();
    }

    public async Task<IReadOnlyList<BusinessInvitation>> ListPendingInvitationsAsync(Guid businessId, DateTime now)
    {
        using var db = Connect();
        return (await db.QueryAsync<InvitationRow>(InvitationSelect +
            " WHERE business_id = @businessId AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > @now ORDER BY created_at", new { businessId, now }))
            .Select(r => r.ToModel()).ToList();
    }

    public async Task<bool> RevokeInvitationAsync(Guid businessId, Guid invitationId, DateTime now)
    {
        using var db = Connect();
        return await db.ExecuteAsync("UPDATE business_invitations SET revoked_at = @now WHERE id = @invitationId AND business_id = @businessId AND accepted_at IS NULL AND revoked_at IS NULL",
            new { invitationId, businessId, now }) == 1;
    }

    public async Task<bool> AcceptInvitationAsync(string tokenHash, string userId, DateTime now)
    {
        using var db = Connect();
        db.Open();
        using var tx = db.BeginTransaction();
        var invitation = await db.QuerySingleOrDefaultAsync<InvitationRow>(
            InvitationSelect + " WHERE token_hash = @tokenHash AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > @now FOR UPDATE",
            new { tokenHash, now }, tx);
        if (invitation is null) return false;
        await db.ExecuteAsync("UPDATE business_invitations SET accepted_at = @now, accepted_by_user_id = @userId WHERE id = @id", new { now, userId, id = invitation.Id }, tx);
        // Merge invited scopes with any existing non-staff scopes (such as catering.client) and restore active status.
        await db.ExecuteAsync("""
            INSERT INTO business_members (user_id, business_id, scopes, status, invited_by_user_id)
            VALUES (@userId, @businessId, @scopes, 'active', @invitedBy)
            ON CONFLICT (business_id, user_id) DO UPDATE SET
                scopes = ARRAY(
                    SELECT DISTINCT s
                    FROM unnest(business_members.scopes || EXCLUDED.scopes) AS s
                    WHERE s = ANY(EXCLUDED.scopes)
                       OR NOT (s = ANY(@staffScopes))
                ),
                status = 'active'
            """, new { userId, businessId = invitation.BusinessId, scopes = invitation.Scopes, invitedBy = invitation.InvitedByUserId, staffScopes = CateringScopes.Staff.ToArray() }, tx);
        tx.Commit();
        return true;
    }

    private const string InvitationSelect = """
        SELECT id AS Id, business_id AS BusinessId, email AS Email, scopes AS Scopes, expires_at AS ExpiresAt, created_at AS CreatedAt,
               invited_by_user_id AS InvitedByUserId, accepted_at AS AcceptedAt, accepted_by_user_id AS AcceptedByUserId, revoked_at AS RevokedAt
        FROM business_invitations
        """;

    private static async Task<BusinessInvitation?> FindInvitationByIdAsync(IDbConnection db, Guid id) =>
        (await db.QuerySingleOrDefaultAsync<InvitationRow>(InvitationSelect + " WHERE id = @id", new { id }))?.ToModel();

    private static string[] Clean(IReadOnlyCollection<string> scopes)
    {
        var distinct = scopes.Select(s => s.Trim()).Where(s => s.Length > 0).Distinct(StringComparer.Ordinal).ToArray();
        if (distinct.Length == 0) throw new ArgumentException("At least one scope is required.", nameof(scopes));
        var unknown = distinct.FirstOrDefault(s => !CateringScopes.IsKnown(s));
        if (unknown is not null) throw new ArgumentException($"'{unknown}' is not a Geek-Cater scope.", nameof(scopes));
        return distinct;
    }

    // Npgsql reports TEXT[] column FieldType as System.Array rather than string[], so positional record constructors
    // without a parameterless constructor fail Dapper deserializer binding at runtime. Keep parameterless DTOs.
    internal sealed class MemberRow
    {
        public string UserId { get; set; } = string.Empty;
        public Guid BusinessId { get; set; }
        public string? Email { get; set; }
        public string[] Scopes { get; set; } = [];
        public string Status { get; set; } = string.Empty;
        public DateTime JoinedAt { get; set; }
        public string? InvitedByUserId { get; set; }

        public BusinessMember ToModel() => new(UserId, BusinessId, Email, Scopes, Status, JoinedAt, InvitedByUserId);
    }

    internal sealed class InvitationRow
    {
        public Guid Id { get; set; }
        public Guid BusinessId { get; set; }
        public string Email { get; set; } = string.Empty;
        public string[] Scopes { get; set; } = [];
        public DateTime ExpiresAt { get; set; }
        public DateTime CreatedAt { get; set; }
        public string InvitedByUserId { get; set; } = string.Empty;
        public DateTime? AcceptedAt { get; set; }
        public string? AcceptedByUserId { get; set; }
        public DateTime? RevokedAt { get; set; }

        public BusinessInvitation ToModel() => new(Id, BusinessId, Email, Scopes, ExpiresAt, CreatedAt, InvitedByUserId, AcceptedAt, AcceptedByUserId, RevokedAt);
    }
}
