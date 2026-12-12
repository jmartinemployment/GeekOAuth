using System.Data;
using System.Reflection;
using Dapper;
using GeekOAuth.Infrastructure.Repositories;

namespace GeekOAuth.IntegrationTests;

/// <summary>
/// Regression guard for Npgsql TEXT[] materialization with Dapper: Npgsql reports GetFieldType as System.Array
/// rather than string[], so Dapper DTOs must expose a parameterless constructor to avoid InvalidOperationException
/// during /connect/authorize and /connect/token.
/// </summary>
public sealed class BusinessMembershipRowMappingTests
{
    [Fact]
    public void MemberRow_materializes_when_reader_reports_System_Array_for_text_array_column()
    {
        var rowType = typeof(BusinessMembershipRepository).GetNestedType("MemberRow", BindingFlags.NonPublic | BindingFlags.Public)!;
        var businessId = Guid.NewGuid();
        var joinedAt = new DateTime(2026, 12, 12, 12, 0, 0, DateTimeKind.Utc);
        using var table = new DataTable();
        table.Columns.Add("UserId", typeof(string));
        table.Columns.Add("BusinessId", typeof(Guid));
        table.Columns.Add("Email", typeof(string));
        table.Columns.Add("Scopes", typeof(Array));
        table.Columns.Add("Status", typeof(string));
        table.Columns.Add("JoinedAt", typeof(DateTime));
        table.Columns.Add("InvitedByUserId", typeof(string));
        table.Rows.Add("user-1", businessId, "owner@example.test", new[] { "catering.admin", "catering.sales" }, "active", joinedAt, DBNull.Value);

        using var reader = table.CreateDataReader();
        var parser = reader.GetRowParser(rowType);
        Assert.True(reader.Read());
        var row = parser(reader);
        Assert.NotNull(row);
        var model = (GeekOAuth.Abstractions.Models.BusinessMember)rowType.GetMethod("ToModel")!.Invoke(row, null)!;
        Assert.Equal("user-1", model.UserId);
        Assert.Equal(businessId, model.BusinessId);
        Assert.Equal(["catering.admin", "catering.sales"], model.Scopes);
    }

    [Fact]
    public void InvitationRow_materializes_when_reader_reports_System_Array_for_text_array_column()
    {
        var rowType = typeof(BusinessMembershipRepository).GetNestedType("InvitationRow", BindingFlags.NonPublic | BindingFlags.Public)!;
        var id = Guid.NewGuid();
        var businessId = Guid.NewGuid();
        var now = new DateTime(2026, 12, 12, 12, 0, 0, DateTimeKind.Utc);
        using var table = new DataTable();
        table.Columns.Add("Id", typeof(Guid));
        table.Columns.Add("BusinessId", typeof(Guid));
        table.Columns.Add("Email", typeof(string));
        table.Columns.Add("Scopes", typeof(Array));
        table.Columns.Add("ExpiresAt", typeof(DateTime));
        table.Columns.Add("CreatedAt", typeof(DateTime));
        table.Columns.Add("InvitedByUserId", typeof(string));
        table.Columns.Add("AcceptedAt", typeof(DateTime));
        table.Columns.Add("AcceptedByUserId", typeof(string));
        table.Columns.Add("RevokedAt", typeof(DateTime));
        table.Rows.Add(id, businessId, "staff@example.test", new[] { "catering.kitchen" }, now.AddDays(7), now, "admin-1", DBNull.Value, DBNull.Value, DBNull.Value);

        using var reader = table.CreateDataReader();
        var parser = reader.GetRowParser(rowType);
        Assert.True(reader.Read());
        var row = parser(reader);
        Assert.NotNull(row);
        var model = (GeekOAuth.Abstractions.Models.BusinessInvitation)rowType.GetMethod("ToModel")!.Invoke(row, null)!;
        Assert.Equal(id, model.Id);
        Assert.Equal(["catering.kitchen"], model.Scopes);
    }
}
