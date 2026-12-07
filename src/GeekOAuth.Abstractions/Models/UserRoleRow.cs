namespace GeekOAuth.Abstractions.Models;

/// <summary>One account holding one role: the account's id and the role's name as asp_net_roles keeps it.</summary>
public sealed record UserRoleRow(string UserId, string RoleName);
