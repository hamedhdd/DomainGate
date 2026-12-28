using DomainGate.Core.Models;

namespace DomainGate.Core.Services;

/// <summary>
/// Single source of truth for identifying Active Directory Tier-0 / privileged accounts
/// (adminCount >= 1, built-in privileged SIDs/RIDs/CNs, and configured ExtraPrivilegedGroups
/// including mapped Admin Console AD groups).
/// Shared across Admin Console RBAC and PolicyEngine (web-app authenticator restrictions).
/// </summary>
public static class PrivilegedAccountEvaluator
{
    private static readonly string[] PrivilegedGroupCnPrefixes =
    [
        "CN=Domain Admins,",
        "CN=Enterprise Admins,",
        "CN=Schema Admins,",
        "CN=Administrators,",
        "CN=Account Operators,",
        "CN=Backup Operators,",
        "CN=Server Operators,",
        "CN=Print Operators,",
        "CN=Group Policy Creator Owners,",
        "CN=Key Admins,",
        "CN=Enterprise Key Admins,",
        "CN=DnsAdmins,",
        "CN=Cert Publishers,"
    ];

    private static readonly string[] PrivilegedWellKnownSids =
    [
        "S-1-5-32-544", // Administrators
        "S-1-5-32-548", // Account Operators
        "S-1-5-32-549", // Server Operators
        "S-1-5-32-550", // Print Operators
        "S-1-5-32-551"  // Backup Operators
    ];

    private static readonly string[] PrivilegedDomainRidSuffixes =
    [
        "-512", // Domain Admins
        "-517", // Cert Publishers
        "-518", // Schema Admins
        "-519", // Enterprise Admins
        "-520", // Group Policy Creator Owners
        "-526", // Key Admins
        "-527"  // Enterprise Key Admins
    ];

    public static bool IsPrivileged(AdUserInfo adUser, IReadOnlyCollection<string>? extraPrivilegedGroups = null)
    {
        // AD SDProp marks all protected/Tier-0 accounts with adminCount=1.
        if (adUser.AdminCount >= 1)
            return true;

        var extraGroups = (extraPrivilegedGroups ?? [])
            .Where(g => !string.IsNullOrWhiteSpace(g))
            .Select(g => PolicyEngine.IsSidGroupTarget(g) ? g.Trim() : PolicyEngine.NormalizeDistinguishedName(g))
            .ToArray();

        foreach (var g in adUser.MemberOfGroups)
        {
            if (string.IsNullOrWhiteSpace(g)) continue;
            string t = g.Trim();
            if (PrivilegedWellKnownSids.Any(s => t.Equals(s, StringComparison.OrdinalIgnoreCase)))
                return true;
            if (t.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) &&
                PrivilegedDomainRidSuffixes.Any(sfx => t.EndsWith(sfx, StringComparison.OrdinalIgnoreCase)))
                return true;
            if (PrivilegedGroupCnPrefixes.Any(p => t.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
                return true;
            if (extraGroups.Length > 0)
            {
                string norm = PolicyEngine.IsSidGroupTarget(t) ? t : PolicyEngine.NormalizeDistinguishedName(t);
                if (extraGroups.Any(eg => norm.Equals(eg, StringComparison.OrdinalIgnoreCase)))
                    return true;
            }
        }
        return false;
    }
}
