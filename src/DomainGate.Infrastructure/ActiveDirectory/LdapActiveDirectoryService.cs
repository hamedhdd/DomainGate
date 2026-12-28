using System.DirectoryServices.Protocols;
using System.Net;
using System.Text;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
using Microsoft.Extensions.Logging;

namespace DomainGate.Infrastructure.ActiveDirectory;

public sealed class ActiveDirectoryOptions
{
    /// <summary>
    /// "Ldaps" for production Active Directory over TLS (port 636),
    /// "LdapKerberos" for Kerberos Signing+Sealing encrypted LDAP (port 389, e.g. fresh DCs without AD CS yet),
    /// or "Local" for non-domain development/testing.
    /// Never silently falls back to Local or unencrypted LDAP.
    /// </summary>
    public string Mode { get; set; } = "Local";
    public string DomainController { get; set; } = string.Empty;
    public int Port { get; set; } = 636;
    public string BaseDn { get; set; } = string.Empty;
    public string DefaultDomain { get; set; } = "CORP";
    public string DnsDomainName { get; set; } = "corp.local";
    public string? BindUsername { get; set; }
    public string? BindPassword { get; set; }
    public bool UseKerberosServiceAccount { get; set; } = true;
    /// <summary>
    /// Optional additional Tier-0 / privileged AD group SIDs or full DNs whose members
    /// may only be managed by SuperAdmin (never by Operator).
    /// </summary>
    public string[] ExtraPrivilegedGroups { get; set; } = [];

    public bool IsManagedDomain(string? domain)
    {
        if (string.IsNullOrWhiteSpace(domain))
            return false;

        var norm = domain.Trim();
        if (!string.IsNullOrWhiteSpace(DefaultDomain) && norm.Equals(DefaultDomain.Trim(), StringComparison.OrdinalIgnoreCase))
            return true;
        if (!string.IsNullOrWhiteSpace(DnsDomainName) && norm.Equals(DnsDomainName.Trim(), StringComparison.OrdinalIgnoreCase))
            return true;

        return false;
    }
}

public sealed class AdAdminAuthOptions
{
    public bool Enabled { get; set; }
    public string? SuperAdminGroup { get; set; }
    public string? OperatorGroup { get; set; }
    public string? AuditorGroup { get; set; }
}

/// <summary>
/// Canonicalizes aliases of the configured managed Active Directory domain (DNS FQDN or NetBIOS)
/// to the canonical uppercase NetBIOS DefaultDomain, while keeping unmanaged/foreign domains isolated.
/// </summary>
public sealed class ActiveDirectoryDomainCanonicalizer(ActiveDirectoryOptions options) : IDomainCanonicalizer
{
    public string Canonicalize(string? domain)
    {
        string norm = LogSanitizer.NormalizeDomain(domain);
        if (string.IsNullOrEmpty(norm))
            return norm;

        if (options.IsManagedDomain(norm) && !string.IsNullOrWhiteSpace(options.DefaultDomain))
            return LogSanitizer.NormalizeDomain(options.DefaultDomain);

        return norm;
    }
}

/// <summary>
/// Queries Active Directory over LDAPS (TLS) with RFC 4515 filter escaping to prevent LDAP injection.
/// </summary>
public sealed class LdapActiveDirectoryService : IActiveDirectoryService
{
    private readonly ActiveDirectoryOptions _options;
    private readonly ILogger<LdapActiveDirectoryService> _logger;

    public LdapActiveDirectoryService(ActiveDirectoryOptions options, ILogger<LdapActiveDirectoryService> logger)
    {
        _options = options;
        _logger = logger;
    }

    public Task<AdUserInfo?> ResolveUserAsync(string domain, string username, CancellationToken ct = default)
    {
        return Task.Run(() => QueryLdaps(domain, username), ct);
    }

    public Task<IReadOnlyList<AdUserSummary>> SearchUsersAsync(string? query, int maxResults = 25, CancellationToken ct = default)
    {
        return Task.Run(() => SearchLdapUsers(query, maxResults), ct);
    }

    private LdapConnection CreateBoundConnection()
    {
        bool useTls = !_options.Mode.Equals("LdapKerberos", StringComparison.OrdinalIgnoreCase);

        if (string.IsNullOrWhiteSpace(_options.DomainController) || string.IsNullOrWhiteSpace(_options.BaseDn))
            throw new InvalidOperationException($"ActiveDirectory:DomainController and ActiveDirectory:BaseDn must be configured in {_options.Mode} mode.");

        if (!useTls && IPAddress.TryParse(_options.DomainController.Trim(), out _))
            throw new InvalidOperationException("ActiveDirectory:Mode='LdapKerberos' requires a Domain Controller FQDN (not an IP address) so Kerberos SPN mutual authentication cannot fall back to NTLM.");

        var authType = useTls ? AuthType.Negotiate : AuthType.Kerberos;
        var identifier = new LdapDirectoryIdentifier(_options.DomainController, _options.Port, fullyQualifiedDnsHostName: true, connectionless: false);
        var connection = _options.UseKerberosServiceAccount || string.IsNullOrWhiteSpace(_options.BindUsername)
            ? new LdapConnection(identifier) { AuthType = authType }
            : new LdapConnection(identifier, new NetworkCredential(_options.BindUsername, _options.BindPassword), authType);

        connection.SessionOptions.ProtocolVersion = 3;
        if (useTls)
        {
            // Enforce TLS (LDAPS) with strict OS certificate chain validation — never bypass certificate checks.
            connection.SessionOptions.SecureSocketLayer = true;
        }
        else
        {
            // Strict AuthType.Kerberos (zero NTLM downgrade) with mandatory Signing + Sealing (confidentiality + integrity).
            connection.SessionOptions.SecureSocketLayer = false;
            connection.SessionOptions.Signing = true;
            connection.SessionOptions.Sealing = true;
        }
        connection.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
        connection.Timeout = TimeSpan.FromSeconds(5);

        connection.Bind();
        return connection;
    }

    private IReadOnlyList<AdUserSummary> SearchLdapUsers(string? query, int maxResults)
    {
        int limit = Math.Clamp(maxResults, 1, 50);
        string trimmed = (query ?? string.Empty).Trim();
        if (trimmed.Length > 64)
            trimmed = trimmed[..64];

        using var connection = CreateBoundConnection();

        string filter;
        if (string.IsNullOrEmpty(trimmed))
        {
            // Exclude computer accounts and built-in krbtgt service account
            filter = "(&(objectCategory=person)(objectClass=user)(!(sAMAccountName=krbtgt)))";
        }
        else
        {
            string escaped = EscapeLdapFilterValue(trimmed);
            filter = $"(&(objectCategory=person)(objectClass=user)(!(sAMAccountName=krbtgt))(|(sAMAccountName=*{escaped}*)(displayName=*{escaped}*)(userPrincipalName=*{escaped}*)))";
        }

        var searchRequest = new SearchRequest(
            _options.BaseDn,
            filter,
            SearchScope.Subtree,
            "sAMAccountName", "userPrincipalName", "displayName", "userAccountControl");
        searchRequest.SizeLimit = limit;
        searchRequest.TimeLimit = TimeSpan.FromSeconds(5);

        SearchResponse response;
        try
        {
            response = (SearchResponse)connection.SendRequest(searchRequest);
        }
        catch (DirectoryOperationException ex) when (ex.Response is SearchResponse partial)
        {
            // AD SizeLimitExceeded returns partial entries up to SizeLimit cleanly
            response = partial;
        }

        string canonicalDomain = LogSanitizer.NormalizeDomain(_options.DefaultDomain);
        var results = new List<AdUserSummary>(response.Entries.Count);
        foreach (SearchResultEntry entry in response.Entries)
        {
            string? sam = GetSingleAttr(entry, "sAMAccountName");
            if (string.IsNullOrWhiteSpace(sam) || sam.EndsWith('$'))
                continue;

            string? upn = GetSingleAttr(entry, "userPrincipalName");
            string display = GetSingleAttr(entry, "displayName") ?? sam;
            bool isEnabled = true;
            if (int.TryParse(GetSingleAttr(entry, "userAccountControl"), out int uac))
            {
                const int ACCOUNTDISABLE = 0x0002;
                isEnabled = (uac & ACCOUNTDISABLE) == 0;
            }

            results.Add(new AdUserSummary(
                canonicalDomain,
                sam.ToLowerInvariant(),
                upn,
                display,
                isEnabled));
        }

        return results
            .OrderByDescending(u => u.IsEnabled)
            .ThenBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase)
            .Take(limit)
            .ToList();
    }

    private AdUserInfo? QueryLdaps(string domain, string username)
    {
        // Reject local machine accounts or foreign/untrusted domains instead of matching them against our AD domain.
        if (!_options.IsManagedDomain(domain))
        {
            _logger.LogWarning("Rejected AD lookup for unmanaged domain '{Domain}'.", LogSanitizer.NormalizeDomain(domain));
            return null;
        }

        using var connection = CreateBoundConnection();

        string escapedUser = EscapeLdapFilterValue(username);
        string filter = $"(&(objectCategory=person)(objectClass=user)(|(sAMAccountName={escapedUser})(userPrincipalName={escapedUser})))";
        var searchRequest = new SearchRequest(
            _options.BaseDn,
            filter,
            SearchScope.Subtree,
            "sAMAccountName", "userPrincipalName", "displayName", "distinguishedName", "memberOf", "userAccountControl", "adminCount", "objectSid");

        var response = (SearchResponse)connection.SendRequest(searchRequest);
        if (response.Entries.Count == 0)
            return null;

        var entry = response.Entries[0];
        string sam = GetSingleAttr(entry, "sAMAccountName") ?? username;
        string? upn = GetSingleAttr(entry, "userPrincipalName");
        string display = GetSingleAttr(entry, "displayName") ?? sam;
        string? dn = entry.DistinguishedName;
        int adminCount = int.TryParse(GetSingleAttr(entry, "adminCount"), out int ac) ? ac : 0;
        string? objectSid = null;
        if (entry.Attributes.Contains("objectSid") && entry.Attributes["objectSid"].Count > 0)
        {
            var rawSid = entry.Attributes["objectSid"].GetValues(typeof(byte[]));
            if (rawSid.Length > 0 && rawSid[0] is byte[] sidBytes)
                objectSid = TryFormatBinarySid(sidBytes);
        }

        bool isEnabled = true;
        if (int.TryParse(GetSingleAttr(entry, "userAccountControl"), out int uac))
        {
            const int ACCOUNTDISABLE = 0x0002;
            isEnabled = (uac & ACCOUNTDISABLE) == 0;
        }

        var groups = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // 1. Collect exact full Distinguished Names from memberOf (NEVER bare CNs — defeats OU group-name spoofing).
        if (entry.Attributes.Contains("memberOf"))
        {
            foreach (var raw in entry.Attributes["memberOf"].GetValues(typeof(string)))
            {
                if (raw is string groupDn && !string.IsNullOrWhiteSpace(groupDn))
                    groups.Add(groupDn.Trim());
            }
        }

        // 2. Collect transitive security group SIDs (including nested groups and primary group) via constructed tokenGroups.
        // Note: Active Directory silently omits tokenGroups (returning 0 attributes, not an LDAP error) when the service account
        // is not a member of the 'Windows Authorization Access Group' (S-1-5-32-560). Every AD user has >= 1 tokenGroup (primary group),
        // so 0 SIDs means tokenGroups read was denied/unavailable and must be signaled to PolicyEngine for fail-closed handling.
        bool tokenGroupsResolved = false;
        if (!string.IsNullOrWhiteSpace(dn))
        {
            try
            {
                var tokenReq = new SearchRequest(dn, "(objectClass=*)", SearchScope.Base, "tokenGroups");
                var tokenResp = (SearchResponse)connection.SendRequest(tokenReq);
                int sidCount = 0;
                if (tokenResp.Entries.Count > 0 && tokenResp.Entries[0].Attributes.Contains("tokenGroups"))
                {
                    foreach (var raw in tokenResp.Entries[0].Attributes["tokenGroups"].GetValues(typeof(byte[])))
                    {
                        if (raw is byte[] sidBytes)
                        {
                            string? sid = TryFormatBinarySid(sidBytes);
                            if (!string.IsNullOrEmpty(sid))
                            {
                                groups.Add(sid);
                                sidCount++;
                            }
                        }
                    }
                }
                tokenGroupsResolved = sidCount > 0;
                if (!tokenGroupsResolved)
                {
                    _logger.LogWarning(
                        "AD tokenGroups returned 0 SIDs for '{Dn}' (likely missing read permission). Add the DomainGate service account (gMSA) to the built-in 'Windows Authorization Access Group' (S-1-5-32-560) so SID-based and nested group rules work.",
                        dn);
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Could not query constructed tokenGroups for '{Dn}'; SID-targeted policy rules will fail closed until the service account can read tokenGroups (Windows Authorization Access Group, S-1-5-32-560).", dn);
            }
        }

        _logger.LogDebug("Resolved AD user {Domain}\\{User} with {GroupCount} group identifiers (tokenGroupsResolved={TokenGroupsResolved}).", LogSanitizer.NormalizeDomain(domain), LogSanitizer.NormalizeUsername(sam), groups.Count, tokenGroupsResolved);
        return new AdUserInfo(
            string.IsNullOrWhiteSpace(domain) ? _options.DefaultDomain : domain.ToUpperInvariant(),
            sam.ToLowerInvariant(),
            upn,
            display,
            dn,
            groups.ToList(),
            isEnabled,
            tokenGroupsResolved,
            adminCount,
            objectSid);
    }

    public Task<IReadOnlyList<AdUserSummary>> ListGroupMembersAsync(string groupNameOrDn, int maxResults = 500, CancellationToken ct = default)
    {
        return Task.Run<IReadOnlyList<AdUserSummary>>(() =>
        {
            if (string.IsNullOrWhiteSpace(groupNameOrDn))
                return [];

            int cap = Math.Clamp(maxResults, 1, 500);
            string baseDn = _options.BaseDn;
            using var connection = CreateBoundConnection();

            string groupDn = groupNameOrDn.Trim();
            if (!groupDn.Contains("CN=", StringComparison.OrdinalIgnoreCase) || !groupDn.Contains("DC=", StringComparison.OrdinalIgnoreCase))
            {
                return [];
            }

            string escDn = EscapeLdapFilterValue(groupDn);
            string filter = $"(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:={escDn}))";
            var req = new SearchRequest(baseDn, filter, SearchScope.Subtree, "sAMAccountName", "displayName", "userPrincipalName", "userAccountControl")
            {
                SizeLimit = cap
            };

            var resp = (SearchResponse)connection.SendRequest(req);
            var results = new List<AdUserSummary>(resp.Entries.Count);
            string dom = LogSanitizer.NormalizeDomain(_options.DefaultDomain);
            foreach (SearchResultEntry entry in resp.Entries)
            {
                string? sam = GetSingleAttr(entry, "sAMAccountName");
                if (string.IsNullOrWhiteSpace(sam) || sam.EndsWith('$')) continue;
                int uac = int.TryParse(GetSingleAttr(entry, "userAccountControl"), out int v) ? v : 0;
                bool isEnabled = (uac & 0x0002) == 0;
                if (!isEnabled) continue;
                string display = GetSingleAttr(entry, "displayName") ?? sam;
                string? upn = GetSingleAttr(entry, "userPrincipalName");
                results.Add(new AdUserSummary(dom, sam.ToLowerInvariant(), upn, display, true));
            }
            return results;
        }, ct);
    }

    public Task<bool> ComputerAccountExistsAsync(string domain, string machineName, CancellationToken ct = default)
    {
        return Task.Run(() =>
        {
            if (!_options.IsManagedDomain(domain) || string.IsNullOrWhiteSpace(machineName))
                return false;

            string clean = LogSanitizer.Sanitize(machineName, 128).TrimEnd('$');
            if (string.IsNullOrWhiteSpace(clean))
                return false;

            string esc = EscapeLdapFilterValue(clean + "$");
            using var connection = CreateBoundConnection();
            var req = new SearchRequest(_options.BaseDn, $"(&(objectCategory=computer)(sAMAccountName={esc}))", SearchScope.Subtree, "userAccountControl")
            {
                SizeLimit = 1
            };
            var resp = (SearchResponse)connection.SendRequest(req);
            if (resp.Entries.Count == 0)
                return false;
            int uac = int.TryParse(GetSingleAttr(resp.Entries[0], "userAccountControl"), out int v) ? v : 0;
            return (uac & 0x0002) == 0;
        }, ct);
    }

    public Task<bool> ValidateCredentialsAsync(string domain, string username, string password, CancellationToken ct = default)
    {
        return Task.Run(() =>
        {
            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
                return false;

            string effectiveDomain = string.IsNullOrWhiteSpace(domain) ? _options.DefaultDomain : domain.Trim();
            if (!_options.IsManagedDomain(effectiveDomain))
                return false;

            bool useKerberosMode = _options.Mode.Equals("LdapKerberos", StringComparison.OrdinalIgnoreCase);
            int port = _options.Port > 0 ? _options.Port : (useKerberosMode ? 389 : 636);
            var id = new LdapDirectoryIdentifier(_options.DomainController, port, fullyQualifiedDnsHostName: true, connectionless: false);
            using var conn = new LdapConnection(id);
            conn.SessionOptions.ProtocolVersion = 3;
            conn.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
            conn.Timeout = TimeSpan.FromSeconds(10);

            if (useKerberosMode)
            {
                conn.SessionOptions.Signing = true;
                conn.SessionOptions.Sealing = true;
                conn.AuthType = AuthType.Kerberos;
                conn.Credential = new NetworkCredential(username.Trim(), password, effectiveDomain);
            }
            else
            {
                conn.SessionOptions.SecureSocketLayer = true;
                conn.AuthType = AuthType.Negotiate;
                conn.Credential = new NetworkCredential(username.Trim(), password, effectiveDomain);
            }

            try
            {
                conn.Bind();
                return true;
            }
            catch (LdapException)
            {
                return false;
            }
        }, ct);
    }

    /// <summary>
    /// Escapes untrusted input per RFC 4515 to prevent LDAP filter injection.
    /// </summary>
    public static string EscapeLdapFilterValue(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (char c in value)
        {
            switch (c)
            {
                case '\\': sb.Append("\\5c"); break;
                case '*': sb.Append("\\2a"); break;
                case '(': sb.Append("\\28"); break;
                case ')': sb.Append("\\29"); break;
                case '\0': sb.Append("\\00"); break;
                default:
                    if (c < 0x20 || c > 0x7E)
                    {
                        foreach (byte b in Encoding.UTF8.GetBytes([c]))
                            sb.Append($"\\{b:x2}");
                    }
                    else
                    {
                        sb.Append(c);
                    }
                    break;
            }
        }
        return sb.ToString();
    }

    private static string? GetSingleAttr(SearchResultEntry entry, string attrName)
    {
        if (!entry.Attributes.Contains(attrName) || entry.Attributes[attrName].Count == 0)
            return null;
        return entry.Attributes[attrName][0]?.ToString();
    }

    /// <summary>
    /// Formats a binary MS-DTYP Windows SID (e.g. AD tokenGroups / objectSid) into its canonical "S-1-..." string.
    /// </summary>
    public static string? TryFormatBinarySid(ReadOnlySpan<byte> sidBytes)
    {
        if (sidBytes.Length < 8)
            return null;

        byte revision = sidBytes[0];
        byte subAuthorityCount = sidBytes[1];
        if (revision != 1 || sidBytes.Length != 8 + (subAuthorityCount * 4))
            return null;

        ulong authority = 0;
        for (int i = 2; i < 8; i++)
            authority = (authority << 8) | sidBytes[i];

        var sb = new StringBuilder(64);
        sb.Append("S-").Append(revision).Append('-').Append(authority);
        for (int i = 0; i < subAuthorityCount; i++)
        {
            int offset = 8 + (i * 4);
            uint subAuth = (uint)(sidBytes[offset]
                | (sidBytes[offset + 1] << 8)
                | (sidBytes[offset + 2] << 16)
                | (sidBytes[offset + 3] << 24));
            sb.Append('-').Append(subAuth);
        }
        return sb.ToString();
    }
}

/// <summary>
/// Explicit non-domain directory provider used only when ActiveDirectory:Mode is set to "Local" for development/lab tests.
/// </summary>
public sealed class LocalDirectoryService : IActiveDirectoryService
{
    private readonly ActiveDirectoryOptions _options;

    public LocalDirectoryService(ActiveDirectoryOptions options)
    {
        _options = options;
    }

    public Task<AdUserInfo?> ResolveUserAsync(string domain, string username, CancellationToken ct = default)
    {
        // Enforce the exact same domain boundary check as LDAPS mode: unmanaged/local machine domains return null.
        if (!_options.IsManagedDomain(domain))
            return Task.FromResult<AdUserInfo?>(null);

        var normDomain = _options.DefaultDomain.ToUpperInvariant();
        var normUser = LogSanitizer.NormalizeUsername(username);
        if (string.IsNullOrWhiteSpace(normUser) || normUser.StartsWith("unknown", StringComparison.OrdinalIgnoreCase))
            return Task.FromResult<AdUserInfo?>(null);

        string baseDn = !string.IsNullOrWhiteSpace(_options.BaseDn)
            ? _options.BaseDn.Trim()
            : string.Join(",", _options.DnsDomainName.Split('.', StringSplitOptions.RemoveEmptyEntries).Select(p => $"DC={p}"));
        if (string.IsNullOrWhiteSpace(baseDn))
            baseDn = $"DC={normDomain.ToLowerInvariant()},DC=local";

        var groups = new List<string>
        {
            $"CN=Domain Users,CN=Users,{baseDn}",
            $"CN=DomainGate-MFA-Users,CN=Users,{baseDn}",
            "S-1-5-21-0-0-0-513"
        };
        int localAdminCount = 0;
        if (normUser.Contains("admin", StringComparison.OrdinalIgnoreCase))
        {
            groups.Add($"CN=Domain Admins,CN=Users,{baseDn}");
            groups.Add("S-1-5-21-0-0-0-512");
            localAdminCount = 1;
        }
        if (normUser.Equals("dnsop", StringComparison.OrdinalIgnoreCase))
        {
            groups.Add($"CN=DnsAdmins,CN=Users,{baseDn}");
        }
        if (normUser.Equals("printop", StringComparison.OrdinalIgnoreCase))
        {
            groups.Add("S-1-5-32-550");
        }

        uint localRid = normUser.Equals("administrator", StringComparison.OrdinalIgnoreCase)
            ? 500u
            : 1000u + (BitConverter.ToUInt32(System.Security.Cryptography.SHA256.HashData(
                Encoding.UTF8.GetBytes($"{normDomain}\\{normUser}")), 0) % 900_000u);

        var info = new AdUserInfo(
            normDomain,
            normUser,
            $"{normUser}@{_options.DnsDomainName.ToLowerInvariant()}",
            normUser,
            $"CN={normUser},OU=Users,{baseDn}",
            groups,
            IsEnabled: true,
            TokenGroupsResolved: true,
            AdminCount: localAdminCount,
            ObjectSid: $"S-1-5-21-0-0-0-{localRid}");

        return Task.FromResult<AdUserInfo?>(info);
    }

    public Task<IReadOnlyList<AdUserSummary>> SearchUsersAsync(string? query, int maxResults = 25, CancellationToken ct = default)
    {
        string dom = LogSanitizer.NormalizeDomain(_options.DefaultDomain);
        string dns = string.IsNullOrWhiteSpace(_options.DnsDomainName) ? $"{dom.ToLowerInvariant()}.local" : _options.DnsDomainName.ToLowerInvariant();
        var sample = new[]
        {
            new AdUserSummary(dom, "administrator", $"administrator@{dns}", "Administrator", true),
            new AdUserSummary(dom, "alice", $"alice@{dns}", "Alice Example", true),
            new AdUserSummary(dom, "bob", $"bob@{dns}", "Bob Example", true),
            new AdUserSummary(dom, "jdoe", $"jdoe@{dns}", "Jane Doe", true)
        };

        string q = (query ?? string.Empty).Trim();
        var filtered = string.IsNullOrEmpty(q)
            ? sample
            : sample.Where(u =>
                u.SamAccountName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                u.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                (u.UserPrincipalName?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false));

        return Task.FromResult<IReadOnlyList<AdUserSummary>>(filtered.Take(Math.Clamp(maxResults, 1, 50)).ToList());
    }

    public Task<IReadOnlyList<AdUserSummary>> ListGroupMembersAsync(string groupNameOrDn, int maxResults = 500, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(groupNameOrDn))
            return Task.FromResult<IReadOnlyList<AdUserSummary>>([]);
        string dom = LogSanitizer.NormalizeDomain(_options.DefaultDomain);
        string dns = string.IsNullOrWhiteSpace(_options.DnsDomainName) ? $"{dom.ToLowerInvariant()}.local" : _options.DnsDomainName.ToLowerInvariant();
        IReadOnlyList<AdUserSummary> members =
        [
            new AdUserSummary(dom, "alice", $"alice@{dns}", "Alice Example", true),
            new AdUserSummary(dom, "bob", $"bob@{dns}", "Bob Example", true),
            new AdUserSummary(dom, "jdoe", $"jdoe@{dns}", "Jane Doe", true)
        ];
        return Task.FromResult<IReadOnlyList<AdUserSummary>>(members.Take(Math.Clamp(maxResults, 1, 500)).ToList());
    }

    public Task<bool> ComputerAccountExistsAsync(string domain, string machineName, CancellationToken ct = default)
    {
        bool ok = _options.IsManagedDomain(domain)
            && !string.IsNullOrWhiteSpace(machineName)
            && !machineName.StartsWith("UNKNOWN", StringComparison.OrdinalIgnoreCase);
        return Task.FromResult(ok);
    }

    public Task<bool> ValidateCredentialsAsync(string domain, string username, string password, CancellationToken ct = default)
    {
        bool ok = _options.IsManagedDomain(domain)
            && !string.IsNullOrWhiteSpace(username)
            && password == "AdAdminPass!2026";
        return Task.FromResult(ok);
    }
}
