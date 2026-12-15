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

    private AdUserInfo? QueryLdaps(string domain, string username)
    {
        // Reject local machine accounts or foreign/untrusted domains instead of matching them against our AD domain.
        if (!_options.IsManagedDomain(domain))
        {
            _logger.LogWarning("Rejected AD lookup for unmanaged domain '{Domain}'.", LogSanitizer.NormalizeDomain(domain));
            return null;
        }

        bool useTls = !_options.Mode.Equals("LdapKerberos", StringComparison.OrdinalIgnoreCase);

        if (string.IsNullOrWhiteSpace(_options.DomainController) || string.IsNullOrWhiteSpace(_options.BaseDn))
            throw new InvalidOperationException($"ActiveDirectory:DomainController and ActiveDirectory:BaseDn must be configured in {_options.Mode} mode.");

        var identifier = new LdapDirectoryIdentifier(_options.DomainController, _options.Port, fullyQualifiedDnsHostName: true, connectionless: false);
        using var connection = _options.UseKerberosServiceAccount || string.IsNullOrWhiteSpace(_options.BindUsername)
            ? new LdapConnection(identifier) { AuthType = AuthType.Negotiate }
            : new LdapConnection(identifier, new NetworkCredential(_options.BindUsername, _options.BindPassword), AuthType.Negotiate);

        connection.SessionOptions.ProtocolVersion = 3;
        if (useTls)
        {
            // Enforce TLS (LDAPS) with strict OS certificate chain validation — never bypass certificate checks.
            connection.SessionOptions.SecureSocketLayer = true;
        }
        else
        {
            // Kerberos SASL Negotiate with mandatory cryptographic Signing + Sealing (confidentiality + integrity; zero plaintext).
            connection.SessionOptions.SecureSocketLayer = false;
            connection.SessionOptions.Signing = true;
            connection.SessionOptions.Sealing = true;
        }
        connection.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
        connection.Timeout = TimeSpan.FromSeconds(5);

        connection.Bind();

        string escapedUser = EscapeLdapFilterValue(username);
        string filter = $"(&(objectCategory=person)(objectClass=user)(|(sAMAccountName={escapedUser})(userPrincipalName={escapedUser})))";
        var searchRequest = new SearchRequest(
            _options.BaseDn,
            filter,
            SearchScope.Subtree,
            "sAMAccountName", "userPrincipalName", "displayName", "distinguishedName", "memberOf", "userAccountControl");

        var response = (SearchResponse)connection.SendRequest(searchRequest);
        if (response.Entries.Count == 0)
            return null;

        var entry = response.Entries[0];
        string sam = GetSingleAttr(entry, "sAMAccountName") ?? username;
        string? upn = GetSingleAttr(entry, "userPrincipalName");
        string display = GetSingleAttr(entry, "displayName") ?? sam;
        string? dn = entry.DistinguishedName;

        bool isEnabled = true;
        if (int.TryParse(GetSingleAttr(entry, "userAccountControl"), out int uac))
        {
            const int ACCOUNTDISABLE = 0x0002;
            isEnabled = (uac & ACCOUNTDISABLE) == 0;
        }

        var groups = new List<string>();
        if (entry.Attributes.Contains("memberOf"))
        {
            foreach (var raw in entry.Attributes["memberOf"].GetValues(typeof(string)))
            {
                if (raw is string groupDn)
                {
                    groups.Add(groupDn);
                    string? cn = ExtractCn(groupDn);
                    if (!string.IsNullOrWhiteSpace(cn))
                        groups.Add(cn);
                }
            }
        }

        _logger.LogDebug("Resolved AD user {Domain}\\{User} with {GroupCount} groups.", LogSanitizer.NormalizeDomain(domain), LogSanitizer.NormalizeUsername(sam), groups.Count);
        return new AdUserInfo(
            string.IsNullOrWhiteSpace(domain) ? _options.DefaultDomain : domain.ToUpperInvariant(),
            sam.ToLowerInvariant(),
            upn,
            display,
            dn,
            groups,
            isEnabled);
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

    private static string? ExtractCn(string dn)
    {
        var first = dn.Split(',').FirstOrDefault();
        if (first is not null && first.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
            return first[3..];
        return null;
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

        var groups = new List<string> { "Domain Users", "MFA-Users" };
        if (normUser.Contains("admin", StringComparison.OrdinalIgnoreCase))
            groups.Add("Domain Admins");

        var info = new AdUserInfo(
            normDomain,
            normUser,
            $"{normUser}@{_options.DnsDomainName.ToLowerInvariant()}",
            normUser,
            $"CN={normUser},OU=Users,DC={normDomain.ToLowerInvariant()},DC=local",
            groups,
            IsEnabled: true);

        return Task.FromResult<AdUserInfo?>(info);
    }
}
