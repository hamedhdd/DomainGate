using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
using DomainGate.Infrastructure.ActiveDirectory;
using Xunit;

namespace DomainGate.Core.Tests;

public sealed class PolicyEngineSecurityTests
{
    private sealed class FakeUserRepo(List<UserAccount> users) : IUserRepository
    {
        public Task<UserAccount?> FindByDomainUserAsync(string domain, string samAccountName, CancellationToken ct = default) =>
            Task.FromResult(users.FirstOrDefault(u =>
                u.Domain.Equals(domain, StringComparison.OrdinalIgnoreCase) &&
                u.SamAccountName.Equals(samAccountName, StringComparison.OrdinalIgnoreCase)));
        public Task<UserAccount?> FindByIdAsync(Guid userId, CancellationToken ct = default) =>
            Task.FromResult(users.FirstOrDefault(u => u.Id == userId));
        public Task<IReadOnlyList<UserAccount>> ListAllAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<UserAccount>>(users);
        public Task AddAsync(UserAccount user, CancellationToken ct = default) { users.Add(user); return Task.CompletedTask; }
        public Task SaveChangesAsync(CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class FakePolicyRepo(List<DomainPolicyRule> rules) : IPolicyRepository
    {
        public Task<IReadOnlyList<DomainPolicyRule>> ListEnabledOrderedAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<DomainPolicyRule>>(rules.Where(r => r.IsEnabled).OrderBy(r => r.Priority).ToList());
        public Task<IReadOnlyList<DomainPolicyRule>> ListAllOrderedAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<DomainPolicyRule>>(rules.OrderBy(r => r.Priority).ToList());
        public Task<DomainPolicyRule?> FindByIdAsync(Guid id, CancellationToken ct = default) =>
            Task.FromResult(rules.FirstOrDefault(r => r.Id == id));
        public Task AddAsync(DomainPolicyRule rule, CancellationToken ct = default) { rules.Add(rule); return Task.CompletedTask; }
        public Task SaveChangesAsync(CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class FakeAdService(Func<string, string, AdUserInfo?> resolver) : IActiveDirectoryService
    {
        public Task<AdUserInfo?> ResolveUserAsync(string domain, string username, CancellationToken ct = default) =>
            Task.FromResult(resolver(domain, username));
    }

    private sealed class NullAuditLogger : IAuditLogger
    {
        public Task WriteAsync(AuditEventEntry entry, CancellationToken ct = default) => Task.CompletedTask;
    }

    [Fact]
    public async Task Unresolved_AdUser_Never_Bypasses_Mfa_And_Fails_Closed()
    {
        var rules = new List<DomainPolicyRule>
        {
            new() { Name = "Admins Only", Priority = 10, TargetAdGroup = "CN=Domain Admins,CN=Users,DC=corp,DC=local", IsEnabled = true }
        };
        var engine = new PolicyEngine(new FakeUserRepo([]), new FakePolicyRepo(rules), new FakeAdService((_, _) => null), new NullAuditLogger());

        var res = await engine.EvaluateAsync(new PolicyEvaluationRequest("WKSTN-01", "localuser", "WKSTN-01", "127.0.0.1", LogonScenario.InteractiveLogon, "c1"));
        Assert.Equal(PolicyDecision.Deny, res.Decision);
    }

    [Fact]
    public async Task Foreign_Or_LocalMachine_Domain_Does_Not_Resolve_Against_Corp_Ad()
    {
        var localAd = new LocalDirectoryService(new ActiveDirectoryOptions { DefaultDomain = "CORP", DnsDomainName = "corp.local" });

        Assert.NotNull(await localAd.ResolveUserAsync("CORP", "alice"));
        Assert.NotNull(await localAd.ResolveUserAsync("corp.local", "alice"));
        Assert.Null(await localAd.ResolveUserAsync("OTHERDOMAIN", "alice"));
        Assert.Null(await localAd.ResolveUserAsync("WKSTN-01", "alice"));
    }

    [Fact]
    public async Task Disabled_Ad_Account_Is_Always_Denied()
    {
        var rules = new List<DomainPolicyRule>
        {
            new() { Name = "All", Priority = 10, TargetAdGroup = "*", AllowUnenrolledGrace = true, IsEnabled = true }
        };
        var engine = new PolicyEngine(
            new FakeUserRepo([]),
            new FakePolicyRepo(rules),
            new FakeAdService((d, u) => new AdUserInfo(d, u, null, u, null, ["Domain Users"], IsEnabled: false)),
            new NullAuditLogger());

        var res = await engine.EvaluateAsync(new PolicyEvaluationRequest("CORP", "disableduser", "WKSTN-01", "127.0.0.1", LogonScenario.InteractiveLogon, "c2"));
        Assert.Equal(PolicyDecision.Deny, res.Decision);
    }

    [Fact]
    public async Task Unmatched_Scoped_Rule_Never_Bypasses_Implicitly()
    {
        // Only a Domain Admins rule exists; ordinary user "bob" does NOT match -> MUST fail closed (Deny), never Bypass!
        var rules = new List<DomainPolicyRule>
        {
            new() { Name = "Admins Only", Priority = 10, TargetAdGroup = "CN=Domain Admins,CN=Users,DC=corp,DC=local", IsEnabled = true }
        };
        var engine = new PolicyEngine(
            new FakeUserRepo([]),
            new FakePolicyRepo(rules),
            new FakeAdService((d, u) => new AdUserInfo(d, u, null, u, null, ["Domain Users"], IsEnabled: true)),
            new NullAuditLogger());

        var res = await engine.EvaluateAsync(new PolicyEvaluationRequest("CORP", "bob", "WKSTN-01", "127.0.0.1", LogonScenario.InteractiveLogon, "c3"));
        Assert.Equal(PolicyDecision.Deny, res.Decision);
    }

    [Fact]
    public async Task Unresolved_User_With_Enrolled_Totp_Still_Requires_Mfa()
    {
        var enrolledLocal = new UserAccount
        {
            Domain = "WKSTN-01",
            SamAccountName = "localops",
            TotpEnrollments = [new TotpEnrollment { IsActive = true, IsConfirmed = true }]
        };
        var engine = new PolicyEngine(
            new FakeUserRepo([enrolledLocal]),
            new FakePolicyRepo([]),
            new FakeAdService((_, _) => null),
            new NullAuditLogger());

        var res = await engine.EvaluateAsync(new PolicyEvaluationRequest("WKSTN-01", "localops", "WKSTN-01", "127.0.0.1", LogonScenario.InteractiveLogon, "c4"));
        Assert.Equal(PolicyDecision.RequireMfa, res.Decision);
        Assert.Contains(MfaFactorType.Totp, res.AvailableFactors);
    }

    [Fact]
    public async Task Bare_Cn_Group_Spoofing_Is_Blocked_And_Exact_Dn_Or_TokenGroups_Sid_Matches()
    {
        // Group target validation strictly rejects bare CNs and partial DNs
        Assert.True(PolicyEngine.IsValidGroupTarget("*"));
        Assert.True(PolicyEngine.IsValidGroupTarget("S-1-5-21-3623811015-3361044348-30300820-1013"));
        Assert.True(PolicyEngine.IsValidGroupTarget("CN=MFA-Exempt-RDP,OU=IT,DC=corp,DC=local"));
        Assert.False(PolicyEngine.IsValidGroupTarget("MFA-Exempt-RDP"));
        Assert.False(PolicyEngine.IsValidGroupTarget("Domain Admins"));
        Assert.False(PolicyEngine.IsValidGroupTarget("CN=MFA-Exempt-RDP,OU=IT"));

        // 1. Spoofed group with identical CN in a delegated OU MUST NOT match the legitimate OU rule
        var spoofRules = new List<DomainPolicyRule>
        {
            new()
            {
                Name = "Legacy Bare CN Exemption",
                Priority = 5,
                TargetAdGroup = "MFA-Exempt-RDP",
                RequireForRdp = false,
                IsEnabled = true
            },
            new()
            {
                Name = "Legitimate RDP Exemption",
                Priority = 10,
                TargetAdGroup = "CN=MFA-Exempt-RDP,OU=Security,DC=corp,DC=local",
                RequireForRdp = false,
                IsEnabled = true
            },
            new()
            {
                Name = "Default Domain MFA",
                Priority = 100,
                TargetAdGroup = "*",
                RequireForRdp = true,
                IsEnabled = true
            }
        };

        var attackerUser = new UserAccount
        {
            Domain = "CORP",
            SamAccountName = "delegated_admin",
            TotpEnrollments = [new TotpEnrollment { IsActive = true, IsConfirmed = true }]
        };
        var engine = new PolicyEngine(
            new FakeUserRepo([attackerUser]),
            new FakePolicyRepo(spoofRules),
            new FakeAdService((d, u) => new AdUserInfo(
                d, u, null, u,
                "CN=delegated_admin,OU=Delegated,DC=corp,DC=local",
                ["CN=MFA-Exempt-RDP,OU=Delegated,DC=corp,DC=local", "S-1-5-21-100-200-300-9999"],
                IsEnabled: true)),
            new NullAuditLogger());

        var spoofAttempt = await engine.EvaluateAsync(new PolicyEvaluationRequest("CORP", "delegated_admin", "WKSTN-01", "127.0.0.1", LogonScenario.RemoteDesktop, "c5"));
        Assert.Equal(PolicyDecision.RequireMfa, spoofAttempt.Decision);
        Assert.Equal("Default Domain MFA", spoofAttempt.MatchedRuleName);

        // 2. Transitive nested group SID (from AD tokenGroups) matches SID-targeted rule cleanly
        var sidRules = new List<DomainPolicyRule>
        {
            new()
            {
                Name = "Nested Security Group SID Rule",
                Priority = 10,
                TargetAdGroup = "S-1-5-21-100-200-300-512",
                RequireForRdp = true,
                AllowUnenrolledGrace = false,
                IsEnabled = true
            }
        };
        var sidEngine = new PolicyEngine(
            new FakeUserRepo([attackerUser]),
            new FakePolicyRepo(sidRules),
            new FakeAdService((d, u) => new AdUserInfo(
                d, u, null, u,
                "CN=delegated_admin,OU=IT,DC=corp,DC=local",
                ["CN=SubGroup,OU=IT,DC=corp,DC=local", "S-1-5-21-100-200-300-512"],
                IsEnabled: true)),
            new NullAuditLogger());

        var sidMatch = await sidEngine.EvaluateAsync(new PolicyEvaluationRequest("CORP", "delegated_admin", "WKSTN-01", "127.0.0.1", LogonScenario.RemoteDesktop, "c6"));
        Assert.Equal(PolicyDecision.RequireMfa, sidMatch.Decision);
        Assert.Equal("Nested Security Group SID Rule", sidMatch.MatchedRuleName);
    }

    [Fact]
    public void TryFormatBinarySid_Matches_Windows_SecurityIdentifier_Format()
    {
        // Construct exact binary SID for S-1-5-21-3623811015-3361044348-30300820-512 (little-endian sub-authorities)
        byte[] binarySid = new byte[8 + (5 * 4)];
        binarySid[0] = 1; // Revision
        binarySid[1] = 5; // SubAuthorityCount
        binarySid[7] = 5; // SECURITY_NT_AUTHORITY (5)
        uint[] subs = [21u, 3623811015u, 3361044348u, 30300820u, 512u];
        for (int i = 0; i < subs.Length; i++)
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(binarySid.AsSpan(8 + (i * 4), 4), subs[i]);

        Assert.Equal("S-1-5-21-3623811015-3361044348-30300820-512", LdapActiveDirectoryService.TryFormatBinarySid(binarySid));
        Assert.Null(LdapActiveDirectoryService.TryFormatBinarySid([0x01, 0x02])); // truncated
    }

    [Fact]
    public async Task TokenGroupsUnavailable_FailsClosed_When_Any_Sid_Rule_Exists_Never_Falling_Through_To_Weaker_Wildcard()
    {
        var rules = new List<DomainPolicyRule>
        {
            new()
            {
                Name = "Domain Admins Strict Unlock",
                Priority = 10,
                TargetAdGroup = "S-1-5-21-100-200-300-512",
                RequireForUnlock = true,
                AllowUnenrolledGrace = false,
                IsEnabled = true
            },
            new()
            {
                Name = "Broad Unlock Exemption",
                Priority = 100,
                TargetAdGroup = "*",
                RequireForUnlock = false,
                AllowUnenrolledGrace = true,
                IsEnabled = true
            }
        };

        var enrolledAdmin = new UserAccount
        {
            Domain = "CORP",
            SamAccountName = "secadmin",
            TotpEnrollments = [new TotpEnrollment { IsActive = true, IsConfirmed = true }]
        };
        var breakGlass = new UserAccount
        {
            Domain = "CORP",
            SamAccountName = "bgadmin",
            IsBreakGlass = true
        };

        var engine = new PolicyEngine(
            new FakeUserRepo([enrolledAdmin, breakGlass]),
            new FakePolicyRepo(rules),
            new FakeAdService((d, u) => new AdUserInfo(
                d, u, null, u, $"CN={u},CN=Users,DC=corp,DC=local",
                ["CN=Domain Admins,CN=Users,DC=corp,DC=local"],
                IsEnabled: true,
                TokenGroupsResolved: false)),
            new NullAuditLogger());

        // Enrolled admin MUST get RequireMfa (NOT fall through to '*' Unlock exemption!)
        var enrolledRes = await engine.EvaluateAsync(new PolicyEvaluationRequest("CORP", "secadmin", "WKSTN-01", "127.0.0.1", LogonScenario.WorkstationUnlock, "tg1"));
        Assert.Equal(PolicyDecision.RequireMfa, enrolledRes.Decision);
        Assert.Equal("TokenGroupsUnavailableFailClosed", enrolledRes.MatchedRuleName);

        // Unenrolled user MUST get Deny (NOT fall through to '*' grace!)
        var unenrolledRes = await engine.EvaluateAsync(new PolicyEvaluationRequest("CORP", "newadmin", "WKSTN-01", "127.0.0.1", LogonScenario.WorkstationUnlock, "tg2"));
        Assert.Equal(PolicyDecision.Deny, unenrolledRes.Decision);
        Assert.Equal("TokenGroupsUnavailableFailClosed", unenrolledRes.MatchedRuleName);

        // Explicit break-glass STILL bypasses
        var bgRes = await engine.EvaluateAsync(new PolicyEvaluationRequest("CORP", "bgadmin", "WKSTN-01", "127.0.0.1", LogonScenario.WorkstationUnlock, "tg3"));
        Assert.Equal(PolicyDecision.Bypass, bgRes.Decision);
    }

    [Fact]
    public async Task DistinguishedName_Normalization_Handles_Spaces_After_Commas_And_Preserves_Escaped_Commas()
    {
        Assert.Equal(
            "CN=MFA Exempt,OU=IT Security,DC=corp,DC=local",
            PolicyEngine.NormalizeDistinguishedName(" CN = MFA Exempt , OU = IT Security , DC = corp , DC = local "));
        Assert.Equal(
            @"CN=Doe\, Jane,OU=IT,DC=corp,DC=local",
            PolicyEngine.NormalizeDistinguishedName(@"CN=Doe\, Jane, OU=IT , DC=corp , DC=local"));
        Assert.True(PolicyEngine.IsValidGroupTarget("CN=MFA Exempt, OU=IT Security, DC=corp, DC=local"));

        var rules = new List<DomainPolicyRule>
        {
            new()
            {
                Name = "Spaced DN Rule",
                Priority = 10,
                TargetAdGroup = "CN=MFA Exempt, OU=Security, DC=corp, DC=local",
                TargetOuDn = "OU=Engineering , DC=corp , DC=local",
                RequireForRdp = true,
                IsEnabled = true
            }
        };
        var user = new UserAccount
        {
            Domain = "CORP",
            SamAccountName = "alice",
            TotpEnrollments = [new TotpEnrollment { IsActive = true, IsConfirmed = true }]
        };
        var engine = new PolicyEngine(
            new FakeUserRepo([user]),
            new FakePolicyRepo(rules),
            new FakeAdService((d, u) => new AdUserInfo(
                d, u, null, u,
                "CN=alice,OU=Engineering,DC=corp,DC=local",
                ["CN=MFA Exempt,OU=Security,DC=corp,DC=local"],
                IsEnabled: true)),
            new NullAuditLogger());

        var res = await engine.EvaluateAsync(new PolicyEvaluationRequest("CORP", "alice", "WKSTN-01", "127.0.0.1", LogonScenario.RemoteDesktop, "dn1"));
        Assert.Equal(PolicyDecision.RequireMfa, res.Decision);
        Assert.Equal("Spaced DN Rule", res.MatchedRuleName);
    }
}
