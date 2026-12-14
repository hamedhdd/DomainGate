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
            new() { Name = "Admins Only", Priority = 10, TargetAdGroup = "Domain Admins", IsEnabled = true }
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
            new() { Name = "Admins Only", Priority = 10, TargetAdGroup = "Domain Admins", IsEnabled = true }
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
}
