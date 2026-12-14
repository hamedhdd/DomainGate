using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;

namespace DomainGate.Core.Services;

/// <summary>
/// Evaluates domain-wide MFA policy rules against AD group membership, OU path, logon scenario, and break-glass exemptions.
/// </summary>
public sealed class PolicyEngine : IPolicyEngine
{
    private readonly IUserRepository _users;
    private readonly IPolicyRepository _policies;
    private readonly IActiveDirectoryService _adService;
    private readonly IAuditLogger _audit;

    public PolicyEngine(
        IUserRepository users,
        IPolicyRepository policies,
        IActiveDirectoryService adService,
        IAuditLogger audit)
    {
        _users = users;
        _policies = policies;
        _adService = adService;
        _audit = audit;
    }

    public async Task<PolicyEvaluationResult> EvaluateAsync(PolicyEvaluationRequest request, CancellationToken ct = default)
    {
        var domain = LogSanitizer.NormalizeDomain(request.Domain);
        var username = LogSanitizer.NormalizeUsername(request.Username);

        var adUser = await _adService.ResolveUserAsync(domain, username, ct);
        var localUser = await _users.FindByDomainUserAsync(domain, username, ct);
        var rules = await _policies.ListEnabledOrderedAsync(ct);

        if (localUser is not null && localUser.IsDisabled)
        {
            await WriteAuditAsync(request, "PolicyEvaluated", "Denied", "Account disabled in DomainGate.", ct);
            return new PolicyEvaluationResult(PolicyDecision.Deny, AuthCompletionMode.PasswordValidated, [], null, "Authentication denied by policy.");
        }

        var matchedRule = FindMatchingRule(rules, adUser);
        if (matchedRule is null)
        {
            // Default fail-closed if no explicit bypass rule exists and rules table is empty;
            // otherwise if rules exist and none match, no MFA rule applies for this user scope.
            if (rules.Count == 0)
            {
                await WriteAuditAsync(request, "PolicyEvaluated", "Denied", "No active policy rules configured (fail-closed).", ct);
                return new PolicyEvaluationResult(PolicyDecision.Deny, AuthCompletionMode.PasswordValidated, [], null, "Authentication denied by policy.");
            }

            await WriteAuditAsync(request, "PolicyEvaluated", "Bypass", "User outside scoped MFA policy rules.", ct);
            return new PolicyEvaluationResult(PolicyDecision.Bypass, AuthCompletionMode.PasswordValidated, [], null, "No MFA policy matched.");
        }

        if (matchedRule.BypassBreakGlass && (localUser?.IsBreakGlass == true))
        {
            await WriteAuditAsync(request, "PolicyEvaluated", "BypassBreakGlass", $"Matched rule '{matchedRule.Name}'; break-glass bypass.", ct);
            return new PolicyEvaluationResult(PolicyDecision.Bypass, AuthCompletionMode.PasswordValidated, [], matchedRule.Name, "Break-glass account exempt from MFA.");
        }

        if (!RequiresMfaForScenario(matchedRule, request.Scenario))
        {
            await WriteAuditAsync(request, "PolicyEvaluated", "BypassScenario", $"Rule '{matchedRule.Name}' does not require MFA for {request.Scenario}.", ct);
            return new PolicyEvaluationResult(PolicyDecision.Bypass, AuthCompletionMode.PasswordValidated, [], matchedRule.Name, "Scenario exempt by policy.");
        }

        var availableFactors = GetAvailableFactors(localUser);
        var completionMode = localUser?.PreferredCompletionMode ?? AuthCompletionMode.PasswordValidated;

        if (availableFactors.Count == 0)
        {
            if (matchedRule.AllowUnenrolledGrace)
            {
                await WriteAuditAsync(request, "PolicyEvaluated", "GraceBypass", $"Unenrolled grace allowed by '{matchedRule.Name}'.", ct);
                return new PolicyEvaluationResult(PolicyDecision.Bypass, completionMode, [], matchedRule.Name, "Grace period active; enroll in self-service portal.");
            }

            await WriteAuditAsync(request, "PolicyEvaluated", "EnrollRequired", $"No MFA factors enrolled under '{matchedRule.Name}'.", ct);
            return new PolicyEvaluationResult(PolicyDecision.EnrollRequired, completionMode, [], matchedRule.Name, "MFA enrollment is required before login.");
        }

        await WriteAuditAsync(request, "PolicyEvaluated", "RequireMfa", $"Matched rule '{matchedRule.Name}'; {availableFactors.Count} factor(s) ready.", ct);
        return new PolicyEvaluationResult(PolicyDecision.RequireMfa, completionMode, availableFactors, matchedRule.Name, "Multi-factor authentication required.");
    }

    private static DomainPolicyRule? FindMatchingRule(IReadOnlyList<DomainPolicyRule> orderedRules, AdUserInfo? adUser)
    {
        foreach (var rule in orderedRules)
        {
            bool groupMatch = string.IsNullOrWhiteSpace(rule.TargetAdGroup)
                || rule.TargetAdGroup.Trim() == "*"
                || (adUser?.MemberOfGroups.Any(g => g.Equals(rule.TargetAdGroup.Trim(), StringComparison.OrdinalIgnoreCase)) == true);

            bool ouMatch = string.IsNullOrWhiteSpace(rule.TargetOuDn)
                || (adUser?.DistinguishedName?.EndsWith(rule.TargetOuDn.Trim(), StringComparison.OrdinalIgnoreCase) == true);

            if (groupMatch && ouMatch)
                return rule;
        }
        return null;
    }

    private static bool RequiresMfaForScenario(DomainPolicyRule rule, LogonScenario scenario) => scenario switch
    {
        LogonScenario.InteractiveLogon => rule.RequireForLogon,
        LogonScenario.WorkstationUnlock => rule.RequireForUnlock,
        LogonScenario.RemoteDesktop => rule.RequireForRdp,
        LogonScenario.UacElevation => rule.RequireForUac,
        _ => true // Fail-closed on unknown scenario
    };

    private static List<MfaFactorType> GetAvailableFactors(UserAccount? user)
    {
        var factors = new List<MfaFactorType>();
        if (user is null)
            return factors;

        if (user.TotpEnrollments.Any(t => t.IsActive && t.IsConfirmed))
            factors.Add(MfaFactorType.Totp);

        if (user.PushDevices.Any(d => d.IsActive))
            factors.Add(MfaFactorType.Push);

        if (user.RecoveryCodes.Any(c => !c.IsUsed))
            factors.Add(MfaFactorType.RecoveryCode);

        return factors;
    }

    private Task WriteAuditAsync(PolicyEvaluationRequest req, string eventType, string outcome, string detail, CancellationToken ct) =>
        _audit.WriteAsync(new AuditEventEntry(
            req.CorrelationId,
            eventType,
            outcome,
            LogSanitizer.NormalizeDomain(req.Domain),
            LogSanitizer.NormalizeUsername(req.Username),
            LogSanitizer.Sanitize(req.MachineName, 128),
            LogSanitizer.Sanitize(req.ClientIp, 64),
            req.Scenario,
            null,
            detail), ct);
}
