using System.Text.RegularExpressions;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;

namespace DomainGate.Core.Services;

/// <summary>
/// Evaluates domain-wide MFA policy rules strictly fail-closed:
/// - Unresolved accounts (unknown domain, local machine accounts, or AD lookup null) are NEVER bypassed.
/// - Disabled AD or local accounts are always denied.
/// - Accounts outside any matching rule are denied by default (no implicit bypass on rule miss).
/// - Group targets require '*', an AD security group SID (S-1-5-...), or a full Distinguished Name (CN=...,DC=...)
///   to prevent delegated OU admins from spoofing exemptions via duplicate bare group CNs.
/// </summary>
public sealed class PolicyEngine : IPolicyEngine
{
    private static readonly Regex SidRegex = new(@"^S-1-\d+(?:-\d+)+$", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private readonly IUserRepository _users;
    private readonly IPolicyRepository _policies;
    private readonly IActiveDirectoryService _adService;
    private readonly IAuditLogger _audit;
    private readonly IDomainCanonicalizer _domainCanonicalizer;

    public PolicyEngine(
        IUserRepository users,
        IPolicyRepository policies,
        IActiveDirectoryService adService,
        IAuditLogger audit,
        IDomainCanonicalizer? domainCanonicalizer = null)
    {
        _users = users;
        _policies = policies;
        _adService = adService;
        _audit = audit;
        _domainCanonicalizer = domainCanonicalizer ?? IdentityDomainCanonicalizer.Instance;
    }

    public async Task<PolicyEvaluationResult> EvaluateAsync(PolicyEvaluationRequest request, CancellationToken ct = default)
    {
        var domain = _domainCanonicalizer.Canonicalize(request.Domain);
        var username = LogSanitizer.NormalizeUsername(request.Username);

        if (string.IsNullOrWhiteSpace(domain) || string.IsNullOrWhiteSpace(username))
        {
            await WriteAuditAsync(request, "PolicyEvaluated", "Denied", "Missing domain or username.", ct);
            return new PolicyEvaluationResult(PolicyDecision.Deny, AuthCompletionMode.PasswordValidated, [], null, "Authentication denied by policy.");
        }

        var adUser = await _adService.ResolveUserAsync(domain, username, ct);
        var localUser = await _users.FindByDomainUserAsync(domain, username, ct);
        var rules = await _policies.ListEnabledOrderedAsync(ct);

        if (localUser is not null && localUser.IsDisabled)
        {
            await WriteAuditAsync(request, "PolicyEvaluated", "Denied", "Account disabled in DomainGate.", ct);
            return new PolicyEvaluationResult(PolicyDecision.Deny, AuthCompletionMode.PasswordValidated, [], null, "Authentication denied by policy.");
        }

        if (adUser is not null && !adUser.IsEnabled)
        {
            await WriteAuditAsync(request, "PolicyEvaluated", "Denied", "Account disabled in Active Directory.", ct);
            return new PolicyEvaluationResult(PolicyDecision.Deny, AuthCompletionMode.PasswordValidated, [], null, "Authentication denied by policy.");
        }

        // Unresolved user (local machine account, foreign/untrusted domain, or non-existent AD user):
        // NEVER implicitly bypass MFA! Only explicit local break-glass or enrolled MFA is permitted.
        if (adUser is null)
        {
            if (localUser is not null && localUser.IsBreakGlass)
            {
                await WriteAuditAsync(request, "PolicyEvaluated", "BypassBreakGlass", "Unresolved directory user explicitly marked as local break-glass.", ct);
                return new PolicyEvaluationResult(PolicyDecision.Bypass, AuthCompletionMode.PasswordValidated, [], "BreakGlass", "Break-glass account exempt from MFA.");
            }

            var localFactors = GetAvailableFactors(localUser);
            if (localFactors.Count > 0)
            {
                await WriteAuditAsync(request, "PolicyEvaluated", "RequireMfa", "Unresolved directory user forced through enrolled MFA factors.", ct);
                return new PolicyEvaluationResult(PolicyDecision.RequireMfa, localUser!.PreferredCompletionMode, localFactors, "UnresolvedEnforceMfa", "Multi-factor authentication required.");
            }

            await WriteAuditAsync(request, "PolicyEvaluated", "Denied", "User could not be resolved in Active Directory (fail-closed).", ct);
            return new PolicyEvaluationResult(PolicyDecision.Deny, AuthCompletionMode.PasswordValidated, [], null, "Account is not authorized for domain MFA bypass.");
        }

        // SECURITY: If AD tokenGroups could not be read (e.g. gMSA not in Windows Authorization Access Group)
        // and ANY enabled policy rule targets a group SID, fail closed so users can never fall through past a
        // stricter SID-targeted rule to a weaker '*' exemption or grace rule.
        if (!adUser.TokenGroupsResolved && rules.Any(r => IsSidGroupTarget(r.TargetAdGroup)))
        {
            if (localUser?.IsBreakGlass == true && rules.Any(r => r.BypassBreakGlass))
            {
                await WriteAuditAsync(request, "PolicyEvaluated", "BypassBreakGlass", "AD tokenGroups lookup incomplete, but account is explicit break-glass.", ct);
                return new PolicyEvaluationResult(PolicyDecision.Bypass, AuthCompletionMode.PasswordValidated, [], "BreakGlass", "Break-glass account exempt from MFA.");
            }

            var failClosedFactors = GetAvailableFactors(localUser);
            if (failClosedFactors.Count > 0)
            {
                await WriteAuditAsync(request, "PolicyEvaluated", "TokenGroupsUnavailableRequireMfa", "AD tokenGroups unavailable while SID-targeted rules exist; forcing MFA (fail-closed). Ensure service account is in Windows Authorization Access Group (S-1-5-32-560).", ct);
                return new PolicyEvaluationResult(PolicyDecision.RequireMfa, localUser!.PreferredCompletionMode, failClosedFactors, "TokenGroupsUnavailableFailClosed", "Multi-factor authentication required.");
            }

            await WriteAuditAsync(request, "PolicyEvaluated", "TokenGroupsUnavailableDenied", "AD tokenGroups unavailable while SID-targeted rules exist and user has no enrolled factors (fail-closed). Ensure service account is in Windows Authorization Access Group (S-1-5-32-560).", ct);
            return new PolicyEvaluationResult(PolicyDecision.Deny, AuthCompletionMode.PasswordValidated, [], "TokenGroupsUnavailableFailClosed", "Authentication denied: directory security group lookup incomplete.");
        }

        var matchedRule = FindMatchingRule(rules, adUser);
        if (matchedRule is null)
        {
            // Strict fail-closed: unmatched users are NEVER implicitly bypassed.
            var fallbackFactors = GetAvailableFactors(localUser);
            if (fallbackFactors.Count > 0)
            {
                await WriteAuditAsync(request, "PolicyEvaluated", "RequireMfa", "No scoped rule matched; forcing MFA (fail-closed).", ct);
                return new PolicyEvaluationResult(PolicyDecision.RequireMfa, localUser!.PreferredCompletionMode, fallbackFactors, "DefaultFailClosed", "Multi-factor authentication required.");
            }

            await WriteAuditAsync(request, "PolicyEvaluated", "Denied", "No policy rule matched and no MFA factors enrolled (fail-closed).", ct);
            return new PolicyEvaluationResult(PolicyDecision.Deny, AuthCompletionMode.PasswordValidated, [], null, "Authentication denied by policy.");
        }

        if (matchedRule.BypassBreakGlass && (localUser?.IsBreakGlass == true))
        {
            await WriteAuditAsync(request, "PolicyEvaluated", "BypassBreakGlass", $"Matched rule '{matchedRule.Name}'; break-glass bypass.", ct);
            return new PolicyEvaluationResult(PolicyDecision.Bypass, AuthCompletionMode.PasswordValidated, [], matchedRule.Name, "Break-glass account exempt from MFA.");
        }

        if (!RequiresMfaForScenario(matchedRule, request.Scenario))
        {
            await WriteAuditAsync(request, "PolicyEvaluated", "BypassScenario", $"Rule '{matchedRule.Name}' explicitly exempts {request.Scenario}.", ct);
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

            bool hasInvite = localUser is not null && localUser.HasActiveLoginEnrollmentInvite(DateTimeOffset.UtcNow);
            bool loginEnrollEligible = matchedRule.AllowLoginScreenEnrollment && hasInvite;

            string detail = loginEnrollEligible
                ? $"No MFA factors enrolled under '{matchedRule.Name}'; admin login-screen enrollment invite active."
                : hasInvite
                    ? $"No MFA factors enrolled under '{matchedRule.Name}'; user has an active invite, but policy '{matchedRule.Name}' has AllowLoginScreenEnrollment=false."
                    : $"No MFA factors enrolled under '{matchedRule.Name}'.";

            await WriteAuditAsync(request, "PolicyEvaluated", "EnrollRequired", detail, ct);
            return new PolicyEvaluationResult(
                PolicyDecision.EnrollRequired,
                completionMode,
                [],
                matchedRule.Name,
                loginEnrollEligible
                    ? "Enter your one-time IT enrollment invite code to set up 2FA."
                    : "MFA enrollment is required before login.",
                LoginEnrollmentEligible: loginEnrollEligible);
        }

        await WriteAuditAsync(request, "PolicyEvaluated", "RequireMfa", $"Matched rule '{matchedRule.Name}'; {availableFactors.Count} factor(s) ready.", ct);
        return new PolicyEvaluationResult(PolicyDecision.RequireMfa, completionMode, availableFactors, matchedRule.Name, "Multi-factor authentication required.");
    }

    public static bool IsSidGroupTarget(string? targetAdGroup) =>
        !string.IsNullOrWhiteSpace(targetAdGroup) && SidRegex.IsMatch(targetAdGroup.Trim());

    /// <summary>
    /// Normalizes RFC 4514 Distinguished Names by trimming whitespace around unescaped commas and '=' signs
    /// while preserving escaped characters (e.g. "\," inside a CN).
    /// </summary>
    public static string NormalizeDistinguishedName(string? dn)
    {
        if (string.IsNullOrWhiteSpace(dn))
            return string.Empty;

        string trimmed = dn.Trim();
        var segments = new List<string>();
        var current = new System.Text.StringBuilder(trimmed.Length);
        bool escaped = false;

        foreach (char c in trimmed)
        {
            if (escaped)
            {
                current.Append(c);
                escaped = false;
                continue;
            }
            if (c == '\\')
            {
                current.Append(c);
                escaped = true;
                continue;
            }
            if (c == ',')
            {
                segments.Add(NormalizeRdn(current.ToString()));
                current.Clear();
                continue;
            }
            current.Append(c);
        }
        segments.Add(NormalizeRdn(current.ToString()));
        return string.Join(",", segments);
    }

    private static string NormalizeRdn(string rdn)
    {
        string t = rdn.Trim();
        int eqIdx = -1;
        bool escaped = false;
        for (int i = 0; i < t.Length; i++)
        {
            if (escaped) { escaped = false; continue; }
            if (t[i] == '\\') { escaped = true; continue; }
            if (t[i] == '=') { eqIdx = i; break; }
        }
        if (eqIdx <= 0)
            return t;

        string attr = t[..eqIdx].Trim();
        string val = t[(eqIdx + 1)..].Trim();
        return $"{attr}={val}";
    }

    /// <summary>
    /// Validates that a policy group selector is unambiguous: wildcard ('*' or empty),
    /// an AD security group SID ('S-1-5-...'), or a full Distinguished Name ('CN=...,DC=...').
    /// Bare group CNs (e.g. 'MFA-Exempt-RDP') are strictly rejected to prevent OU group-name spoofing.
    /// </summary>
    public static bool IsValidGroupTarget(string? targetAdGroup)
    {
        if (string.IsNullOrWhiteSpace(targetAdGroup))
            return true;

        string trimmed = targetAdGroup.Trim();
        if (trimmed == "*")
            return true;

        if (SidRegex.IsMatch(trimmed))
            return true;

        string normalizedDn = NormalizeDistinguishedName(trimmed);
        // Require full Distinguished Name anchored to a domain partition (CN=...,DC=...)
        if (normalizedDn.StartsWith("CN=", StringComparison.OrdinalIgnoreCase) &&
            normalizedDn.Contains(",DC=", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    public static string NormalizeGroupTarget(string? targetAdGroup)
    {
        if (string.IsNullOrWhiteSpace(targetAdGroup))
            return "*";

        string trimmed = targetAdGroup.Trim();
        if (trimmed == "*" || SidRegex.IsMatch(trimmed))
            return trimmed.ToUpperInvariant();

        return NormalizeDistinguishedName(trimmed);
    }

    private static DomainPolicyRule? FindMatchingRule(IReadOnlyList<DomainPolicyRule> orderedRules, AdUserInfo adUser)
    {
        string normalizedUserDn = NormalizeDistinguishedName(adUser.DistinguishedName);
        var normalizedUserGroups = adUser.MemberOfGroups
            .Select(g => SidRegex.IsMatch(g.Trim()) ? g.Trim() : NormalizeDistinguishedName(g))
            .ToArray();

        foreach (var rule in orderedRules)
        {
            string targetGroup = rule.TargetAdGroup?.Trim() ?? string.Empty;
            bool groupMatch;
            if (string.IsNullOrEmpty(targetGroup) || targetGroup == "*")
            {
                groupMatch = true;
            }
            else if (!IsValidGroupTarget(targetGroup))
            {
                // Fail-closed: legacy/ambiguous bare CN group rules NEVER match, preventing OU group-name spoofing.
                groupMatch = false;
            }
            else
            {
                string normTarget = SidRegex.IsMatch(targetGroup) ? targetGroup : NormalizeDistinguishedName(targetGroup);
                groupMatch = normalizedUserGroups.Any(g => g.Equals(normTarget, StringComparison.OrdinalIgnoreCase));
            }

            bool ouMatch;
            if (string.IsNullOrWhiteSpace(rule.TargetOuDn))
            {
                ouMatch = true;
            }
            else
            {
                string normTargetOu = NormalizeDistinguishedName(rule.TargetOuDn);
                ouMatch = !string.IsNullOrEmpty(normalizedUserDn)
                    && normalizedUserDn.EndsWith(normTargetOu, StringComparison.OrdinalIgnoreCase);
            }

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
            _domainCanonicalizer.Canonicalize(req.Domain),
            LogSanitizer.NormalizeUsername(req.Username),
            LogSanitizer.Sanitize(req.MachineName, 128),
            LogSanitizer.Sanitize(req.ClientIp, 64),
            req.Scenario,
            null,
            detail), ct);
}
