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
    private readonly ITrustedMachineSessionRepository? _trustedSessions;
    private readonly IReadOnlyCollection<string>? _extraPrivilegedGroups;
    private readonly DomainGateSecurityOptions _securityOptions;

    public PolicyEngine(
        IUserRepository users,
        IPolicyRepository policies,
        IActiveDirectoryService adService,
        IAuditLogger audit,
        IDomainCanonicalizer? domainCanonicalizer = null,
        ITrustedMachineSessionRepository? trustedSessions = null,
        IReadOnlyCollection<string>? extraPrivilegedGroups = null,
        DomainGateSecurityOptions? securityOptions = null)
    {
        _users = users;
        _policies = policies;
        _adService = adService;
        _audit = audit;
        _domainCanonicalizer = domainCanonicalizer ?? IdentityDomainCanonicalizer.Instance;
        _trustedSessions = trustedSessions;
        _extraPrivilegedGroups = extraPrivilegedGroups;
        _securityOptions = securityOptions ?? new DomainGateSecurityOptions();
    }

    public async Task<int> GetTrustedMachineWindowMinutesAsync(string domain, string username, CancellationToken ct = default)
    {
        var normDomain = _domainCanonicalizer.Canonicalize(domain);
        var normUser = LogSanitizer.NormalizeUsername(username);
        if (string.IsNullOrWhiteSpace(normDomain) || string.IsNullOrWhiteSpace(normUser))
            return 0;

        var adUser = await _adService.ResolveUserAsync(normDomain, normUser, ct);
        if (adUser is null || !adUser.IsEnabled)
            return 0;

        var rules = await _policies.ListEnabledOrderedAsync(ct);
        var matched = FindMatchingRule(rules, adUser);
        return matched is not null && matched.TrustedMachineWindowMinutes > 0
            ? matched.TrustedMachineWindowMinutes
            : 0;
    }

    public async Task<bool> ShouldRequirePushNumberMatchingAsync(
        string domain,
        string username,
        LogonScenario scenario = LogonScenario.Unknown,
        string? clientIp = null,
        CancellationToken ct = default)
    {
        // Fail-safe against MFA fatigue: always require 2-digit number matching for RemoteDesktop,
        // unknown scenarios, or any non-local remote client IP. One-tap approval is permitted ONLY
        // for local console WorkstationUnlock when an enabled matching rule explicitly opts out.
        if (scenario != LogonScenario.WorkstationUnlock)
            return true;

        if (!IsLocalConsoleClientIp(clientIp))
            return true;

        var normDomain = _domainCanonicalizer.Canonicalize(domain);
        var normUser = LogSanitizer.NormalizeUsername(username);
        if (string.IsNullOrWhiteSpace(normDomain) || string.IsNullOrWhiteSpace(normUser))
            return true;

        try
        {
            var adUser = await _adService.ResolveUserAsync(normDomain, normUser, ct);
            if (adUser is null || !adUser.IsEnabled)
                return true;

            // Privileged / Tier-0 accounts NEVER match the one-tap opt-out; number matching is always enforced.
            if (!adUser.TokenGroupsResolved || PrivilegedAccountEvaluator.IsPrivileged(adUser, _extraPrivilegedGroups))
                return true;

            var rules = await _policies.ListEnabledOrderedAsync(ct);
            var matched = FindMatchingRule(rules, adUser);
            return matched is null || matched.RequirePushNumberMatching;
        }
        catch
        {
            // Never weaken MFA on directory lookup errors; fail-safe to number matching.
            return true;
        }
    }

    public async Task<AccountPrivilegeStatus> GetAccountPrivilegeStatusAsync(
        string domain,
        string username,
        CancellationToken ct = default)
    {
        var normDomain = _domainCanonicalizer.Canonicalize(domain);
        var normUser = LogSanitizer.NormalizeUsername(username);
        if (string.IsNullOrWhiteSpace(normDomain) || string.IsNullOrWhiteSpace(normUser))
            return AccountPrivilegeStatus.Unknown;

        try
        {
            var adUser = await _adService.ResolveUserAsync(normDomain, normUser, ct);
            return ClassifyPrivilegeStatus(adUser);
        }
        catch
        {
            return AccountPrivilegeStatus.Unknown;
        }
    }

    public async Task<bool> IsPrivilegedAccountAsync(
        string domain,
        string username,
        CancellationToken ct = default)
        => await GetAccountPrivilegeStatusAsync(domain, username, ct) != AccountPrivilegeStatus.NotPrivileged;

    public async Task<WebAppAuthenticatorEvaluation> EvaluateWebAppAuthenticatorAsync(
        string domain,
        string username,
        CancellationToken ct = default)
    {
        var normDomain = _domainCanonicalizer.Canonicalize(domain);
        var normUser = LogSanitizer.NormalizeUsername(username);
        if (string.IsNullOrWhiteSpace(normDomain) || string.IsNullOrWhiteSpace(normUser))
            return new WebAppAuthenticatorEvaluation(false, AccountPrivilegeStatus.Unknown);

        try
        {
            // Single AD lookup for both policy evaluation and privilege classification
            // (eliminates TOCTOU race between the two checks and saves a directory round trip).
            var adUser = await _adService.ResolveUserAsync(normDomain, normUser, ct);
            var privStatus = ClassifyPrivilegeStatus(adUser);
            if (adUser is null || privStatus == AccountPrivilegeStatus.Unknown)
                return new WebAppAuthenticatorEvaluation(false, AccountPrivilegeStatus.Unknown);

            if (!adUser.IsEnabled)
                return new WebAppAuthenticatorEvaluation(false, privStatus);

            var rules = await _policies.ListEnabledOrderedAsync(ct);
            var matched = FindMatchingRule(rules, adUser);
            if (matched is null || !matched.AllowWebAppAuthenticators)
                return new WebAppAuthenticatorEvaluation(false, privStatus);

            if (privStatus == AccountPrivilegeStatus.Privileged)
            {
                bool allowed = _securityOptions.AllowPrivilegedWebAppAuthenticators
                    && matched.AllowPrivilegedWebAppAuthenticators
                    && _securityOptions.PwaHostedSeparately;
                return new WebAppAuthenticatorEvaluation(allowed, privStatus);
            }

            return new WebAppAuthenticatorEvaluation(true, AccountPrivilegeStatus.NotPrivileged);
        }
        catch
        {
            // Fail closed on AD lookup errors while signalling Unknown so callers never demote devices.
            return new WebAppAuthenticatorEvaluation(false, AccountPrivilegeStatus.Unknown);
        }
    }

    public async Task<bool> ShouldAllowWebAppAuthenticatorAsync(
        string domain,
        string username,
        CancellationToken ct = default)
        => (await EvaluateWebAppAuthenticatorAsync(domain, username, ct)).Allowed;

    private AccountPrivilegeStatus ClassifyPrivilegeStatus(AdUserInfo? adUser)
    {
        if (adUser is null)
            return AccountPrivilegeStatus.Unknown;

        if (PrivilegedAccountEvaluator.IsPrivileged(adUser, _extraPrivilegedGroups))
            return AccountPrivilegeStatus.Privileged;

        if (!adUser.TokenGroupsResolved)
            return AccountPrivilegeStatus.Unknown;

        return AccountPrivilegeStatus.NotPrivileged;
    }

    private static bool IsLocalConsoleClientIp(string? clientIp)
    {
        if (string.IsNullOrWhiteSpace(clientIp))
            return true;
        string trimmed = clientIp.Trim();
        return trimmed.Equals("127.0.0.1", StringComparison.Ordinal)
            || trimmed.Equals("::1", StringComparison.Ordinal)
            || trimmed.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("local", StringComparison.OrdinalIgnoreCase);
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

        var now = DateTimeOffset.UtcNow;
        if (localUser is not null && localUser.LockoutUntilUtc is not null && localUser.LockoutUntilUtc > now)
        {
            int secsLeft = Math.Max(1, (int)Math.Ceiling((localUser.LockoutUntilUtc.Value - now).TotalSeconds));
            string waitStr = secsLeft >= 60 ? $"{secsLeft / 60}m {secsLeft % 60}s" : $"{secsLeft}s";
            await WriteAuditAsync(request, "PolicyEvaluated", "LockedOut", $"Account locked for another {secsLeft}s.", ct);
            return new PolicyEvaluationResult(PolicyDecision.Deny, localUser.PreferredCompletionMode, [], null, $"Account locked due to too many failed attempts. Try again in {waitStr}.", false, secsLeft);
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

        // Helpdesk temporary MFA bypass (one-time or time-limited, strictly audited with granting admin & reason)
        if (localUser is not null && localUser.HasActiveTemporaryBypass(now))
        {
            if (request.DryRun)
            {
                string usesText = localUser.TemporaryBypassRemainingUses is null
                    ? "time-limited"
                    : $"{localUser.TemporaryBypassRemainingUses.Value} use(s) remaining";
                return new PolicyEvaluationResult(
                    PolicyDecision.Bypass,
                    completionMode,
                    availableFactors,
                    matchedRule.Name,
                    $"Temporary bypass active ({usesText}), not consumed by test.");
            }

            string grantedBy = localUser.TemporaryBypassGrantedBy ?? "admin";
            string reason = localUser.TemporaryBypassReason ?? "Helpdesk temporary bypass";
            if (localUser.TemporaryBypassRemainingUses is not null)
            {
                localUser.TemporaryBypassRemainingUses = Math.Max(0, localUser.TemporaryBypassRemainingUses.Value - 1);
                if (localUser.TemporaryBypassRemainingUses == 0)
                {
                    localUser.TemporaryBypassUntilUtc = null;
                    localUser.TemporaryBypassRemainingUses = null;
                }
                await _users.SaveChangesAsync(ct);
            }
            await WriteAuditAsync(request, "SecurityAlert_TemporaryBypassUsed", "BypassTemporary",
                $"Temporary bypass granted by '{grantedBy}' used on {request.MachineName} ({request.Scenario}). Reason: {reason}", ct);
            return new PolicyEvaluationResult(PolicyDecision.Bypass, completionMode, availableFactors, matchedRule.Name, "Temporary helpdesk MFA bypass active.");
        }

        // Trusted-machine window: per-user + per-authenticated-machine grace after a verified MFA
        // (covers Unlock and RemoteDesktop reconnects by default, optionally Logon, never UAC).
        if (localUser is not null
            && availableFactors.Count > 0
            && matchedRule.TrustedMachineWindowMinutes > 0
            && IsTrustedWindowEligibleScenario(matchedRule, request.Scenario)
            && _trustedSessions is not null)
        {
            var trusted = await _trustedSessions.FindActiveAsync(localUser.Id, request.MachineName, now, ct);
            if (trusted is not null)
            {
                int minsLeft = Math.Max(1, (int)Math.Ceiling((trusted.TrustedUntilUtc - now).TotalMinutes));
                await WriteAuditAsync(request, "TrustedMachineBypass", "BypassTrustedMachine",
                    $"Trusted-machine window active on {request.MachineName} ({request.Scenario}); {minsLeft}m remaining under rule '{matchedRule.Name}'.", ct);
                return new PolicyEvaluationResult(PolicyDecision.Bypass, completionMode, availableFactors, matchedRule.Name, $"Trusted machine window active ({minsLeft}m remaining).", false, null, matchedRule.TrustedMachineWindowMinutes);
            }
        }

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
        return new PolicyEvaluationResult(PolicyDecision.RequireMfa, completionMode, availableFactors, matchedRule.Name, "Multi-factor authentication required.", false, null, matchedRule.TrustedMachineWindowMinutes);
    }

    private static bool IsTrustedWindowEligibleScenario(DomainPolicyRule rule, LogonScenario scenario) => scenario switch
    {
        LogonScenario.WorkstationUnlock => true,
        LogonScenario.RemoteDesktop => true,
        LogonScenario.InteractiveLogon => rule.TrustedWindowIncludeLogon,
        LogonScenario.UacElevation => false, // UAC elevation is never bypassed by a trusted-machine window
        _ => false
    };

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
        req.DryRun
            ? Task.CompletedTask
            : _audit.WriteAsync(new AuditEventEntry(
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
