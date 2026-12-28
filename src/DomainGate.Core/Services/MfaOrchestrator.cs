using System.Collections.Concurrent;
using System.Security.Cryptography;
using DomainGate.Core.Crypto;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;

namespace DomainGate.Core.Services;

/// <summary>
/// Coordinates MFA verification (TOTP, Recovery Code, Push with Number Matching), lockout/rate limiting,
/// short-lived decision token issuance, and tamper-evident audit logging.
/// </summary>
public sealed class MfaOrchestrator
{
    private const int MaxConsecutiveFailures = 5;
    private static readonly TimeSpan BaseLockoutDuration = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan MaxPairLockoutDuration = TimeSpan.FromHours(4);
    private static readonly TimeSpan MaxUserWideLockoutDuration = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan PushLifetime = TimeSpan.FromSeconds(60);

    private readonly IUserRepository _users;
    private readonly IPushChallengeRepository _pushChallenges;
    private readonly IReadOnlyDictionary<MfaFactorType, IMfaFactorProvider> _providers;
    private readonly IPushSignatureVerifier _pushSignatureVerifier;
    private readonly IDecisionTokenService _decisionTokens;
    private readonly IRateLimiter _rateLimiter;
    private readonly IAuditLogger _audit;
    private readonly TimeProvider _timeProvider;
    private readonly IDomainCanonicalizer _domainCanonicalizer;
    private readonly ITrustedMachineSessionRepository? _trustedSessions;
    private readonly IPolicyEngine? _policyEngine;
    private readonly IMachineRepository? _machines;
    private readonly IUserMachineFailureTracker _failureTracker;
    private readonly MachineSprayOptions _sprayOptions;
    private readonly IPushWakeupNotifier? _pushWakeupNotifier;
    private readonly IWebAuthnAssertionVerifier _webAuthnVerifier;

    public MfaOrchestrator(
        IUserRepository users,
        IPushChallengeRepository pushChallenges,
        IEnumerable<IMfaFactorProvider> providers,
        IPushSignatureVerifier pushSignatureVerifier,
        IDecisionTokenService decisionTokens,
        IRateLimiter rateLimiter,
        IAuditLogger audit,
        TimeProvider? timeProvider = null,
        IDomainCanonicalizer? domainCanonicalizer = null,
        ITrustedMachineSessionRepository? trustedSessions = null,
        IPolicyEngine? policyEngine = null,
        IMachineRepository? machines = null,
        IUserMachineFailureTracker? failureTracker = null,
        MachineSprayOptions? sprayOptions = null,
        IPushWakeupNotifier? pushWakeupNotifier = null,
        IWebAuthnAssertionVerifier? webAuthnVerifier = null)
    {
        _users = users;
        _pushChallenges = pushChallenges;
        _providers = providers.ToDictionary(p => p.FactorType);
        _pushSignatureVerifier = pushSignatureVerifier;
        _decisionTokens = decisionTokens;
        _rateLimiter = rateLimiter;
        _audit = audit;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _domainCanonicalizer = domainCanonicalizer ?? IdentityDomainCanonicalizer.Instance;
        _trustedSessions = trustedSessions;
        _policyEngine = policyEngine;
        _machines = machines;
        _failureTracker = failureTracker ?? new InMemoryUserMachineFailureTracker();
        _sprayOptions = sprayOptions ?? new MachineSprayOptions();
        _pushWakeupNotifier = pushWakeupNotifier;
        _webAuthnVerifier = webAuthnVerifier ?? new WebAuthnAssertionVerifier();
    }

    private static TimeSpan ComputeEffectiveLockoutDuration(int pairLockoutCount, int userWideLockoutCount)
    {
        int pairShift = Math.Clamp(pairLockoutCount, 0, 10);
        double pairMinutes = Math.Min(MaxPairLockoutDuration.TotalMinutes, BaseLockoutDuration.TotalMinutes * Math.Pow(2, pairShift));

        int userShift = Math.Clamp(userWideLockoutCount, 0, 10);
        double userMinutes = Math.Min(MaxUserWideLockoutDuration.TotalMinutes, BaseLockoutDuration.TotalMinutes * Math.Pow(2, userShift));

        return TimeSpan.FromMinutes(Math.Max(pairMinutes, userMinutes));
    }

    private static string FormatLockoutDurationLabel(TimeSpan duration)
    {
        int totalMinutes = Math.Max(1, (int)Math.Round(duration.TotalMinutes));
        if (totalMinutes >= 60 && totalMinutes % 60 == 0)
        {
            int hours = totalMinutes / 60;
            return $"{hours}-hour";
        }
        return $"{totalMinutes}-minute";
    }

    private static string FormatWaitDuration(int totalSeconds)
    {
        int clamped = Math.Max(1, totalSeconds);
        return clamped >= 60 ? $"{clamped / 60}m {clamped % 60}s" : $"{clamped}s";
    }

    public async Task<MfaVerificationResult> VerifyFactorAsync(MfaVerificationRequest request, CancellationToken ct = default)
    {
        var domain = _domainCanonicalizer.Canonicalize(request.Domain);
        var username = LogSanitizer.NormalizeUsername(request.Username);
        var machine = LogSanitizer.Sanitize(request.MachineName, 128).ToUpperInvariant();
        var now = _timeProvider.GetUtcNow();

        if (!request.SkipMachineLimitsAndSpray)
        {
            var machineRl = await _rateLimiter.CheckAndConsumeAsync($"verify-machine:{machine}", 30, TimeSpan.FromMinutes(1), ct);
            if (!machineRl.Allowed)
            {
                await WriteAuditAsync(request, "MfaVerify", "MachineRateLimited", request.Factor.ToString(), $"Machine throttled ({machineRl.RetryAfterSeconds}s).", ct);
                return new MfaVerificationResult(false, request.Factor, AuthCompletionMode.PasswordValidated, "Too many attempts. Try again shortly.");
            }
        }

        var rl = await _rateLimiter.CheckAndConsumeAsync($"verify:{domain}\\{username}", 10, TimeSpan.FromMinutes(1), ct);
        if (!rl.Allowed)
        {
            await WriteAuditAsync(request, "MfaVerify", "RateLimited", request.Factor.ToString(), $"Retry after {rl.RetryAfterSeconds}s.", ct);
            return new MfaVerificationResult(false, request.Factor, AuthCompletionMode.PasswordValidated, "Too many attempts. Try again shortly.");
        }

        var user = await _users.FindByDomainUserAsync(domain, username, ct);
        if (user is null || user.IsDisabled)
        {
            await WriteAuditAsync(request, "MfaVerify", "Failed", request.Factor.ToString(), "User not found or disabled.", ct);
            return new MfaVerificationResult(false, request.Factor, AuthCompletionMode.PasswordValidated, "Verification failed.");
        }

        if (user.LockoutUntilUtc is not null && user.LockoutUntilUtc > now)
        {
            int secsLeft = Math.Max(1, (int)Math.Ceiling((user.LockoutUntilUtc.Value - now).TotalSeconds));
            await WriteAuditAsync(request, "MfaVerify", "LockedOut", request.Factor.ToString(), $"Account locked until {user.LockoutUntilUtc:O} ({secsLeft}s remaining).", ct);
            return new MfaVerificationResult(false, request.Factor, user.PreferredCompletionMode,
                $"Account locked due to too many failed attempts. Try again in {FormatWaitDuration(secsLeft)}.",
                null, null, 0, secsLeft);
        }

        if (!_providers.TryGetValue(request.Factor, out var provider))
        {
            await WriteAuditAsync(request, "MfaVerify", "UnsupportedFactor", request.Factor.ToString(), "No provider registered.", ct);
            return new MfaVerificationResult(false, request.Factor, user.PreferredCompletionMode, "Verification failed.");
        }

        var result = await provider.VerifyAsync(user, request, ct);
        if (result.Succeeded)
        {
            user.FailedAttempts = 0;
            user.LockoutCount = 0;
            user.LockoutUntilUtc = null;
            user.LastAuthenticatedAtUtc = now;
            await _users.SaveChangesAsync(ct);
            await _failureTracker.ResetUserMachineLockoutCountAsync(user.Id, machine, ct);

            var (token, exp) = _decisionTokens.IssueDecisionToken(domain, username, request.MachineName, request.Scenario, request.Factor);
            await WriteAuditAsync(request, "MfaVerify", "Succeeded", request.Factor.ToString(), result.Message, ct);

            return result with { DecisionToken = token, DecisionExpiresUtc = exp };
        }

        // Cross-user machine spray detection: if >= threshold distinct users fail on this machine within window,
        // alert SIEM and (unless exempt or alert-only) quarantine the machine by ID.
        // Only suppress user lockout counting when the machine was actually quarantined.
        if (!request.SkipMachineLimitsAndSpray)
        {
            int sprayThreshold = Math.Max(1, _sprayOptions.DistinctUserThreshold);
            var sprayWindow = TimeSpan.FromMinutes(Math.Max(1, _sprayOptions.WindowMinutes));
            bool isMachineSpraying = await _failureTracker.RecordMachineFailureAndCheckSprayAsync(
                machine, user.Id, now, sprayThreshold, sprayWindow, ct);
            if (isMachineSpraying)
            {
                bool isExempt = _sprayOptions.ExemptMachines.Any(m =>
                    string.Equals(m, machine, StringComparison.OrdinalIgnoreCase));

                if (isExempt || !_sprayOptions.QuarantineOnSpray)
                {
                    await WriteAuditAsync(request, "SecurityAlert_MachineSprayDetected", "AlertOnly", request.Factor.ToString(),
                        $"Machine '{machine}' exceeded {sprayThreshold} distinct failing users in {sprayWindow.TotalMinutes}m (alert-only/exempt host; lockout counting continues).", ct);
                }
                else
                {
                    bool quarantined = false;
                    if (_machines is not null)
                    {
                        var regMachine = request.MachineId is not null
                            ? await _machines.FindByIdAsync(request.MachineId.Value, ct)
                            : await _machines.FindByNameAsync(domain, machine, ct);
                        if (regMachine is not null)
                        {
                            if (regMachine.IsActive)
                            {
                                regMachine.IsActive = false;
                                regMachine.QuarantinedAtUtc = now;
                                regMachine.QuarantineReason = $"Spray detected ({sprayThreshold} distinct failing users in {sprayWindow.TotalMinutes}m)";
                                await _machines.SaveChangesAsync(ct);
                            }
                            quarantined = true;
                        }
                    }

                    if (quarantined)
                    {
                        await WriteAuditAsync(request, "SecurityAlert_MachineSprayDetected", "MachineQuarantined", request.Factor.ToString(),
                            $"Machine '{machine}' exceeded {sprayThreshold} distinct failing users in {sprayWindow.TotalMinutes}m; suppressed user lockout and quarantined machine.", ct);
                        return new MfaVerificationResult(false, request.Factor, user.PreferredCompletionMode,
                            "Verification failed. Machine activity has been flagged for review.");
                    }

                    await WriteAuditAsync(request, "SecurityAlert_MachineSprayDetected", "QuarantineTargetMissing", request.Factor.ToString(),
                        $"Machine '{machine}' exceeded {sprayThreshold} distinct failing users in {sprayWindow.TotalMinutes}m, but quarantine target was not found; falling through to normal lockout.", ct);
                }
            }
        }

        int pairLockoutCount = await _failureTracker.GetUserMachineLockoutCountAsync(user.Id, machine, ct);
        user.FailedAttempts++;
        bool lockedNow = user.FailedAttempts >= MaxConsecutiveFailures;
        int remaining = Math.Max(0, MaxConsecutiveFailures - user.FailedAttempts);
        int? lockSecs = null;
        string failMsg;
        string auditOutcome;
        if (lockedNow)
        {
            var lockoutSpan = ComputeEffectiveLockoutDuration(pairLockoutCount, user.LockoutCount);
            int newPairLockoutCount = await _failureTracker.IncrementUserMachineLockoutCountAsync(user.Id, machine, now, ct);
            user.LockoutCount++;
            user.LockoutUntilUtc = now.Add(lockoutSpan);
            user.FailedAttempts = 0;
            lockSecs = (int)lockoutSpan.TotalSeconds;
            failMsg = $"Too many failed attempts. Account locked for {FormatWaitDuration(lockSecs.Value)}.";
            auditOutcome = Math.Max(newPairLockoutCount, user.LockoutCount) >= 3 ? "RepeatedLockout" : "LockedOut";
            if (_trustedSessions is not null)
                await _trustedSessions.RevokeForUserAsync(user.Id, ct);
        }
        else
        {
            var nextLockoutSpan = ComputeEffectiveLockoutDuration(pairLockoutCount, user.LockoutCount);
            failMsg = $"Invalid code. {remaining} {(remaining == 1 ? "try" : "tries")} remaining before {FormatLockoutDurationLabel(nextLockoutSpan)} lockout.";
            auditOutcome = "Failed";
        }
        await _users.SaveChangesAsync(ct);

        await WriteAuditAsync(request, "MfaVerify", auditOutcome, request.Factor.ToString(),
            lockedNow ? $"Account locked for {FormatWaitDuration(lockSecs!.Value)} after {MaxConsecutiveFailures} failures (lockout #{user.LockoutCount})." : $"Factor verification rejected ({remaining} tries remaining).", ct);
        return new MfaVerificationResult(false, request.Factor, user.PreferredCompletionMode, failMsg, null, null, remaining, lockSecs);
    }

    public async Task<PushInitiationResult> InitiatePushAsync(PushInitiationRequest request, CancellationToken ct = default)
    {
        var domain = _domainCanonicalizer.Canonicalize(request.Domain);
        var username = LogSanitizer.NormalizeUsername(request.Username);
        var machine = LogSanitizer.Sanitize(request.MachineName, 128).ToUpperInvariant();
        var now = _timeProvider.GetUtcNow();

        if (!request.SkipMachineRateLimit)
        {
            var machineRl = await _rateLimiter.CheckAndConsumeAsync($"push-machine:{machine}", 12, TimeSpan.FromMinutes(2), ct);
            if (!machineRl.Allowed)
            {
                await _audit.WriteAsync(new AuditEventEntry(
                    request.CorrelationId, "PushInitiate", "MachineRateLimited", domain, username,
                    machine, LogSanitizer.Sanitize(request.ClientIp, 64),
                    request.Scenario, nameof(MfaFactorType.Push), $"Machine push rate limit hit ({machineRl.RetryAfterSeconds}s)."), ct);
                return new PushInitiationResult(false, Guid.Empty, string.Empty, now, "Too many push requests from this workstation.");
            }
        }

        // Strict push throttling to defeat MFA fatigue / bombing.
        var rl = await _rateLimiter.CheckAndConsumeAsync($"push:{domain}\\{username}", 4, TimeSpan.FromMinutes(2), ct);
        if (!rl.Allowed)
        {
            await _audit.WriteAsync(new AuditEventEntry(
                request.CorrelationId, "PushInitiate", "RateLimited", domain, username,
                LogSanitizer.Sanitize(request.MachineName, 128), LogSanitizer.Sanitize(request.ClientIp, 64),
                request.Scenario, nameof(MfaFactorType.Push), $"Push throttled ({rl.RetryAfterSeconds}s)."), ct);
            return new PushInitiationResult(false, Guid.Empty, string.Empty, now, "Too many push requests. Use TOTP or wait.");
        }

        var user = await _users.FindByDomainUserAsync(domain, username, ct);
        if (user is null || user.IsDisabled || !user.PushDevices.Any(d => d.IsActive))
        {
            await _audit.WriteAsync(new AuditEventEntry(
                request.CorrelationId, "PushInitiate", "Failed", domain, username,
                LogSanitizer.Sanitize(request.MachineName, 128), LogSanitizer.Sanitize(request.ClientIp, 64),
                request.Scenario, nameof(MfaFactorType.Push), "No active push device enrolled."), ct);
            return new PushInitiationResult(false, Guid.Empty, string.Empty, now, "Unable to initiate push challenge.");
        }

        // Enforce policy for web-app authenticators with ONE single AD lookup (no TOCTOU window):
        // drop web-app devices when policy forbids them, when AD is temporarily unavailable (Unknown),
        // or when the account is definitely Privileged and the device lacks explicit second-admin approval.
        bool hasActiveWebApp = user.PushDevices.Any(d => d.IsActive && d.IsWebAppAuthenticator);
        WebAppAuthenticatorEvaluation webAppEval = (hasActiveWebApp && _policyEngine is not null)
            ? await _policyEngine.EvaluateWebAppAuthenticatorAsync(domain, username, ct)
            : new WebAppAuthenticatorEvaluation(true, AccountPrivilegeStatus.NotPrivileged);

        var eligibleDevices = user.PushDevices
            .Where(d => d.IsActive
                && (!d.IsWebAppAuthenticator
                    || (webAppEval.Allowed
                        && !webAppEval.IsPrivilegeUnknown
                        && (!webAppEval.IsDefinitelyPrivileged || d.HasSecondAdminApproval))))
            .ToList();
        if (eligibleDevices.Count == 0)
        {
            if (hasActiveWebApp && webAppEval.IsPrivilegeUnknown)
            {
                await _audit.WriteAsync(new AuditEventEntry(
                    request.CorrelationId, "PushInitiate", "DirectoryUnavailable", domain, username,
                    LogSanitizer.Sanitize(request.MachineName, 128), LogSanitizer.Sanitize(request.ClientIp, 64),
                    request.Scenario, nameof(MfaFactorType.Push),
                    "Could not verify AD privilege/policy status for web-app authenticator; refusing this push without altering device state."), ct);
                return new PushInitiationResult(false, Guid.Empty, string.Empty, now, "Directory unavailable, try again.");
            }

            if (webAppEval.Allowed && webAppEval.IsDefinitelyPrivileged && hasActiveWebApp)
            {
                await _audit.WriteAsync(new AuditEventEntry(
                    request.CorrelationId, "PushInitiate", "WebAppAuthenticatorRequiresApproval", domain, username,
                    LogSanitizer.Sanitize(request.MachineName, 128), LogSanitizer.Sanitize(request.ClientIp, 64),
                    request.Scenario, nameof(MfaFactorType.Push),
                    "User's active web-app authenticator(s) were never approved by a second administrator for a privileged account."), ct);
                return new PushInitiationResult(false, Guid.Empty, string.Empty, now, "This device needs administrator approval.");
            }

            await _audit.WriteAsync(new AuditEventEntry(
                request.CorrelationId, "PushInitiate", "WebAppAuthenticatorDisallowed", domain, username,
                LogSanitizer.Sanitize(request.MachineName, 128), LogSanitizer.Sanitize(request.ClientIp, 64),
                request.Scenario, nameof(MfaFactorType.Push), "User only has web-app authenticators, which are not allowed by policy for this account."), ct);
            return new PushInitiationResult(false, Guid.Empty, string.Empty, now, "Push approval requires the native mobile app for this account.");
        }

        if (user.LockoutUntilUtc is not null && user.LockoutUntilUtc > now)
        {
            return new PushInitiationResult(false, Guid.Empty, string.Empty, now, "Verification temporarily locked.");
        }

        // Anti-MFA-fatigue: expire any older pending push for this user so only 1 active push exists at a time.
        var existingPending = await _pushChallenges.ListPendingForUserAsync(user.Id, now, ct);
        foreach (var stale in existingPending)
        {
            stale.Status = PushChallengeStatus.Expired;
            stale.ResolvedAtUtc = now;
        }

        // Safe-by-default anti-MFA-fatigue: require 2-digit number matching unless explicitly opted out
        // for local console unlock (RemoteDesktop, remote IPs, self-service, and fallback errors always require matching).
        bool requireMatch = request.ForceNumberMatch
            ?? (request.IsSelfService || _policyEngine is null || await _policyEngine.ShouldRequirePushNumberMatchingAsync(domain, username, request.Scenario, request.ClientIp, ct));

        string matchNumber = requireMatch ? RandomNumberGenerator.GetInt32(10, 100).ToString() : string.Empty;
        string? matchNumberChoicesCsv = requireMatch
            ? string.Join(',', DomainGate.Relay.Protocol.RelayCrypto.GenerateRandomMatchNumberChoices(matchNumber))
            : null;
        string nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));

        var challenge = new PushChallenge
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            MachineName = LogSanitizer.Sanitize(request.MachineName, 128),
            ClientIp = LogSanitizer.Sanitize(request.ClientIp, 64),
            Scenario = request.Scenario,
            IsSelfService = request.IsSelfService,
            RequireNumberMatch = requireMatch,
            MatchNumber = matchNumber,
            MatchNumberChoicesCsv = matchNumberChoicesCsv,
            ChallengeNonce = nonce,
            Status = PushChallengeStatus.Pending,
            CreatedAtUtc = now,
            ExpiresAtUtc = now.Add(PushLifetime),
            CorrelationId = LogSanitizer.Sanitize(request.CorrelationId, 64)
        };

        await _pushChallenges.AddAsync(challenge, ct);
        await _pushChallenges.SaveChangesAsync(ct);

        await _audit.WriteAsync(new AuditEventEntry(
            request.CorrelationId, "PushInitiate", "Pending", domain, username,
            challenge.MachineName, challenge.ClientIp, request.Scenario, nameof(MfaFactorType.Push),
            $"Challenge {challenge.Id:N} created (numberMatch={requireMatch}, expires {challenge.ExpiresAtUtc:O})."), ct);

        if (_pushWakeupNotifier is not null && eligibleDevices.Count > 0)
        {
            // Bounded 2-second non-blocking wakeup dispatch so a stalled Relay connection never delays the Windows logon tile.
            var notifier = _pushWakeupNotifier;
            _ = Task.Run(async () =>
            {
                using var wakeCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                try
                {
                    await notifier.NotifyChallengeCreatedAsync(challenge, eligibleDevices, wakeCts.Token);
                }
                catch
                {
                    // Wake-up delivery is best-effort; mobile pull-to-refresh / foreground polling remains available.
                }
            });
        }

        return new PushInitiationResult(true, challenge.Id, matchNumber, challenge.ExpiresAtUtc, "Push challenge initiated.", requireMatch);
    }

    public async Task<PushStatusResult> GetPushStatusAsync(Guid challengeId, string machineName, CancellationToken ct = default)
    {
        var now = _timeProvider.GetUtcNow();
        var challenge = await _pushChallenges.FindByIdAsync(challengeId, ct);
        if (challenge is null || !challenge.MachineName.Equals(LogSanitizer.Sanitize(machineName, 128), StringComparison.OrdinalIgnoreCase))
        {
            return new PushStatusResult(challengeId, PushChallengeStatus.Expired, null, null, "Challenge not found.");
        }

        if (challenge.Status == PushChallengeStatus.Pending && now >= challenge.ExpiresAtUtc)
        {
            challenge.Status = PushChallengeStatus.Expired;
            challenge.ResolvedAtUtc = now;
            await _pushChallenges.SaveChangesAsync(ct);
        }

        if (challenge.Status == PushChallengeStatus.Approved && challenge.User is not null)
        {
            // SECURITY: Issue a decision token AT MOST ONCE per approved push challenge, and never after ExpiresAtUtc.
            bool claimed = await _pushChallenges.TryClaimDecisionTokenAsync(challenge.Id, now, ct);
            if (!claimed)
            {
                return new PushStatusResult(
                    challenge.Id,
                    PushChallengeStatus.Approved,
                    null,
                    challenge.ExpiresAtUtc,
                    now > challenge.ExpiresAtUtc ? "Push approval expired." : "Decision token already claimed.");
            }

            var (token, exp) = _decisionTokens.IssueDecisionToken(
                _domainCanonicalizer.Canonicalize(challenge.User.Domain), challenge.User.SamAccountName, challenge.MachineName, challenge.Scenario, MfaFactorType.Push);
            return new PushStatusResult(challenge.Id, PushChallengeStatus.Approved, token, exp, "Push approved.");
        }

        return new PushStatusResult(challenge.Id, challenge.Status, null, challenge.ExpiresAtUtc, $"Status: {challenge.Status}");
    }

    public async Task<bool> ConsumeDecisionTokenAsync(
        string token,
        string domain,
        string username,
        string authenticatedMachineName,
        LogonScenario scenario,
        string clientIp,
        string correlationId,
        CancellationToken ct = default)
    {
        var normDomain = _domainCanonicalizer.Canonicalize(domain);
        var normUser = LogSanitizer.NormalizeUsername(username);
        var normMachine = LogSanitizer.Sanitize(authenticatedMachineName, 128).ToUpperInvariant();

        bool consumed = await _decisionTokens.ConsumeDecisionTokenAsync(token, normDomain, normUser, normMachine, scenario, ct);
        await _audit.WriteAsync(new AuditEventEntry(
            correlationId,
            "DecisionTokenConsume",
            consumed ? "Succeeded" : "Rejected",
            normDomain,
            normUser,
            normMachine,
            LogSanitizer.Sanitize(clientIp, 64),
            scenario,
            null,
            consumed ? "Single-use MFA decision token validated and consumed." : "Decision token invalid, expired, replayed, or bound to different user/machine/scenario."), ct);

        // If the matched policy configures a trusted-machine window (> 0 min), establish/refresh the per-(user, machine) session.
        if (consumed && _trustedSessions is not null && _policyEngine is not null)
        {
            int windowMins = await _policyEngine.GetTrustedMachineWindowMinutesAsync(normDomain, normUser, ct);
            if (windowMins > 0)
            {
                var user = await _users.FindByDomainUserAsync(normDomain, normUser, ct);
                if (user is not null && !user.IsDisabled)
                {
                    await _trustedSessions.UpsertAsync(user.Id, normMachine, _timeProvider.GetUtcNow().AddMinutes(windowMins), ct);
                }
            }
        }
        return consumed;
    }

    public async Task<(bool Accepted, string Message)> RespondToPushAsync(PushResponseRequest request, CancellationToken ct = default)
    {
        var now = _timeProvider.GetUtcNow();
        var challenge = await _pushChallenges.FindByIdAsync(request.ChallengeId, ct);
        if (challenge is null || challenge.User is null)
            return (false, "Challenge not found.");

        if (challenge.Status != PushChallengeStatus.Pending)
            return (false, "Challenge is no longer pending.");

        if (now >= challenge.ExpiresAtUtc)
        {
            challenge.Status = PushChallengeStatus.Expired;
            challenge.ResolvedAtUtc = now;
            await _pushChallenges.SaveChangesAsync(ct);
            return (false, "Challenge expired.");
        }

        var device = challenge.User.PushDevices.FirstOrDefault(d => d.Id == request.DeviceId && d.IsActive);
        if (device is null)
            return (false, "Unrecognized or revoked device.");

        bool isPrivilegedWebApp = false;
        if (device.IsWebAppAuthenticator)
        {
            // SECURITY: Single AD lookup evaluates BOTH web-app policy and 3-state privilege status.
            // On transient AD errors (Unknown), refuse ONLY this request without demoting the device.
            // Only on definite Privileged + missing second-admin approval do we move the device to Pending.
            if (_policyEngine is not null)
            {
                var webAppEval = await _policyEngine.EvaluateWebAppAuthenticatorAsync(
                    challenge.User.Domain, challenge.User.SamAccountName, ct);

                if (webAppEval.IsPrivilegeUnknown)
                {
                    await _audit.WriteAsync(new AuditEventEntry(
                        request.CorrelationId, "PushRespond", "DirectoryUnavailable", challenge.User.Domain, challenge.User.SamAccountName,
                        challenge.MachineName, LogSanitizer.Sanitize(request.ClientIp, 64), challenge.Scenario, nameof(MfaFactorType.Push),
                        $"Temporarily refused web-app decision from device {device.Id:N}: directory unavailable; device state preserved."), ct);
                    return (false, "Directory unavailable, try again.");
                }

                if (!webAppEval.Allowed)
                {
                    await _audit.WriteAsync(new AuditEventEntry(
                        request.CorrelationId, "PushRespond", "WebAppAuthenticatorDisallowed", challenge.User.Domain, challenge.User.SamAccountName,
                        challenge.MachineName, LogSanitizer.Sanitize(request.ClientIp, 64), challenge.Scenario, nameof(MfaFactorType.Push),
                        $"Refused web-app authenticator decision from device {device.Id:N}: account is not permitted to use PWA authenticators."), ct);
                    return (false, "Web-app authenticators are not permitted for this account.");
                }

                isPrivilegedWebApp = webAppEval.IsDefinitelyPrivileged;
                if (isPrivilegedWebApp && !device.HasSecondAdminApproval)
                {
                    device.IsActive = false;
                    device.ApprovalStatus = "Pending";
                    await _pushChallenges.SaveChangesAsync(ct);

                    await _audit.WriteAsync(new AuditEventEntry(
                        request.CorrelationId, "SecurityAlert_PrivilegedWebAppRequiresApproval", "PendingApproval",
                        challenge.User.Domain, challenge.User.SamAccountName,
                        challenge.MachineName, LogSanitizer.Sanitize(request.ClientIp, 64), challenge.Scenario, nameof(MfaFactorType.Push),
                        $"Account became privileged; web-app device '{LogSanitizer.Sanitize(device.DeviceName, 64)}' ({device.Id:N}) needs second-admin approval and has been set to Pending."), ct);
                    return (false, "This device needs administrator approval.");
                }
            }

            // SECURITY: Every PWA decision MUST carry a fresh hardware WebAuthn assertion (UV=1) bound to the exact
            // DGv2 canonical payload, expected RP ID, expected Origin, and monotonic signCount. Never fall back to plain signatures.
            if (string.IsNullOrWhiteSpace(request.TenantId) ||
                string.IsNullOrWhiteSpace(device.WebAuthnRpId) ||
                string.IsNullOrWhiteSpace(device.WebAuthnOrigin))
            {
                await _audit.WriteAsync(new AuditEventEntry(
                    request.CorrelationId, "PushRespond", "InvalidWebAuthnAssertion", challenge.User.Domain, challenge.User.SamAccountName,
                    challenge.MachineName, LogSanitizer.Sanitize(request.ClientIp, 64), challenge.Scenario, nameof(MfaFactorType.Push),
                    $"Refused PWA decision from device {device.Id:N}: missing tenant or WebAuthn RP/Origin binding."), ct);
                return (false, "Biometric WebAuthn verification failed.");
            }

            string canonical = DomainGate.Relay.Protocol.RelayCrypto.BuildApprovalPayloadV2(
                request.TenantId,
                challenge.Id,
                challenge.ChallengeNonce,
                request.MatchNumber ?? string.Empty,
                request.Approved,
                request.FraudReported);

            var webAuthnResult = _webAuthnVerifier.VerifyAssertion(
                device.PublicKeySpkiPem,
                device.WebAuthnRpId,
                device.WebAuthnOrigin,
                device.WebAuthnSignCount,
                canonical,
                request.WebAuthnAuthenticatorDataBase64,
                request.WebAuthnClientDataJsonBase64,
                request.SignatureBase64);

            if (!webAuthnResult.Valid)
            {
                await _audit.WriteAsync(new AuditEventEntry(
                    request.CorrelationId, "PushRespond", "InvalidWebAuthnAssertion", challenge.User.Domain, challenge.User.SamAccountName,
                    challenge.MachineName, LogSanitizer.Sanitize(request.ClientIp, 64), challenge.Scenario, nameof(MfaFactorType.Push),
                    $"Invalid WebAuthn assertion from PWA device {device.Id:N}: {webAuthnResult.FailureReason}"), ct);
                return (false, "Biometric WebAuthn verification failed.");
            }

            if (webAuthnResult.NewSignCount > device.WebAuthnSignCount)
                device.WebAuthnSignCount = webAuthnResult.NewSignCount;
        }
        else
        {
            bool sigOk = !string.IsNullOrWhiteSpace(request.TenantId)
                ? _pushSignatureVerifier.VerifyApprovalSignatureV2(
                    device.PublicKeySpkiPem,
                    request.TenantId,
                    challenge.Id,
                    challenge.ChallengeNonce,
                    request.MatchNumber ?? string.Empty,
                    request.Approved,
                    request.FraudReported,
                    request.SignatureBase64)
                : _pushSignatureVerifier.VerifyApprovalSignature(
                    device.PublicKeySpkiPem,
                    challenge.Id,
                    challenge.ChallengeNonce,
                    request.MatchNumber ?? string.Empty,
                    request.Approved,
                    request.SignatureBase64);

            if (!sigOk)
            {
                await _audit.WriteAsync(new AuditEventEntry(
                    request.CorrelationId, "PushRespond", "InvalidSignature", challenge.User.Domain, challenge.User.SamAccountName,
                    challenge.MachineName, LogSanitizer.Sanitize(request.ClientIp, 64), challenge.Scenario, nameof(MfaFactorType.Push),
                    $"Invalid device signature from device {device.Id:N}."), ct);
                return (false, "Invalid cryptographic signature.");
            }
        }

        device.LastSeenAtUtc = now;

        if (!request.Approved)
        {
            challenge.Status = PushChallengeStatus.Denied;
            challenge.ResolvedAtUtc = now;
            challenge.ResolvedByDeviceId = device.Id;

            if (request.FraudReported)
            {
                // Anti-MFA-fatigue: apply at least a 5-minute cooldown without ever shortening an existing longer lockout.
                var cooldownUntil = now.AddMinutes(5);
                if (!challenge.User.LockoutUntilUtc.HasValue || challenge.User.LockoutUntilUtc.Value < cooldownUntil)
                    challenge.User.LockoutUntilUtc = cooldownUntil;
                await _pushChallenges.SaveChangesAsync(ct);
                await _audit.WriteAsync(new AuditEventEntry(
                    request.CorrelationId, "SecurityAlert_PushFraudReported", "FraudReported", challenge.User.Domain, challenge.User.SamAccountName,
                    challenge.MachineName, LogSanitizer.Sanitize(request.ClientIp, 64), challenge.Scenario, nameof(MfaFactorType.Push),
                    $"User reported fraudulent push request on {challenge.MachineName} via device '{LogSanitizer.Sanitize(device.DeviceName, 64)}'; 5-minute cooldown applied."), ct);
                return (true, "Fraud reported and sign-in blocked.");
            }

            await _pushChallenges.SaveChangesAsync(ct);

            // Track repeated denies (3 within 10 min -> push-bombing SIEM alert + 5-min cooldown).
            var denyBurst = await _rateLimiter.CheckAndConsumeAsync(
                $"push-deny:{challenge.User.Domain}\\{challenge.User.SamAccountName}", 2, TimeSpan.FromMinutes(10), ct);
            if (!denyBurst.Allowed)
            {
                var cooldownUntil = now.AddMinutes(5);
                if (!challenge.User.LockoutUntilUtc.HasValue || challenge.User.LockoutUntilUtc.Value < cooldownUntil)
                    challenge.User.LockoutUntilUtc = cooldownUntil;
                await _pushChallenges.SaveChangesAsync(ct);
                await _audit.WriteAsync(new AuditEventEntry(
                    request.CorrelationId, "SecurityAlert_PushFatigueDetected", "DeniedRepeatedly", challenge.User.Domain, challenge.User.SamAccountName,
                    challenge.MachineName, LogSanitizer.Sanitize(request.ClientIp, 64), challenge.Scenario, nameof(MfaFactorType.Push),
                    "3+ denied push requests within 10 minutes; possible MFA fatigue attack. 5-minute cooldown applied."), ct);
            }
            else
            {
                await _audit.WriteAsync(new AuditEventEntry(
                    request.CorrelationId, "PushRespond", "DeniedByUser", challenge.User.Domain, challenge.User.SamAccountName,
                    challenge.MachineName, LogSanitizer.Sanitize(request.ClientIp, 64), challenge.Scenario, nameof(MfaFactorType.Push),
                    "User explicitly denied login push notification."), ct);
            }
            return (true, "Challenge denied.");
        }

        if (challenge.RequireNumberMatch)
        {
            // Constant-time match number check (when required by policy or self-service step-up)
            var expectedBytes = System.Text.Encoding.ASCII.GetBytes(challenge.MatchNumber);
            var actualBytes = System.Text.Encoding.ASCII.GetBytes((request.MatchNumber ?? string.Empty).Trim());
            bool matchOk = expectedBytes.Length == actualBytes.Length && CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes);

            if (!matchOk)
            {
                // Fail immediately on the FIRST wrong number so a user under push fatigue can never
                // exhaust all choices on the same challenge to accidentally approve an attacker.
                challenge.MatchFailures++;
                challenge.Status = PushChallengeStatus.FailedMatch;
                challenge.ResolvedAtUtc = now;
                challenge.ResolvedByDeviceId = device.Id;
                await _pushChallenges.SaveChangesAsync(ct);

                // Count wrong taps toward the same "3 denies in 10 minutes" anti-fatigue cooldown as explicit Denies.
                var denyBurst = await _rateLimiter.CheckAndConsumeAsync(
                    $"push-deny:{challenge.User.Domain}\\{challenge.User.SamAccountName}", 2, TimeSpan.FromMinutes(10), ct);
                if (!denyBurst.Allowed)
                {
                    var cooldownUntil = now.AddMinutes(5);
                    if (!challenge.User.LockoutUntilUtc.HasValue || challenge.User.LockoutUntilUtc.Value < cooldownUntil)
                        challenge.User.LockoutUntilUtc = cooldownUntil;
                    await _pushChallenges.SaveChangesAsync(ct);
                    await _audit.WriteAsync(new AuditEventEntry(
                        request.CorrelationId, "SecurityAlert_PushFatigueDetected", "WrongMatchRepeatedly", challenge.User.Domain, challenge.User.SamAccountName,
                        challenge.MachineName, LogSanitizer.Sanitize(request.ClientIp, 64), challenge.Scenario, nameof(MfaFactorType.Push),
                        $"3+ denied or wrong-number push responses within 10 minutes on {challenge.MachineName}; possible MFA fatigue attack. 5-minute cooldown applied."), ct);
                }

                await _audit.WriteAsync(new AuditEventEntry(
                    request.CorrelationId, "SecurityAlert_PushWrongMatchNumber", "FailedMatch", challenge.User.Domain, challenge.User.SamAccountName,
                    challenge.MachineName, LogSanitizer.Sanitize(request.ClientIp, 64), challenge.Scenario, nameof(MfaFactorType.Push),
                    $"Incorrect matching number submitted via device '{LogSanitizer.Sanitize(device.DeviceName, 64)}'; sign-in immediately blocked."), ct);
                return (false, "Wrong number — sign-in blocked. Try again on Windows.");
            }
        }

        challenge.Status = PushChallengeStatus.Approved;
        challenge.ResolvedAtUtc = now;
        challenge.ResolvedByDeviceId = device.Id;
        challenge.User.FailedAttempts = 0;
        challenge.User.LockoutUntilUtc = null;
        challenge.User.LastAuthenticatedAtUtc = now;
        await _pushChallenges.SaveChangesAsync(ct);

        await _audit.WriteAsync(new AuditEventEntry(
            request.CorrelationId, "PushRespond", "Approved", challenge.User.Domain, challenge.User.SamAccountName,
            challenge.MachineName, LogSanitizer.Sanitize(request.ClientIp, 64), challenge.Scenario, nameof(MfaFactorType.Push),
            challenge.RequireNumberMatch
                ? $"Approved with number match via device '{LogSanitizer.Sanitize(device.DeviceName, 64)}'."
                : $"Approved with biometric confirmation via device '{LogSanitizer.Sanitize(device.DeviceName, 64)}'."), ct);

        // SIEM alerting for every privileged account approval completed via a web-app authenticator.
        if (isPrivilegedWebApp)
        {
            await _audit.WriteAsync(new AuditEventEntry(
                request.CorrelationId, "SecurityAlert_PrivilegedWebAppApproval", "Approved",
                challenge.User.Domain, challenge.User.SamAccountName,
                challenge.MachineName, LogSanitizer.Sanitize(request.ClientIp, 64), challenge.Scenario, nameof(MfaFactorType.Push),
                $"SECURITY ALERT: Privileged account '{challenge.User.Domain}\\{challenge.User.SamAccountName}' approved {challenge.Scenario} on {challenge.MachineName} via web-app authenticator '{LogSanitizer.Sanitize(device.DeviceName, 64)}' ({device.Id:N}, key {device.SigningKeyFingerprint ?? "n/a"})."), ct);
        }

        return (true, "Challenge approved.");
    }

    private Task WriteAuditAsync(MfaVerificationRequest req, string eventType, string outcome, string factor, string detail, CancellationToken ct) =>
        _audit.WriteAsync(new AuditEventEntry(
            req.CorrelationId,
            eventType,
            outcome,
            _domainCanonicalizer.Canonicalize(req.Domain),
            LogSanitizer.NormalizeUsername(req.Username),
            LogSanitizer.Sanitize(req.MachineName, 128),
            LogSanitizer.Sanitize(req.ClientIp, 64),
            req.Scenario,
            factor,
            detail), ct);
}

internal sealed class InMemoryUserMachineFailureTracker : IUserMachineFailureTracker
{
    private readonly ConcurrentDictionary<string, ConcurrentDictionary<Guid, DateTimeOffset>> _machineFailures = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<(Guid UserId, string Machine), int> _pairLockouts = new();

    public Task<bool> RecordMachineFailureAndCheckSprayAsync(
        string machineName, Guid userId, DateTimeOffset utcNow, int distinctUserThreshold, TimeSpan window, CancellationToken ct = default)
    {
        var map = _machineFailures.GetOrAdd(machineName, _ => new ConcurrentDictionary<Guid, DateTimeOffset>());
        map[userId] = utcNow;
        var cutoff = utcNow - window;
        foreach (var kv in map)
        {
            if (kv.Value <= cutoff) map.TryRemove(kv.Key, out _);
        }
        return Task.FromResult(map.Count >= distinctUserThreshold);
    }

    public Task<int> GetUserMachineLockoutCountAsync(Guid userId, string machineName, CancellationToken ct = default) =>
        Task.FromResult(_pairLockouts.GetValueOrDefault((userId, machineName), 0));

    public Task<int> IncrementUserMachineLockoutCountAsync(Guid userId, string machineName, DateTimeOffset utcNow, CancellationToken ct = default) =>
        Task.FromResult(_pairLockouts.AddOrUpdate((userId, machineName), 1, (_, c) => c + 1));

    public Task ResetUserMachineLockoutCountAsync(Guid userId, string machineName, CancellationToken ct = default)
    {
        _pairLockouts.TryRemove((userId, machineName), out _);
        return Task.CompletedTask;
    }
}
