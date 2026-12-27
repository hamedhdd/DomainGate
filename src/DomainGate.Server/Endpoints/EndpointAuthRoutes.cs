using System.Security.Cryptography.X509Certificates;
using System.Text;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
using DomainGate.Infrastructure.Services;
using DomainGate.Server.Security;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Negotiate;
using QRCoder;

namespace DomainGate.Server.Endpoints;

public static class EndpointAuthRoutes
{
    public sealed record PolicyHttpRequest(string Domain, string Username, LogonScenario Scenario);
    public sealed record VerifyHttpRequest(string Domain, string Username, MfaFactorType Factor, string Code, LogonScenario Scenario);
    public sealed record PushInitiateHttpRequest(string Domain, string Username, LogonScenario Scenario);
    public sealed record ConsumeDecisionHttpRequest(string Domain, string Username, LogonScenario Scenario, string DecisionToken);
    public sealed record EnrollBeginHttpRequest(string Domain, string Username, string EnrollmentCode, LogonScenario Scenario);
    public sealed record EnrollConfirmHttpRequest(string Domain, string Username, Guid EnrollmentId, string Code, LogonScenario Scenario);
    public sealed record PkinitHttpRequest(string Domain, string Username, string UserPrincipalName, string CsrDerBase64);
    public sealed record MachineAutoEnrollHttpRequest(string Domain, string MachineName, string? ClientCertThumbprint);
    public sealed record MachineAutoEnrollPickupHttpRequest(string PickupSecret);

    public static void MapEndpointAuthRoutes(this WebApplication app)
    {
        app.MapGet("/api/v1/health", (IPkinitCertificateIssuer pkinit) => Results.Ok(new
        {
            status = "healthy",
            product = "DomainGate",
            version = DomainGate.Core.DomainGateVersion.Current,
            pkinitEnabled = pkinit.IsConfigured,
            utcTime = DateTimeOffset.UtcNow
        }));

        var auth = app.MapGroup("/api/v1/auth");

        // SECURITY: Machine identity is ALWAYS taken from the authenticated RegisteredMachine, never from caller input.
        auth.MapPost("/policy", async (
            PolicyHttpRequest body,
            HttpContext http,
            IPolicyEngine policyEngine,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(body.Username))
                return Results.BadRequest(new { error = "Username is required." });

            var machine = (RegisteredMachine)http.Items["AuthenticatedMachine"]!;
            var correlationId = http.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString("N")[..12];
            var clientIp = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";

            var result = await policyEngine.EvaluateAsync(new PolicyEvaluationRequest(
                body.Domain ?? string.Empty,
                body.Username,
                machine.MachineName,
                clientIp,
                body.Scenario,
                correlationId), ct);

            return Results.Ok(new
            {
                decision = result.Decision.ToString(),
                completionMode = result.CompletionMode.ToString(),
                availableFactors = result.AvailableFactors.Select(f => f.ToString()).ToArray(),
                matchedRule = result.MatchedRuleName,
                loginEnrollmentEligible = result.LoginEnrollmentEligible,
                lockoutRemainingSeconds = result.LockoutRemainingSeconds,
                trustedMachineWindowMinutes = result.TrustedMachineWindowMinutes,
                message = result.Message,
                correlationId
            });
        });

        auth.MapPost("/verify", async (
            VerifyHttpRequest body,
            HttpContext http,
            MfaOrchestrator orchestrator,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(body.Username) || string.IsNullOrWhiteSpace(body.Code))
                return Results.BadRequest(new { error = "Username and verification code are required." });

            var machine = (RegisteredMachine)http.Items["AuthenticatedMachine"]!;
            var correlationId = http.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString("N")[..12];
            var clientIp = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";

            var result = await orchestrator.VerifyFactorAsync(new MfaVerificationRequest(
                body.Domain ?? string.Empty,
                body.Username,
                body.Factor,
                body.Code,
                machine.MachineName,
                clientIp,
                body.Scenario,
                correlationId,
                machine.Id), ct);

            if (!result.Succeeded)
            {
                return Results.Json(new
                {
                    succeeded = false,
                    message = result.Message,
                    remainingAttempts = result.RemainingAttempts,
                    lockoutRemainingSeconds = result.LockoutRemainingSeconds,
                    correlationId
                }, statusCode: StatusCodes.Status401Unauthorized);
            }

            return Results.Ok(new
            {
                succeeded = true,
                factor = result.Factor.ToString(),
                completionMode = result.CompletionMode.ToString(),
                decisionToken = result.DecisionToken,
                expiresAtUtc = result.DecisionExpiresUtc,
                message = result.Message,
                correlationId
            });
        });

        auth.MapPost("/push/initiate", async (
            PushInitiateHttpRequest body,
            HttpContext http,
            MfaOrchestrator orchestrator,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(body.Username))
                return Results.BadRequest(new { error = "Username is required." });

            var machine = (RegisteredMachine)http.Items["AuthenticatedMachine"]!;
            var correlationId = http.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString("N")[..12];
            var clientIp = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";

            var result = await orchestrator.InitiatePushAsync(new PushInitiationRequest(
                body.Domain ?? string.Empty,
                body.Username,
                machine.MachineName,
                clientIp,
                body.Scenario,
                correlationId), ct);

            if (!result.Succeeded)
            {
                return Results.Json(new
                {
                    succeeded = false,
                    message = result.Message,
                    correlationId
                }, statusCode: StatusCodes.Status400BadRequest);
            }

            return Results.Ok(new
            {
                succeeded = true,
                challengeId = result.ChallengeId,
                matchNumber = result.MatchNumber,
                requireNumberMatch = result.RequireNumberMatch,
                expiresAtUtc = result.ExpiresAtUtc,
                message = result.Message,
                correlationId
            });
        });

        auth.MapGet("/push/{challengeId:guid}/status", async (
            Guid challengeId,
            HttpContext http,
            MfaOrchestrator orchestrator,
            CancellationToken ct) =>
        {
            // SECURITY: Strict binding to authenticated workstation — never honor caller-supplied query overrides.
            var machine = (RegisteredMachine)http.Items["AuthenticatedMachine"]!;
            var status = await orchestrator.GetPushStatusAsync(challengeId, machine.MachineName, ct);
            return Results.Ok(new
            {
                challengeId = status.ChallengeId,
                status = status.Status.ToString(),
                decisionToken = status.DecisionToken,
                expiresAtUtc = status.ExpiresAtUtc,
                message = status.Message
            });
        });

        // Server-side single-use verification & consumption of decision tokens before Windows Kerberos serialization
        auth.MapPost("/decision/consume", async (
            ConsumeDecisionHttpRequest body,
            HttpContext http,
            MfaOrchestrator orchestrator,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(body.Username) || string.IsNullOrWhiteSpace(body.DecisionToken))
                return Results.BadRequest(new { consumed = false, message = "Username and decisionToken are required." });

            var machine = (RegisteredMachine)http.Items["AuthenticatedMachine"]!;
            var correlationId = http.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString("N")[..12];
            var clientIp = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";

            bool consumed = await orchestrator.ConsumeDecisionTokenAsync(
                body.DecisionToken,
                body.Domain ?? string.Empty,
                body.Username,
                machine.MachineName,
                body.Scenario,
                clientIp,
                correlationId,
                ct);

            if (!consumed)
            {
                return Results.Json(new
                {
                    consumed = false,
                    message = "Decision token is invalid, expired, replayed, or bound to another identity.",
                    correlationId
                }, statusCode: StatusCodes.Status401Unauthorized);
            }

            return Results.Ok(new { consumed = true, correlationId });
        });

        // First-time in-login-screen TOTP QR enrollment: strictly gated on opt-in policy rule (AllowLoginScreenEnrollment=true)
        // AND a valid, unexpired, single-use, Argon2id-hashed per-user invitation code issued by an admin.
        auth.MapPost("/enroll/totp/begin", async (
            EnrollBeginHttpRequest body,
            HttpContext http,
            IPolicyEngine policyEngine,
            IDomainCanonicalizer canonicalizer,
            EnrollmentService enrollmentService,
            IRateLimiter rateLimiter,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(body.Username) || string.IsNullOrWhiteSpace(body.EnrollmentCode))
                return Results.BadRequest(new { succeeded = false, message = "Username and enrollment invite code are required." });

            var machine = (RegisteredMachine)http.Items["AuthenticatedMachine"]!;
            var correlationId = http.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString("N")[..12];
            var clientIp = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            var domain = canonicalizer.Canonicalize(body.Domain);
            var normUser = LogSanitizer.NormalizeUsername(body.Username);

            var rlUser = await rateLimiter.CheckAndConsumeAsync($"login-enroll:{domain}:{normUser}", 5, TimeSpan.FromMinutes(15), ct);
            var rlMach = await rateLimiter.CheckAndConsumeAsync($"login-enroll-mach:{machine.MachineName}", 20, TimeSpan.FromMinutes(15), ct);
            if (!rlUser.Allowed || !rlMach.Allowed)
                return Results.Json(new { succeeded = false, message = "Too many enrollment attempts. Please wait and try again.", correlationId }, statusCode: StatusCodes.Status429TooManyRequests);

            // Re-evaluate policy server-side: requires EnrollRequired + policy AllowLoginScreenEnrollment=true + active admin invite.
            var policy = await policyEngine.EvaluateAsync(new PolicyEvaluationRequest(
                domain, normUser, machine.MachineName, clientIp, body.Scenario, correlationId), ct);

            if (policy.Decision != PolicyDecision.EnrollRequired || !policy.LoginEnrollmentEligible)
            {
                return Results.Json(new
                {
                    succeeded = false,
                    message = "Login-screen enrollment is not enabled or no active admin invite exists for this account.",
                    correlationId
                }, statusCode: StatusCodes.Status403Forbidden);
            }

            try
            {
                var prov = await enrollmentService.BeginLoginScreenTotpEnrollmentAsync(
                    domain, normUser, body.EnrollmentCode,
                    machine.MachineName, clientIp, body.Scenario, correlationId, ct);

                using var qrGen = new QRCodeGenerator();
                using var qrData = qrGen.CreateQrCode(prov.OtpAuthUri, QRCodeGenerator.ECCLevel.M);
                var matrix = qrData.ModuleMatrix;
                int qrSize = matrix.Count;
                var sb = new StringBuilder(qrSize * qrSize);
                for (int y = 0; y < qrSize; y++)
                {
                    var row = matrix[y];
                    for (int x = 0; x < qrSize; x++)
                        sb.Append(row[x] ? '1' : '0');
                }

                return Results.Ok(new
                {
                    succeeded = true,
                    enrollmentId = prov.EnrollmentId,
                    base32Secret = prov.Base32Secret,
                    qrSize,
                    qrModules = sb.ToString(),
                    message = "Scan this QR code with your Authenticator app, then enter the 6-digit code.",
                    correlationId
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return Results.Json(new { succeeded = false, message = ex.Message, correlationId }, statusCode: StatusCodes.Status401Unauthorized);
            }
            catch (InvalidOperationException ex)
            {
                return Results.Json(new { succeeded = false, message = ex.Message, correlationId }, statusCode: StatusCodes.Status403Forbidden);
            }
        });

        auth.MapPost("/enroll/totp/confirm", async (
            EnrollConfirmHttpRequest body,
            HttpContext http,
            IPolicyEngine policyEngine,
            IDomainCanonicalizer canonicalizer,
            EnrollmentService enrollmentService,
            IDecisionTokenService decisionTokens,
            IRateLimiter rateLimiter,
            ILoggerFactory loggerFactory,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(body.Username) || body.EnrollmentId == Guid.Empty || string.IsNullOrWhiteSpace(body.Code))
                return Results.BadRequest(new { succeeded = false, message = "Username, enrollmentId, and 6-digit code are required." });

            var machine = (RegisteredMachine)http.Items["AuthenticatedMachine"]!;
            var correlationId = http.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString("N")[..12];
            var clientIp = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            var domain = canonicalizer.Canonicalize(body.Domain);
            var normUser = LogSanitizer.NormalizeUsername(body.Username);

            var rl = await rateLimiter.CheckAndConsumeAsync($"login-enroll-confirm:{domain}:{normUser}", 10, TimeSpan.FromMinutes(5), ct);
            if (!rl.Allowed)
                return Results.Json(new { succeeded = false, message = "Too many confirmation attempts. Please wait and try again.", correlationId }, statusCode: StatusCodes.Status429TooManyRequests);

            var policy = await policyEngine.EvaluateAsync(new PolicyEvaluationRequest(
                domain, normUser, machine.MachineName, clientIp, body.Scenario, correlationId), ct);

            if (policy.Decision != PolicyDecision.EnrollRequired || !policy.LoginEnrollmentEligible)
            {
                return Results.Json(new
                {
                    succeeded = false,
                    message = "Account is not eligible for login-screen enrollment confirmation.",
                    correlationId
                }, statusCode: StatusCodes.Status403Forbidden);
            }

            bool confirmed = await enrollmentService.ConfirmLoginScreenTotpEnrollmentAsync(
                domain, normUser, body.EnrollmentId, body.Code.Trim(),
                machine.MachineName, clientIp, body.Scenario, correlationId, ct);

            if (!confirmed)
            {
                return Results.Json(new
                {
                    succeeded = false,
                    message = "Invalid 6-digit code. Check your authenticator app and try again.",
                    correlationId
                }, statusCode: StatusCodes.Status401Unauthorized);
            }

            loggerFactory.CreateLogger("DomainGate.SecurityAlert").LogWarning(
                "SECURITY ALERT [{CorrelationId}]: First-time login-screen TOTP enrollment completed for {Domain}\\{User} on {Machine} ({Scenario}, IP {ClientIp}).",
                correlationId, domain, normUser, machine.MachineName, body.Scenario, clientIp);

            var (token, expiresUtc) = decisionTokens.IssueDecisionToken(
                domain, normUser, machine.MachineName, body.Scenario, MfaFactorType.Totp);

            return Results.Ok(new
            {
                succeeded = true,
                decisionToken = token,
                expiresAtUtc = expiresUtc,
                message = "2FA enrolled and verified.",
                correlationId
            });
        });

        // Phase 2 Passwordless PKINIT seam
        auth.MapPost("/pkinit/issue", async (
            PkinitHttpRequest body,
            HttpContext http,
            IPkinitCertificateIssuer issuer,
            CancellationToken ct) =>
        {
            if (!issuer.IsConfigured)
            {
                return Results.Json(new
                {
                    succeeded = false,
                    message = "Phase 2 PKINIT AD CS issuer is not configured on this server."
                }, statusCode: StatusCodes.Status501NotImplemented);
            }

            byte[] csrDer;
            try
            {
                csrDer = Convert.FromBase64String(body.CsrDerBase64);
            }
            catch (FormatException)
            {
                return Results.BadRequest(new { error = "Invalid Base64 CSR payload." });
            }

            var correlationId = http.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString("N")[..12];
            var result = await issuer.IssueShortLivedLogonCertAsync(new PkinitIssuanceRequest(
                body.Domain, body.Username, body.UserPrincipalName, csrDer, TimeSpan.FromMinutes(15), correlationId), ct);

            if (!result.Succeeded)
                return Results.Json(new { succeeded = false, message = result.Message }, statusCode: StatusCodes.Status403Forbidden);

            return Results.Ok(new
            {
                succeeded = true,
                certificateDerBase64 = Convert.ToBase64String(result.CertificateDer!),
                notAfterUtc = result.NotAfterUtc
            });
        });

        // Automatic workstation registration: strictly opt-in (DomainGate:EnableMachineAutoEnroll=true, default false),
        // requires cryptographic machine identity proof via Windows Integrated Auth (Kerberos/Negotiate DOMAIN\MACHINE$)
        // OR a verified mTLS client certificate with Client Authentication EKU, never overwrites pending requests,
        // and requires explicit SuperAdmin approval in Admin Console before becoming active.
        var machines = app.MapGroup("/api/v1/machines");

        machines.AddEndpointFilter(async (ctx, next) =>
        {
            var cfg = ctx.HttpContext.RequestServices.GetRequiredService<IConfiguration>();
            bool enabled = bool.TryParse(cfg["DomainGate:EnableMachineAutoEnroll"], out bool on) && on;
            if (!enabled)
                return Results.Problem("Machine auto-enrollment is disabled on this server (set DomainGate:EnableMachineAutoEnroll=true to enable).", statusCode: StatusCodes.Status404NotFound);
            return await next(ctx);
        });

        machines.MapPost("/auto-enroll", async (
            MachineAutoEnrollHttpRequest? body,
            HttpContext http,
            IActiveDirectoryService adService,
            DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
            MachineRegistrationService machineSvc,
            IRateLimiter rateLimiter,
            CancellationToken ct) =>
        {
            var clientIp = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            var rl = rateLimiter.CheckAndConsume($"machine-autoenroll-ip:{clientIp}", 20, TimeSpan.FromMinutes(15));
            if (!rl.Allowed)
                return Results.Problem("Too many auto-enrollment requests.", statusCode: StatusCodes.Status429TooManyRequests);

            string? verifiedDomain = null;
            string? verifiedMachine = null;
            string? verifiedCertThumbprint = null;

            // Proof 1: Real TLS Client Certificate (mTLS) — ONLY accepted when DomainGate:AutoEnrollAllowedIssuerThumbprints
            // explicitly pins your Enterprise CA / Issuing CA thumbprint(s) (never trusts arbitrary public CAs).
            var cfg = http.RequestServices.GetRequiredService<IConfiguration>();
            var allowedIssuers = cfg.GetSection("DomainGate:AutoEnrollAllowedIssuerThumbprints").GetChildren()
                .Select(c => c.Value?.Trim().Replace(" ", "").Replace(":", "").ToUpperInvariant())
                .Where(v => !string.IsNullOrWhiteSpace(v))
                .ToArray();

            var clientCert = http.Connection.ClientCertificate;
            if (clientCert is not null && allowedIssuers.Length > 0 &&
                TryExtractVerifiedMachineFromClientCert(clientCert, adOptions, allowedIssuers!, out var certMachine))
            {
                verifiedDomain = adOptions.DefaultDomain;
                verifiedMachine = certMachine;
                verifiedCertThumbprint = clientCert.Thumbprint;
            }
            else
            {
                // Proof 2: Windows Integrated Authentication (Kerberos/Negotiate) as computer account DOMAIN\MACHINE$
                var principal = http.User;
                if (principal?.Identity?.IsAuthenticated != true)
                {
                    try
                    {
                        var authRes = await http.AuthenticateAsync(NegotiateDefaults.AuthenticationScheme);
                        if (authRes.Succeeded)
                            principal = authRes.Principal;
                    }
                    catch (Exception ex) when (ex is InvalidOperationException or NotSupportedException)
                    {
                        // Host without IConnectionItemsFeature (e.g. in-memory TestServer) -> treat as unauthenticated
                    }
                }

                string? identityName = principal?.Identity?.IsAuthenticated == true ? principal.Identity.Name : null;
                if (!string.IsNullOrWhiteSpace(identityName) && TryParseComputerPrincipal(identityName, adOptions, out var authDom, out var authMach))
                {
                    verifiedDomain = authDom;
                    verifiedMachine = authMach;
                }
            }

            if (string.IsNullOrWhiteSpace(verifiedDomain) || string.IsNullOrWhiteSpace(verifiedMachine))
            {
                http.Response.Headers.Append("WWW-Authenticate", "Negotiate");
                return Results.Json(new
                {
                    error = "Machine identity proof required. Authenticate as the domain computer account via Kerberos/Negotiate (Invoke-RestMethod -UseDefaultCredentials as SYSTEM) or present a trusted mTLS machine certificate."
                }, statusCode: StatusCodes.Status401Unauthorized);
            }

            if (!string.IsNullOrWhiteSpace(body?.MachineName) &&
                !body.MachineName.Trim().TrimEnd('$').Equals(verifiedMachine, StringComparison.OrdinalIgnoreCase))
            {
                return Results.Json(new { error = "Requested machine name does not match authenticated computer identity." }, statusCode: StatusCodes.Status403Forbidden);
            }

            bool existsInAd = await adService.ComputerAccountExistsAsync(verifiedDomain, verifiedMachine, ct);
            if (!existsInAd)
                return Results.Json(new { error = "Computer account was not found or is disabled in Active Directory." }, statusCode: StatusCodes.Status403Forbidden);

            try
            {
                // SECURITY: Never trust ClientCertThumbprint from request body — only use verified mTLS connection certificate.
                var res = await machineSvc.RequestAutoEnrollmentAsync(verifiedDomain, verifiedMachine, verifiedCertThumbprint, clientIp, ct);
                return Results.Ok(new
                {
                    registrationId = res.RegistrationId,
                    machineName = verifiedMachine,
                    status = res.Status,
                    pickupSecret = res.PickupSecret,
                    expiresAtUtc = res.ExpiresAtUtc,
                    message = "Workstation registration submitted and awaiting administrator approval."
                });
            }
            catch (ArgumentException ex)
            {
                return Results.BadRequest(new { error = ex.Message });
            }
            catch (InvalidOperationException ex)
            {
                return Results.Conflict(new { error = ex.Message });
            }
        });

        machines.MapPost("/auto-enroll/{id:guid}/pickup", async (
            Guid id,
            MachineAutoEnrollPickupHttpRequest body,
            HttpContext http,
            DomainGate.Infrastructure.Persistence.DomainGateDbContext db,
            MachineRegistrationService machineSvc,
            IRateLimiter rateLimiter,
            CancellationToken ct) =>
        {
            var clientIp = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            var rl = rateLimiter.CheckAndConsume($"machine-pickup-ip:{clientIp}", 60, TimeSpan.FromMinutes(5));
            if (!rl.Allowed)
                return Results.Problem("Too many pickup requests.", statusCode: StatusCodes.Status429TooManyRequests);

            if (string.IsNullOrWhiteSpace(body.PickupSecret))
                return Results.BadRequest(new { error = "PickupSecret is required." });

            var res = await machineSvc.PickupAutoEnrollmentAsync(id, body.PickupSecret.Trim(), clientIp, db, ct);
            if (res is null)
                return Results.Unauthorized();

            return Results.Ok(new
            {
                status = res.Status,
                apiKeyPlaintext = res.ApiKeyPlaintext,
                hmacSecretBase64 = res.HmacSecretBase64,
                message = res.Message
            });
        });
    }

    public static bool TryParseComputerPrincipal(
        string principalName,
        DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
        out string domain,
        out string machineName)
    {
        domain = string.Empty;
        machineName = string.Empty;

        string trimmed = principalName.Trim();
        string domPart;
        string acctPart;
        int slash = trimmed.IndexOf('\\');
        if (slash > 0 && slash < trimmed.Length - 1)
        {
            domPart = trimmed[..slash];
            acctPart = trimmed[(slash + 1)..];
        }
        else
        {
            int at = trimmed.IndexOf('@');
            if (at <= 0 || at >= trimmed.Length - 1) return false;
            acctPart = trimmed[..at];
            domPart = trimmed[(at + 1)..];
        }

        // Must be an AD computer account ending with '$'
        if (!acctPart.EndsWith('$') || acctPart.Length < 2)
            return false;
        if (!adOptions.IsManagedDomain(domPart))
            return false;

        domain = LogSanitizer.NormalizeDomain(adOptions.DefaultDomain);
        machineName = LogSanitizer.Sanitize(acctPart[..^1], 128).ToUpperInvariant();
        return !string.IsNullOrWhiteSpace(machineName);
    }

    public static bool TryExtractVerifiedMachineFromClientCert(
        X509Certificate2 cert,
        DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions adOptions,
        IReadOnlyCollection<string> allowedIssuerThumbprints,
        out string machineName)
    {
        machineName = string.Empty;
        if (allowedIssuerThumbprints is null || allowedIssuerThumbprints.Count == 0)
            return false;

        var now = DateTime.UtcNow;
        if (now < cert.NotBefore.ToUniversalTime() || now > cert.NotAfter.ToUniversalTime())
            return false;

        // Require Client Authentication EKU (1.3.6.1.5.5.7.3.2)
        bool hasClientAuthEku = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>()
            .Any(ext => ext.EnhancedKeyUsages.Cast<System.Security.Cryptography.Oid>()
                .Any(oid => oid.Value == "1.3.6.1.5.5.7.3.2"));
        if (!hasClientAuthEku)
            return false;

        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        if (!chain.Build(cert) || chain.ChainElements.Count < 2)
            return false;

        // Pin chain strictly to a configured Enterprise Issuing/Root CA thumbprint (rejects public CAs)
        bool issuerPinned = false;
        for (int i = 1; i < chain.ChainElements.Count; i++)
        {
            string caThumb = chain.ChainElements[i].Certificate.Thumbprint.ToUpperInvariant();
            if (allowedIssuerThumbprints.Any(t => t.Equals(caThumb, StringComparison.OrdinalIgnoreCase)))
            {
                issuerPinned = true;
                break;
            }
        }
        if (!issuerPinned)
            return false;

        string dnsSuffix = "." + adOptions.DnsDomainName.Trim().ToLowerInvariant();
        string? candidateHost = cert.GetNameInfo(X509NameType.DnsName, forIssuer: false);
        if (string.IsNullOrWhiteSpace(candidateHost) || !candidateHost.EndsWith(dnsSuffix, StringComparison.OrdinalIgnoreCase))
            return false;

        string shortHost = candidateHost[..^dnsSuffix.Length];
        if (string.IsNullOrWhiteSpace(shortHost) || shortHost.Contains('.'))
            return false;

        machineName = LogSanitizer.Sanitize(shortHost, 128).ToUpperInvariant();
        return !string.IsNullOrWhiteSpace(machineName);
    }
}
