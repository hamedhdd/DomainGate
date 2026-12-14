using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
using DomainGate.Server.Security;

namespace DomainGate.Server.Endpoints;

public static class EndpointAuthRoutes
{
    public sealed record PolicyHttpRequest(string Domain, string Username, string MachineName, LogonScenario Scenario);
    public sealed record VerifyHttpRequest(string Domain, string Username, MfaFactorType Factor, string Code, string MachineName, LogonScenario Scenario);
    public sealed record PushInitiateHttpRequest(string Domain, string Username, string MachineName, LogonScenario Scenario);
    public sealed record PkinitHttpRequest(string Domain, string Username, string UserPrincipalName, string CsrDerBase64);

    public static void MapEndpointAuthRoutes(this WebApplication app)
    {
        app.MapGet("/api/v1/health", (IPkinitCertificateIssuer pkinit) => Results.Ok(new
        {
            status = "healthy",
            product = "DomainGate",
            version = "1.0.0",
            pkinitEnabled = pkinit.IsConfigured,
            utcTime = DateTimeOffset.UtcNow
        }));

        var auth = app.MapGroup("/api/v1/auth")
            .AddEndpointFilter<MachineAuthEndpointFilter>();

        auth.MapPost("/policy", async (
            PolicyHttpRequest body,
            HttpContext http,
            IPolicyEngine policyEngine,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(body.Username) || string.IsNullOrWhiteSpace(body.MachineName))
                return Results.BadRequest(new { error = "Username and MachineName are required." });

            var correlationId = http.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString("N")[..12];
            var clientIp = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";

            var result = await policyEngine.EvaluateAsync(new PolicyEvaluationRequest(
                body.Domain ?? string.Empty,
                body.Username,
                body.MachineName,
                clientIp,
                body.Scenario,
                correlationId), ct);

            return Results.Ok(new
            {
                decision = result.Decision.ToString(),
                completionMode = result.CompletionMode.ToString(),
                availableFactors = result.AvailableFactors.Select(f => f.ToString()).ToArray(),
                matchedRule = result.MatchedRuleName,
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

            var correlationId = http.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString("N")[..12];
            var clientIp = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";

            var result = await orchestrator.VerifyFactorAsync(new MfaVerificationRequest(
                body.Domain ?? string.Empty,
                body.Username,
                body.Factor,
                body.Code,
                body.MachineName ?? string.Empty,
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
            if (string.IsNullOrWhiteSpace(body.Username) || string.IsNullOrWhiteSpace(body.MachineName))
                return Results.BadRequest(new { error = "Username and MachineName are required." });

            var correlationId = http.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString("N")[..12];
            var clientIp = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";

            var result = await orchestrator.InitiatePushAsync(new PushInitiationRequest(
                body.Domain ?? string.Empty,
                body.Username,
                body.MachineName,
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
            var machine = http.Items["AuthenticatedMachine"] as RegisteredMachine;
            var machineName = http.Request.Query["machineName"].FirstOrDefault() ?? machine?.MachineName ?? string.Empty;

            var status = await orchestrator.GetPushStatusAsync(challengeId, machineName, ct);
            return Results.Ok(new
            {
                challengeId = status.ChallengeId,
                status = status.Status.ToString(),
                decisionToken = status.DecisionToken,
                expiresAtUtc = status.ExpiresAtUtc,
                message = status.Message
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
    }
}
