using System.Security.Cryptography;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Infrastructure.Services;

namespace DomainGate.Server.Security;

/// <summary>
/// Authenticates Windows endpoints calling /api/v1/auth/* BEFORE JSON model binding runs,
/// enforcing mTLS AD CS client certificate OR per-machine API key with MANDATORY HMAC-SHA256 signing
/// over "{unixTimestamp}.{METHOD}.{pathAndQuery}.{sha256Hex(rawBody)}".
/// </summary>
public sealed class MachineAuthMiddleware(RequestDelegate next)
{
    public async Task InvokeAsync(HttpContext http)
    {
        if (!http.Request.Path.StartsWithSegments("/api/v1/auth"))
        {
            await next(http);
            return;
        }

        var machineService = http.RequestServices.GetRequiredService<MachineRegistrationService>();
        var audit = http.RequestServices.GetRequiredService<IAuditLogger>();
        var correlationId = http.Items["CorrelationId"]?.ToString() ?? "unknown";

        string? certThumbprint = http.Connection.ClientCertificate?.Thumbprint;
        string? apiKey = http.Request.Headers["X-DomainGate-Machine-Key"].FirstOrDefault();
        string? timestamp = http.Request.Headers["X-DomainGate-Timestamp"].FirstOrDefault();
        string? signature = http.Request.Headers["X-DomainGate-Signature"].FirstOrDefault();

        byte[] bodyBytes = [];
        http.Request.EnableBuffering();
        using (var ms = new MemoryStream())
        {
            await http.Request.Body.CopyToAsync(ms, http.RequestAborted);
            if (ms.Length > 65536)
            {
                http.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
                return;
            }
            bodyBytes = ms.ToArray();
        }
        http.Request.Body.Position = 0;

        string bodySha256Hex = Convert.ToHexString(SHA256.HashData(bodyBytes)).ToLowerInvariant();
        string pathAndQuery = http.Request.Path.Value + http.Request.QueryString.Value;

        var machine = await machineService.AuthenticateMachineAsync(
            certThumbprint,
            apiKey,
            timestamp,
            signature,
            http.Request.Method,
            pathAndQuery,
            bodySha256Hex,
            http.RequestAborted);

        if (machine is null)
        {
            await audit.WriteAsync(new AuditEventEntry(
                correlationId, "MachineAuth", "Rejected", "-", "SYSTEM", "UNKNOWN",
                http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, null, "Endpoint authentication failed (invalid mTLS cert, machine key, or mandatory HMAC signature)."), http.RequestAborted);
            http.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return;
        }

        http.Items["AuthenticatedMachine"] = machine;
        await next(http);
    }
}
