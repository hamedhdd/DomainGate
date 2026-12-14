using System.Text;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Infrastructure.Services;

namespace DomainGate.Server.Security;

/// <summary>
/// Authenticates Windows endpoints calling /api/v1/auth/* via mTLS AD CS certificate OR per-machine API key/HMAC.
/// </summary>
public sealed class MachineAuthEndpointFilter : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var http = context.HttpContext;
        var machineService = http.RequestServices.GetRequiredService<MachineRegistrationService>();
        var audit = http.RequestServices.GetRequiredService<IAuditLogger>();
        var correlationId = http.Items["CorrelationId"]?.ToString() ?? "unknown";

        string? certThumbprint = http.Connection.ClientCertificate?.Thumbprint;
        string? apiKey = http.Request.Headers["X-DomainGate-Machine-Key"].FirstOrDefault();
        string? timestamp = http.Request.Headers["X-DomainGate-Timestamp"].FirstOrDefault();
        string? signature = http.Request.Headers["X-DomainGate-Signature"].FirstOrDefault();

        string rawBody = string.Empty;
        if (!string.IsNullOrWhiteSpace(signature) && http.Request.ContentLength is > 0 and <= 65536)
        {
            http.Request.EnableBuffering();
            using var reader = new StreamReader(http.Request.Body, Encoding.UTF8, leaveOpen: true);
            rawBody = await reader.ReadToEndAsync(http.RequestAborted);
            http.Request.Body.Position = 0;
        }

        var machine = await machineService.AuthenticateMachineAsync(
            certThumbprint, apiKey, timestamp, signature, rawBody, http.RequestAborted);

        if (machine is null)
        {
            await audit.WriteAsync(new AuditEventEntry(
                correlationId, "MachineAuth", "Rejected", "-", "SYSTEM", "UNKNOWN",
                http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                LogonScenario.Unknown, null, "Endpoint authentication failed (invalid mTLS cert or machine key)."), http.RequestAborted);
            return Results.Unauthorized();
        }

        http.Items["AuthenticatedMachine"] = machine;
        return await next(context);
    }
}
