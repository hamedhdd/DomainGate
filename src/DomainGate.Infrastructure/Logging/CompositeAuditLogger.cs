using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
using DomainGate.Infrastructure.Persistence;
using Microsoft.Extensions.Logging;

namespace DomainGate.Infrastructure.Logging;

public sealed class CompositeAuditLogger(
    DomainGateDbContext db,
    ILogger<CompositeAuditLogger> logger,
    IEnumerable<IAuditSink>? sinks = null) : IAuditLogger
{
    private readonly IReadOnlyList<IAuditSink> _sinks = sinks?.ToList() ?? [];

    public async Task WriteAsync(AuditEventEntry entry, CancellationToken ct = default)
    {
        var now = DateTimeOffset.UtcNow;
        var entity = new AuditEvent
        {
            TimestampUtc = now,
            CorrelationId = LogSanitizer.Sanitize(entry.CorrelationId, 64),
            EventType = LogSanitizer.Sanitize(entry.EventType, 64),
            Outcome = LogSanitizer.Sanitize(entry.Outcome, 64),
            Domain = LogSanitizer.NormalizeDomain(entry.Domain),
            Username = LogSanitizer.NormalizeUsername(entry.Username),
            MachineName = LogSanitizer.Sanitize(entry.MachineName, 128),
            ClientIp = LogSanitizer.Sanitize(entry.ClientIp, 64),
            Scenario = entry.Scenario,
            FactorUsed = string.IsNullOrWhiteSpace(entry.FactorUsed) ? null : LogSanitizer.Sanitize(entry.FactorUsed, 32),
            Detail = LogSanitizer.Sanitize(entry.Detail, 512)
        };

        await db.AuditEvents.AddAsync(entity, ct);
        await db.SaveChangesAsync(ct);

        logger.LogInformation(
            "AuditEvent EventType={EventType} Outcome={Outcome} CorrelationId={CorrelationId} User={Domain}\\{Username} Machine={Machine} Ip={Ip} Scenario={Scenario} Factor={Factor} Detail={Detail}",
            entity.EventType,
            entity.Outcome,
            entity.CorrelationId,
            entity.Domain,
            entity.Username,
            entity.MachineName,
            entity.ClientIp,
            entity.Scenario,
            entity.FactorUsed ?? "-",
            entity.Detail);

        foreach (var sink in _sinks)
        {
            try
            {
                await sink.EmitAsync(entry, now, ct);
            }
            catch (Exception ex)
            {
                logger.LogDebug(ex, "External audit sink {Sink} failed (non-fatal).", sink.GetType().Name);
            }
        }
    }
}
