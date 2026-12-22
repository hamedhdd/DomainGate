using DomainGate.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace DomainGate.Server.Security;

/// <summary>
/// Periodic background maintenance service that purges expired admin sessions, rate-limit counters/events,
/// consumed decision tokens, and stale per-(user, machine) lockout records untouched for 30+ days.
/// </summary>
public sealed class DataRetentionHostedService : BackgroundService
{
    private static readonly TimeSpan SweepInterval = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan IdleSessionTimeout = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan StaleLockoutAge = TimeSpan.FromDays(30);

    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<DataRetentionHostedService> _logger;
    private readonly TimeProvider _timeProvider;

    public DataRetentionHostedService(
        IServiceScopeFactory scopeFactory,
        ILogger<DataRetentionHostedService> logger,
        TimeProvider? timeProvider = null)
    {
        _scopeFactory = scopeFactory;
        _logger = logger;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(SweepInterval);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunCleanupOnceAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Periodic data retention sweep encountered an error; will retry next cycle.");
            }

            try
            {
                if (!await timer.WaitForNextTickAsync(stoppingToken))
                    break;
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    public async Task RunCleanupOnceAsync(CancellationToken ct = default)
    {
        var now = _timeProvider.GetUtcNow();
        var idleCutoff = now - IdleSessionTimeout;
        var staleLockoutCutoff = now - StaleLockoutAge;

        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();

        int delSessions = await db.AdminSessions
            .Where(s => s.ExpiresAtUtc <= now || s.LastActivityUtc < idleCutoff)
            .ExecuteDeleteAsync(ct);

        int delSelfSessions = await db.SelfServiceSessions
            .Where(s => s.ExpiresAtUtc <= now)
            .ExecuteDeleteAsync(ct);

        int delCounters = await db.RateLimitCounters
            .Where(c => c.ExpiresAtUtc <= now)
            .ExecuteDeleteAsync(ct);

        int delEvents = await db.RateLimitEvents
            .Where(e => e.ExpiresAtUtc <= now)
            .ExecuteDeleteAsync(ct);

        int delTokens = await db.ConsumedDecisionTokens
            .Where(t => t.ExpiresAtUtc <= now)
            .ExecuteDeleteAsync(ct);

        int delLockouts = await db.UserMachineLockouts
            .Where(l => l.UpdatedAtUtc < staleLockoutCutoff)
            .ExecuteDeleteAsync(ct);

        if (delSessions + delSelfSessions + delCounters + delEvents + delTokens + delLockouts > 0)
        {
            _logger.LogDebug(
                "Retention sweep purged {Sessions} admin sessions, {SelfSessions} self-service sessions, {Counters} rate counters, {Events} rate events, {Tokens} consumed tokens, {Lockouts} stale machine lockouts.",
                delSessions, delSelfSessions, delCounters, delEvents, delTokens, delLockouts);
        }
    }
}
