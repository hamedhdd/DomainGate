using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
using DomainGate.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace DomainGate.Infrastructure.Services;

/// <summary>
/// Hybrid rate limiter:
/// - Pre-authentication / per-IP buckets stay strictly in-memory (<see cref="SlidingWindowRateLimiter"/>)
///   so unauthenticated floods never touch the database or block authenticated logons.
/// - Shared per-user and push buckets use lock-free async atomic counter rows in <c>RateLimitCounters</c>
///   (<c>UPDATE ... SET Count = Count + 1 WHERE CounterKey = @k AND Count &lt; @max</c>) across all server nodes.
/// </summary>
public sealed class EfRateLimiter : IRateLimiter
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly TimeProvider _timeProvider;
    private readonly SlidingWindowRateLimiter _memoryLimiter;

    public EfRateLimiter(IServiceScopeFactory scopeFactory, TimeProvider? timeProvider = null)
    {
        _scopeFactory = scopeFactory;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _memoryLimiter = new SlidingWindowRateLimiter(_timeProvider);
    }

    public static bool IsInMemoryPerIpBucket(string bucketKey) =>
        bucketKey.StartsWith("machine-auth-ip:", StringComparison.Ordinal) ||
        bucketKey.StartsWith("admin-login:", StringComparison.Ordinal) ||
        bucketKey.StartsWith("self-service-auth:", StringComparison.Ordinal) ||
        bucketKey.StartsWith("mobile-pair-ip:", StringComparison.Ordinal) ||
        bucketKey.StartsWith("mobile-auth-ip:", StringComparison.Ordinal) ||
        bucketKey.StartsWith("machine-autoenroll-ip:", StringComparison.Ordinal) ||
        bucketKey.StartsWith("machine-pickup-ip:", StringComparison.Ordinal);

    public RateLimitDecision CheckAndConsume(string bucketKey, int maxAttempts, TimeSpan window)
    {
        if (IsInMemoryPerIpBucket(bucketKey))
            return _memoryLimiter.CheckAndConsume(bucketKey, maxAttempts, window);

        return CheckAndConsumeAsync(bucketKey, maxAttempts, window, CancellationToken.None)
            .GetAwaiter().GetResult();
    }

    public async Task<RateLimitDecision> CheckAndConsumeAsync(
        string bucketKey,
        int maxAttempts,
        TimeSpan window,
        CancellationToken ct = default)
    {
        if (IsInMemoryPerIpBucket(bucketKey))
            return _memoryLimiter.CheckAndConsume(bucketKey, maxAttempts, window);

        var now = _timeProvider.GetUtcNow();
        long windowSecs = Math.Max(1, (long)window.TotalSeconds);
        long windowStart = (now.ToUnixTimeSeconds() / windowSecs) * windowSecs;
        var windowEnd = DateTimeOffset.FromUnixTimeSeconds(windowStart + windowSecs);
        string counterKey = $"{bucketKey}|{windowStart}";

        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();

        // 1. Fast path: atomic increment if row exists and Count < maxAttempts
        int updated = await db.RateLimitCounters
            .Where(c => c.CounterKey == counterKey && c.Count < maxAttempts)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.Count, c => c.Count + 1), ct);
        if (updated > 0)
            return new RateLimitDecision(true, 0, "Allowed");

        // 2. Check whether row exists at/above limit or needs initial insert
        bool exists = await db.RateLimitCounters
            .AsNoTracking()
            .AnyAsync(c => c.CounterKey == counterKey, ct);
        if (!exists)
        {
            try
            {
                db.RateLimitCounters.Add(new RateLimitCounter
                {
                    CounterKey = counterKey,
                    Count = 1,
                    ExpiresAtUtc = windowEnd
                });
                await db.SaveChangesAsync(ct);
                return new RateLimitDecision(true, 0, "Allowed");
            }
            catch (DbUpdateException)
            {
                // Concurrent first-insert race: retry atomic increment once
                db.ChangeTracker.Clear();
                int retryUpdated = await db.RateLimitCounters
                    .Where(c => c.CounterKey == counterKey && c.Count < maxAttempts)
                    .ExecuteUpdateAsync(s => s.SetProperty(c => c.Count, c => c.Count + 1), ct);
                if (retryUpdated > 0)
                    return new RateLimitDecision(true, 0, "Allowed");
            }
        }

        int retryAfter = Math.Max(1, (int)Math.Ceiling((windowEnd - now).TotalSeconds));
        return new RateLimitDecision(false, retryAfter, "Rate limit exceeded.");
    }

    public void Reset(string bucketKey)
    {
        if (IsInMemoryPerIpBucket(bucketKey))
        {
            _memoryLimiter.Reset(bucketKey);
            return;
        }

        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
        string prefix = $"{bucketKey}|";
        db.RateLimitCounters.Where(c => c.CounterKey.StartsWith(prefix)).ExecuteDelete();
    }
}
