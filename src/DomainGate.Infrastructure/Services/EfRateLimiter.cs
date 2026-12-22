using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace DomainGate.Infrastructure.Services;

/// <summary>
/// Database-backed sliding-window rate limiter so push, verify, mobile pairing, and admin login
/// throttles are shared consistently across all server nodes and survive restarts.
/// </summary>
public sealed class EfRateLimiter : IRateLimiter
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly TimeProvider _timeProvider;
    private readonly object _localGate = new();

    public EfRateLimiter(IServiceScopeFactory scopeFactory, TimeProvider? timeProvider = null)
    {
        _scopeFactory = scopeFactory;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public RateLimitDecision CheckAndConsume(string bucketKey, int maxAttempts, TimeSpan window)
    {
        var now = _timeProvider.GetUtcNow();
        var cutoff = now - window;

        // Serialize intra-process writes (prevents SQLite SQLITE_BUSY under bursts) and use DB for cross-node consistency.
        lock (_localGate)
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();

            var expired = db.RateLimitEvents
                .Where(e => e.BucketKey == bucketKey && e.TimestampUtc <= cutoff);
            db.RateLimitEvents.RemoveRange(expired);

            var active = db.RateLimitEvents
                .AsNoTracking()
                .Where(e => e.BucketKey == bucketKey && e.TimestampUtc > cutoff)
                .OrderBy(e => e.TimestampUtc)
                .ToList();

            if (active.Count >= maxAttempts)
            {
                db.SaveChanges();
                var oldest = active[0].TimestampUtc;
                int retryAfter = Math.Max(1, (int)Math.Ceiling((oldest + window - now).TotalSeconds));
                return new RateLimitDecision(false, retryAfter, "Rate limit exceeded.");
            }

            db.RateLimitEvents.Add(new RateLimitEvent
            {
                Id = Guid.NewGuid(),
                BucketKey = bucketKey,
                TimestampUtc = now,
                ExpiresAtUtc = now.Add(window)
            });
            db.SaveChanges();
            return new RateLimitDecision(true, 0, "Allowed");
        }
    }

    public void Reset(string bucketKey)
    {
        lock (_localGate)
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var existing = db.RateLimitEvents.Where(e => e.BucketKey == bucketKey);
            db.RateLimitEvents.RemoveRange(existing);
            db.SaveChanges();
        }
    }
}
