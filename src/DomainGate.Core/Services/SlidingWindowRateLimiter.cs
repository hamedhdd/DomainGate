using System.Collections.Concurrent;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;

namespace DomainGate.Core.Services;

/// <summary>
/// Thread-safe sliding window rate limiter for per-user, per-machine, and per-IP throttling.
/// </summary>
public sealed class SlidingWindowRateLimiter : IRateLimiter
{
    private readonly ConcurrentDictionary<string, Queue<DateTimeOffset>> _buckets = new(StringComparer.Ordinal);
    private readonly TimeProvider _timeProvider;

    public SlidingWindowRateLimiter(TimeProvider? timeProvider = null)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public RateLimitDecision CheckAndConsume(string bucketKey, int maxAttempts, TimeSpan window)
    {
        var now = _timeProvider.GetUtcNow();
        var queue = _buckets.GetOrAdd(bucketKey, _ => new Queue<DateTimeOffset>());

        lock (queue)
        {
            var cutoff = now - window;
            while (queue.Count > 0 && queue.Peek() <= cutoff)
            {
                queue.Dequeue();
            }

            if (queue.Count >= maxAttempts)
            {
                var oldest = queue.Peek();
                var retryAfter = Math.Max(1, (int)Math.Ceiling((oldest + window - now).TotalSeconds));
                return new RateLimitDecision(false, retryAfter, "Rate limit exceeded.");
            }

            queue.Enqueue(now);
            return new RateLimitDecision(true, 0, "Allowed");
        }
    }

    public void Reset(string bucketKey)
    {
        _buckets.TryRemove(bucketKey, out _);
    }
}
