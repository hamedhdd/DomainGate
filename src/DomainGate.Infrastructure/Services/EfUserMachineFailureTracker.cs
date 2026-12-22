using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace DomainGate.Infrastructure.Services;

/// <summary>
/// Persists per-machine distinct-user failure tracking (for password-spray/lockout-storm detection)
/// and per-(user, machine) escalating lockout counts in the shared database.
/// </summary>
public sealed class EfUserMachineFailureTracker : IUserMachineFailureTracker
{
    private const string Prefix = "verify-fail-machine:";
    private readonly IServiceScopeFactory _scopeFactory;

    public EfUserMachineFailureTracker(IServiceScopeFactory scopeFactory)
    {
        _scopeFactory = scopeFactory;
    }

    public async Task<bool> RecordMachineFailureAndCheckSprayAsync(
        string machineName,
        Guid userId,
        DateTimeOffset utcNow,
        int distinctUserThreshold,
        TimeSpan window,
        CancellationToken ct = default)
    {
        var cutoff = utcNow - window;
        string machinePrefix = $"{Prefix}{machineName}:";
        string userKey = $"{machinePrefix}{userId:N}";

        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();

        // Upsert latest failure timestamp for (machine, user)
        var existingUserEvt = await db.RateLimitEvents
            .FirstOrDefaultAsync(e => e.BucketKey == userKey, ct);
        if (existingUserEvt is null)
        {
            db.RateLimitEvents.Add(new RateLimitEvent
            {
                Id = Guid.NewGuid(),
                BucketKey = userKey,
                TimestampUtc = utcNow,
                ExpiresAtUtc = utcNow.Add(window)
            });
        }
        else
        {
            existingUserEvt.TimestampUtc = utcNow;
            existingUserEvt.ExpiresAtUtc = utcNow.Add(window);
        }

        // Prune stale machine failure markers
        var stale = db.RateLimitEvents
            .Where(e => e.BucketKey.StartsWith(machinePrefix) && e.TimestampUtc <= cutoff);
        db.RateLimitEvents.RemoveRange(stale);
        await db.SaveChangesAsync(ct);

        int distinctUsers = await db.RateLimitEvents
            .AsNoTracking()
            .CountAsync(e => e.BucketKey.StartsWith(machinePrefix) && e.TimestampUtc > cutoff, ct);

        return distinctUsers >= distinctUserThreshold;
    }

    public async Task ClearMachineSprayFailuresAsync(string machineName, CancellationToken ct = default)
    {
        string machinePrefix = $"{Prefix}{machineName}:";
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
        await db.RateLimitEvents
            .Where(e => e.BucketKey.StartsWith(machinePrefix))
            .ExecuteDeleteAsync(ct);
    }

    public async Task<int> GetUserMachineLockoutCountAsync(Guid userId, string machineName, CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
        var row = await db.UserMachineLockouts
            .AsNoTracking()
            .FirstOrDefaultAsync(x => x.UserId == userId && x.MachineName == machineName, ct);
        return row?.LockoutCount ?? 0;
    }

    public async Task<int> IncrementUserMachineLockoutCountAsync(Guid userId, string machineName, DateTimeOffset utcNow, CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
        var row = await db.UserMachineLockouts
            .FirstOrDefaultAsync(x => x.UserId == userId && x.MachineName == machineName, ct);
        if (row is null)
        {
            row = new UserMachineLockout
            {
                UserId = userId,
                MachineName = machineName,
                LockoutCount = 1,
                UpdatedAtUtc = utcNow
            };
            db.UserMachineLockouts.Add(row);
        }
        else
        {
            row.LockoutCount++;
            row.UpdatedAtUtc = utcNow;
        }
        await db.SaveChangesAsync(ct);
        return row.LockoutCount;
    }

    public async Task ResetUserMachineLockoutCountAsync(Guid userId, string machineName, CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
        var rows = await db.UserMachineLockouts
            .Where(x => x.UserId == userId && x.MachineName == machineName)
            .ToListAsync(ct);
        if (rows.Count > 0)
        {
            db.UserMachineLockouts.RemoveRange(rows);
            await db.SaveChangesAsync(ct);
        }
    }
}
