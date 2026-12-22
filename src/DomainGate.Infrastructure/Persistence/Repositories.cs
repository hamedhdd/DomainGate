using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using Microsoft.EntityFrameworkCore;

namespace DomainGate.Infrastructure.Persistence;

public sealed class UserRepository(DomainGateDbContext db) : IUserRepository
{
    public Task<UserAccount?> FindByDomainUserAsync(string domain, string samAccountName, CancellationToken ct = default) =>
        db.Users
            .Include(u => u.TotpEnrollments)
            .Include(u => u.PushDevices)
            .Include(u => u.RecoveryCodes)
            .FirstOrDefaultAsync(u => u.Domain == domain && u.SamAccountName == samAccountName, ct);

    public Task<UserAccount?> FindByIdAsync(Guid userId, CancellationToken ct = default) =>
        db.Users
            .Include(u => u.TotpEnrollments)
            .Include(u => u.PushDevices)
            .Include(u => u.RecoveryCodes)
            .FirstOrDefaultAsync(u => u.Id == userId, ct);

    public async Task<IReadOnlyList<UserAccount>> ListAllAsync(CancellationToken ct = default) =>
        await db.Users
            .Include(u => u.TotpEnrollments)
            .Include(u => u.PushDevices)
            .Include(u => u.RecoveryCodes)
            .OrderBy(u => u.Domain).ThenBy(u => u.SamAccountName)
            .ToListAsync(ct);

    public Task AddAsync(UserAccount user, CancellationToken ct = default) =>
        db.Users.AddAsync(user, ct).AsTask();

    public Task SaveChangesAsync(CancellationToken ct = default) =>
        db.SaveChangesAsync(ct);
}

public sealed class PushChallengeRepository(DomainGateDbContext db) : IPushChallengeRepository
{
    public Task AddAsync(PushChallenge challenge, CancellationToken ct = default) =>
        db.PushChallenges.AddAsync(challenge, ct).AsTask();

    public Task<PushChallenge?> FindByIdAsync(Guid challengeId, CancellationToken ct = default) =>
        db.PushChallenges
            .Include(c => c.User)
                .ThenInclude(u => u!.PushDevices)
            .FirstOrDefaultAsync(c => c.Id == challengeId, ct);

    public async Task<bool> TryClaimDecisionTokenAsync(Guid challengeId, DateTimeOffset utcNow, CancellationToken ct = default)
    {
        // Atomic SQL conditional UPDATE ensures at most one decision token is ever minted per approved push,
        // even under concurrent polling or across multi-node HA servers, and never past ExpiresAtUtc.
        int rows = await db.PushChallenges
            .Where(c => c.Id == challengeId
                && c.Status == PushChallengeStatus.Approved
                && !c.DecisionTokenIssued
                && c.ExpiresAtUtc >= utcNow)
            .ExecuteUpdateAsync(s => s
                .SetProperty(c => c.DecisionTokenIssued, true)
                .SetProperty(c => c.DecisionTokenIssuedAtUtc, utcNow), ct);
        return rows == 1;
    }

    public async Task<IReadOnlyList<PushChallenge>> ListPendingForUserAsync(Guid userId, DateTimeOffset utcNow, CancellationToken ct = default) =>
        await db.PushChallenges
            .Where(c => c.UserId == userId && c.Status == PushChallengeStatus.Pending && c.ExpiresAtUtc > utcNow)
            .OrderByDescending(c => c.CreatedAtUtc)
            .ToListAsync(ct);

    public async Task<IReadOnlyList<PushChallenge>> ListRecentAsync(int limit = 50, CancellationToken ct = default) =>
        await db.PushChallenges
            .Include(c => c.User)
            .OrderByDescending(c => c.CreatedAtUtc)
            .Take(Math.Clamp(limit, 1, 200))
            .ToListAsync(ct);

    public Task SaveChangesAsync(CancellationToken ct = default) =>
        db.SaveChangesAsync(ct);
}

public sealed class MachineRepository(DomainGateDbContext db) : IMachineRepository
{
    public Task<RegisteredMachine?> FindByIdAsync(Guid id, CancellationToken ct = default) =>
        db.RegisteredMachines.FirstOrDefaultAsync(m => m.Id == id, ct);

    public Task<RegisteredMachine?> FindByApiKeyPrefixAsync(string prefix, CancellationToken ct = default) =>
        db.RegisteredMachines.FirstOrDefaultAsync(m => m.ApiKeyPrefix == prefix && m.IsActive, ct);

    public Task<RegisteredMachine?> FindByCertThumbprintAsync(string thumbprint, CancellationToken ct = default) =>
        db.RegisteredMachines.FirstOrDefaultAsync(m => m.ClientCertThumbprint == thumbprint && m.IsActive, ct);

    public Task<RegisteredMachine?> FindByNameAsync(string domain, string machineName, CancellationToken ct = default) =>
        db.RegisteredMachines.FirstOrDefaultAsync(m => m.Domain == domain && m.MachineName == machineName, ct);

    public async Task<IReadOnlyList<RegisteredMachine>> ListAllAsync(CancellationToken ct = default) =>
        await db.RegisteredMachines.OrderBy(m => m.Domain).ThenBy(m => m.MachineName).ToListAsync(ct);

    public Task AddAsync(RegisteredMachine machine, CancellationToken ct = default) =>
        db.RegisteredMachines.AddAsync(machine, ct).AsTask();

    public Task SaveChangesAsync(CancellationToken ct = default) =>
        db.SaveChangesAsync(ct);
}

public sealed class PolicyRepository(DomainGateDbContext db) : IPolicyRepository
{
    public async Task<IReadOnlyList<DomainPolicyRule>> ListEnabledOrderedAsync(CancellationToken ct = default) =>
        await db.PolicyRules.Where(p => p.IsEnabled).OrderBy(p => p.Priority).ThenBy(p => p.Name).ToListAsync(ct);

    public async Task<IReadOnlyList<DomainPolicyRule>> ListAllOrderedAsync(CancellationToken ct = default) =>
        await db.PolicyRules.OrderBy(p => p.Priority).ThenBy(p => p.Name).ToListAsync(ct);

    public Task<DomainPolicyRule?> FindByIdAsync(Guid id, CancellationToken ct = default) =>
        db.PolicyRules.FirstOrDefaultAsync(p => p.Id == id, ct);

    public Task AddAsync(DomainPolicyRule rule, CancellationToken ct = default) =>
        db.PolicyRules.AddAsync(rule, ct).AsTask();

    public Task SaveChangesAsync(CancellationToken ct = default) =>
        db.SaveChangesAsync(ct);
}

public sealed class AuditRepository(DomainGateDbContext db) : IAuditRepository
{
    public Task AddAsync(AuditEvent auditEvent, CancellationToken ct = default) =>
        db.AuditEvents.AddAsync(auditEvent, ct).AsTask();

    public async Task<IReadOnlyList<AuditEvent>> QueryRecentAsync(string? username, string? machineName, string? outcome, int limit = 100, CancellationToken ct = default)
    {
        var query = db.AuditEvents.AsNoTracking().AsQueryable();

        if (!string.IsNullOrWhiteSpace(username))
        {
            var norm = username.Trim().ToLowerInvariant();
            query = query.Where(e => e.Username.Contains(norm));
        }

        if (!string.IsNullOrWhiteSpace(machineName))
        {
            var norm = machineName.Trim().ToUpperInvariant();
            query = query.Where(e => e.MachineName.ToUpper().Contains(norm));
        }

        if (!string.IsNullOrWhiteSpace(outcome))
        {
            var norm = outcome.Trim();
            query = query.Where(e => e.Outcome == norm);
        }

        return await query
            .OrderByDescending(e => e.Id)
            .Take(Math.Clamp(limit, 1, 500))
            .ToListAsync(ct);
    }

    public async Task<(int Total24h, int Succeeded24h, int Failed24h, int PushApproved24h)> GetLast24hStatsAsync(DateTimeOffset utcNow, CancellationToken ct = default)
    {
        var since = utcNow.AddHours(-24);
        var events = await db.AuditEvents.AsNoTracking()
            .Where(e => e.TimestampUtc >= since && (e.EventType == "MfaVerify" || e.EventType == "PushRespond"))
            .Select(e => new { e.EventType, e.Outcome })
            .ToListAsync(ct);

        int total = events.Count;
        int succeeded = events.Count(e => e.Outcome is "Succeeded" or "Approved");
        int failed = events.Count(e => e.Outcome is "Failed" or "LockedOut" or "RateLimited" or "DeniedByUser" or "WrongMatchNumber" or "InvalidSignature");
        int pushApproved = events.Count(e => e.EventType == "PushRespond" && e.Outcome == "Approved");
        return (total, succeeded, failed, pushApproved);
    }
}

/// <summary>
/// Database-backed consumed decision token store using unique primary-key insert semantics,
/// guaranteeing single-use replay protection across server restarts and multi-node HA deployments.
/// </summary>
public sealed class EfConsumedTokenStore(DomainGateDbContext db) : IConsumedTokenStore
{
    public async Task<bool> TryConsumeAsync(string nonce, DateTimeOffset expiresAtUtc, CancellationToken ct = default)
    {
        var now = DateTimeOffset.UtcNow;

        // Best-effort pruning of expired nonces so table remains tiny
        await db.ConsumedDecisionTokens
            .Where(t => t.ExpiresAtUtc < now)
            .ExecuteDeleteAsync(ct);

        var entry = new ConsumedDecisionToken
        {
            Nonce = nonce,
            ExpiresAtUtc = expiresAtUtc,
            ConsumedAtUtc = now
        };

        db.ConsumedDecisionTokens.Add(entry);
        try
        {
            await db.SaveChangesAsync(ct);
            return true;
        }
        catch (DbUpdateException)
        {
            // Unique primary key violation -> token nonce was already consumed (replay blocked)
            db.Entry(entry).State = EntityState.Detached;
            return false;
        }
    }
}

public sealed class TrustedMachineSessionRepository(DomainGateDbContext db) : ITrustedMachineSessionRepository
{
    public async Task<TrustedMachineSession?> FindActiveAsync(Guid userId, string machineName, DateTimeOffset utcNow, CancellationToken ct = default)
    {
        var normMachine = machineName.Trim().ToUpperInvariant();
        if (string.IsNullOrWhiteSpace(normMachine))
            return null;

        var session = await db.TrustedMachineSessions
            .FirstOrDefaultAsync(s => s.UserId == userId && s.MachineName == normMachine && s.TrustedUntilUtc > utcNow, ct);
        if (session is not null)
        {
            session.LastUsedAtUtc = utcNow;
            await db.SaveChangesAsync(ct);
        }
        return session;
    }

    public async Task UpsertAsync(Guid userId, string machineName, DateTimeOffset trustedUntilUtc, CancellationToken ct = default)
    {
        var normMachine = machineName.Trim().ToUpperInvariant();
        if (string.IsNullOrWhiteSpace(normMachine))
            return;

        var now = DateTimeOffset.UtcNow;
        var existing = await db.TrustedMachineSessions
            .FirstOrDefaultAsync(s => s.UserId == userId && s.MachineName == normMachine, ct);
        if (existing is null)
        {
            db.TrustedMachineSessions.Add(new TrustedMachineSession
            {
                UserId = userId,
                MachineName = normMachine,
                TrustedUntilUtc = trustedUntilUtc,
                CreatedAtUtc = now,
                LastUsedAtUtc = now
            });
        }
        else
        {
            existing.TrustedUntilUtc = trustedUntilUtc;
            existing.LastUsedAtUtc = now;
        }
        await db.SaveChangesAsync(ct);
    }

    public async Task RevokeForUserAsync(Guid userId, CancellationToken ct = default)
    {
        await db.TrustedMachineSessions
            .Where(s => s.UserId == userId)
            .ExecuteDeleteAsync(ct);
    }
}
