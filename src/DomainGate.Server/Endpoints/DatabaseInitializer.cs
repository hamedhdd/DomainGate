using System.Security.Cryptography;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
using DomainGate.Infrastructure.ActiveDirectory;
using DomainGate.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace DomainGate.Server.Endpoints;

public static class DatabaseInitializer
{
    public static async Task InitializeAsync(IServiceProvider services, IConfiguration configuration, ILogger logger)
    {
        using var scope = services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
        var hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();
        var adOptions = scope.ServiceProvider.GetService<ActiveDirectoryOptions>();

        await db.Database.EnsureCreatedAsync();

        if (db.Database.IsSqlite())
        {
            await db.Database.ExecuteSqlRawAsync("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;");
            await EnsureSqliteSchemaColumnsAsync(db, logger);
        }

        if (adOptions is not null)
        {
            await NormalizeManagedDomainAliasesAsync(db, adOptions, logger);
        }

        // Warn if any existing active workstation uses a reserved synthetic name (e.g. SELF-SERVICE); do not auto-rename.
        var reservedMachines = await db.RegisteredMachines.AsNoTracking()
            .Where(m => m.IsActive && m.MachineName == ReservedMachineNames.SelfService)
            .ToListAsync();
        foreach (var rm in reservedMachines)
        {
            logger.LogWarning(
                "SECURITY WARNING: Active workstation '{Domain}\\{MachineName}' ({Id}) uses the reserved name '{Reserved}'. Rename and re-register this workstation.",
                rm.Domain, rm.MachineName, rm.Id, ReservedMachineNames.SelfService);
        }

        if (!await db.PolicyRules.AnyAsync())
        {
            db.PolicyRules.Add(new DomainPolicyRule
            {
                Name = "Default Domain MFA",
                Priority = 100,
                TargetAdGroup = "*",
                RequireForLogon = true,
                RequireForUnlock = true,
                RequireForRdp = true,
                RequireForUac = true,
                AllowUnenrolledGrace = false,
                BypassBreakGlass = true,
                FailBehavior = FailBehavior.FailClosed,
                IsEnabled = true
            });
            await db.SaveChangesAsync();
            logger.LogInformation("Seeded default fail-closed domain MFA policy rule.");
        }

        if (!await db.AdminAccounts.AnyAsync())
        {
            string username = (configuration["DomainGate:BootstrapAdminUser"] ?? "admin").Trim().ToLowerInvariant();
            string? configuredPassword = configuration["DomainGate:BootstrapAdminPassword"]
                ?? Environment.GetEnvironmentVariable("DOMAINGATE_ADMIN_PASSWORD");

            bool generated = string.IsNullOrWhiteSpace(configuredPassword);
            string password = generated
                ? "DG-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant()
                : configuredPassword!;

            db.AdminAccounts.Add(new AdminAccount
            {
                Username = username,
                PasswordHash = hasher.Hash(password),
                Role = "SuperAdmin",
                IsActive = true
            });
            await db.SaveChangesAsync();

            if (generated)
            {
                string bootstrapPath = Path.Combine(AppContext.BaseDirectory, "data", "initial-admin-password.txt");
                Directory.CreateDirectory(Path.GetDirectoryName(bootstrapPath)!);
                await File.WriteAllTextAsync(bootstrapPath, $"Username: {username}{Environment.NewLine}InitialPassword: {password}{Environment.NewLine}Delete this file after logging in and changing the password.{Environment.NewLine}");
                logger.LogWarning("Provisioned initial admin account '{Username}'. One-time password written to '{Path}'. Delete after first login.", username, bootstrapPath);
            }
            else
            {
                logger.LogInformation("Provisioned initial admin account '{Username}' from environment/configuration.", username);
            }
        }
    }

    /// <summary>
    /// Safely migrates existing Users and RegisteredMachines records saved under the DNS domain name
    /// (e.g. "ABR.TEST") to the canonical NetBIOS DefaultDomain (e.g. "ABR") whenever no colliding
    /// canonical row already exists, preserving all enrolled TOTP/Push/Recovery factors and break-glass flags.
    /// </summary>
    public static async Task NormalizeManagedDomainAliasesAsync(
        DomainGateDbContext db,
        ActiveDirectoryOptions adOptions,
        ILogger logger,
        CancellationToken ct = default)
    {
        string canonical = LogSanitizer.NormalizeDomain(adOptions.DefaultDomain);
        string dnsAlias = LogSanitizer.NormalizeDomain(adOptions.DnsDomainName);

        if (string.IsNullOrWhiteSpace(canonical) ||
            string.IsNullOrWhiteSpace(dnsAlias) ||
            canonical.Equals(dnsAlias, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        int migratedUsers = 0;
        var aliasUsers = await db.Users.Where(u => u.Domain == dnsAlias).ToListAsync(ct);
        foreach (var u in aliasUsers)
        {
            bool collision = await db.Users.AnyAsync(
                x => x.Domain == canonical && x.SamAccountName == u.SamAccountName, ct);
            if (!collision)
            {
                u.Domain = canonical;
                migratedUsers++;
            }
        }

        int migratedMachines = 0;
        var aliasMachines = await db.RegisteredMachines.Where(m => m.Domain == dnsAlias).ToListAsync(ct);
        foreach (var m in aliasMachines)
        {
            bool collision = await db.RegisteredMachines.AnyAsync(
                x => x.Domain == canonical && x.MachineName == m.MachineName, ct);
            if (!collision)
            {
                m.Domain = canonical;
                migratedMachines++;
            }
        }

        if (migratedUsers > 0 || migratedMachines > 0)
        {
            await db.SaveChangesAsync(ct);
            logger.LogInformation(
                "Canonicalized {UserCount} user(s) and {MachineCount} machine(s) from DNS domain '{DnsAlias}' to NetBIOS domain '{Canonical}'.",
                migratedUsers, migratedMachines, dnsAlias, canonical);
        }
    }

    private static async Task EnsureSqliteSchemaColumnsAsync(DomainGateDbContext db, ILogger logger)
    {
        var conn = db.Database.GetDbConnection();
        bool wasClosed = conn.State != System.Data.ConnectionState.Open;
        if (wasClosed) await conn.OpenAsync();
        try
        {
            async Task EnsureColumnAsync(string table, string column, string sqlDef)
            {
                using var pragma = conn.CreateCommand();
                pragma.CommandText = $"PRAGMA table_info(\"{table}\");";
                using var reader = await pragma.ExecuteReaderAsync();
                while (await reader.ReadAsync())
                {
                    if (string.Equals(reader.GetString(1), column, StringComparison.OrdinalIgnoreCase))
                        return;
                }
                await reader.CloseAsync();

                using var alter = conn.CreateCommand();
                alter.CommandText = $"ALTER TABLE \"{table}\" ADD COLUMN \"{column}\" {sqlDef};";
                await alter.ExecuteNonQueryAsync();
                logger.LogInformation("Applied SQLite schema migration: added {Table}.{Column}.", table, column);
            }

            await EnsureColumnAsync("PolicyRules", "AllowLoginScreenEnrollment", "INTEGER NOT NULL DEFAULT 0");
            await EnsureColumnAsync("PolicyRules", "TrustedMachineWindowMinutes", "INTEGER NOT NULL DEFAULT 0");
            await EnsureColumnAsync("PolicyRules", "TrustedWindowIncludeLogon", "INTEGER NOT NULL DEFAULT 0");
            await EnsureColumnAsync("Users", "LoginEnrollmentCodeHash", "TEXT NULL");
            await EnsureColumnAsync("Users", "LoginEnrollmentCodeExpiresAtUtc", "INTEGER NULL");
            await EnsureColumnAsync("Users", "LoginEnrollmentFailedAttempts", "INTEGER NOT NULL DEFAULT 0");
            await EnsureColumnAsync("Users", "PushPairingCodeHash", "TEXT NULL");
            await EnsureColumnAsync("Users", "PushPairingCodeExpiresAtUtc", "INTEGER NULL");
            await EnsureColumnAsync("Users", "PushPairingCodeFailedAttempts", "INTEGER NOT NULL DEFAULT 0");
            await EnsureColumnAsync("Users", "TemporaryBypassUntilUtc", "INTEGER NULL");
            await EnsureColumnAsync("Users", "TemporaryBypassRemainingUses", "INTEGER NULL");
            await EnsureColumnAsync("Users", "TemporaryBypassReason", "TEXT NULL");
            await EnsureColumnAsync("Users", "TemporaryBypassGrantedBy", "TEXT NULL");
            await EnsureColumnAsync("Users", "LockoutCount", "INTEGER NOT NULL DEFAULT 0");
            await EnsureColumnAsync("PushChallenges", "IsSelfService", "INTEGER NOT NULL DEFAULT 0");
            await EnsureColumnAsync("RegisteredMachines", "ApprovalStatus", "TEXT NOT NULL DEFAULT 'Approved'");
            await EnsureColumnAsync("RegisteredMachines", "HmacKeyVersion", "INTEGER NOT NULL DEFAULT 1");
            await EnsureColumnAsync("RegisteredMachines", "QuarantinedAtUtc", "INTEGER NULL");
            await EnsureColumnAsync("RegisteredMachines", "QuarantineReason", "TEXT NULL");
            await EnsureColumnAsync("RegisteredMachines", "EnrollmentRequestedFromIp", "TEXT NULL");
            await EnsureColumnAsync("RegisteredMachines", "EnrollmentPickupTokenHash", "TEXT NULL");
            await EnsureColumnAsync("RegisteredMachines", "EnrollmentPickupExpiresAtUtc", "INTEGER NULL");
            await EnsureColumnAsync("RegisteredMachines", "PendingApiKeyCiphertext", "TEXT NULL");
            await EnsureColumnAsync("RegisteredMachines", "PendingApiKeyNonce", "TEXT NULL");
            await EnsureColumnAsync("RegisteredMachines", "PendingApiKeyTag", "TEXT NULL");
            await EnsureColumnAsync("AdminAccounts", "AuthSource", "TEXT NOT NULL DEFAULT 'Local'");
            await EnsureColumnAsync("AdminAccounts", "LockoutCount", "INTEGER NOT NULL DEFAULT 0");
            await EnsureColumnAsync("AdminAccounts", "TotpKeyVersion", "INTEGER NOT NULL DEFAULT 1");

            using (var createTrusted = conn.CreateCommand())
            {
                createTrusted.CommandText = """
                    CREATE TABLE IF NOT EXISTS "TrustedMachineSessions" (
                        "Id" TEXT NOT NULL CONSTRAINT "PK_TrustedMachineSessions" PRIMARY KEY,
                        "UserId" TEXT NOT NULL,
                        "MachineName" TEXT NOT NULL,
                        "TrustedUntilUtc" INTEGER NOT NULL,
                        "CreatedAtUtc" INTEGER NOT NULL,
                        "LastUsedAtUtc" INTEGER NOT NULL,
                        CONSTRAINT "FK_TrustedMachineSessions_Users_UserId" FOREIGN KEY ("UserId") REFERENCES "Users" ("Id") ON DELETE CASCADE
                    );
                    CREATE UNIQUE INDEX IF NOT EXISTS "IX_TrustedMachineSessions_UserId_MachineName" ON "TrustedMachineSessions" ("UserId", "MachineName");
                    CREATE INDEX IF NOT EXISTS "IX_TrustedMachineSessions_TrustedUntilUtc" ON "TrustedMachineSessions" ("TrustedUntilUtc");

                    CREATE TABLE IF NOT EXISTS "AdminSessions" (
                        "TokenHash" TEXT NOT NULL CONSTRAINT "PK_AdminSessions" PRIMARY KEY,
                        "AdminId" TEXT NOT NULL,
                        "Username" TEXT NOT NULL,
                        "Role" TEXT NOT NULL,
                        "MfaVerified" INTEGER NOT NULL,
                        "ExpiresAtUtc" INTEGER NOT NULL,
                        "LastActivityUtc" INTEGER NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS "IX_AdminSessions_AdminId" ON "AdminSessions" ("AdminId");
                    CREATE INDEX IF NOT EXISTS "IX_AdminSessions_ExpiresAtUtc" ON "AdminSessions" ("ExpiresAtUtc");

                    CREATE TABLE IF NOT EXISTS "SelfServiceSessions" (
                        "TokenHash" TEXT NOT NULL CONSTRAINT "PK_SelfServiceSessions" PRIMARY KEY,
                        "UserId" TEXT NOT NULL,
                        "Domain" TEXT NOT NULL,
                        "SamAccountName" TEXT NOT NULL,
                        "ExpiresAtUtc" INTEGER NOT NULL,
                        "StepUpPushVerifiedAtUtc" INTEGER NULL,
                        "PendingStepUpChallengeId" TEXT NULL
                    );
                    CREATE INDEX IF NOT EXISTS "IX_SelfServiceSessions_UserId" ON "SelfServiceSessions" ("UserId");
                    CREATE INDEX IF NOT EXISTS "IX_SelfServiceSessions_ExpiresAtUtc" ON "SelfServiceSessions" ("ExpiresAtUtc");

                    CREATE TABLE IF NOT EXISTS "RateLimitEvents" (
                        "Id" TEXT NOT NULL CONSTRAINT "PK_RateLimitEvents" PRIMARY KEY,
                        "BucketKey" TEXT NOT NULL,
                        "TimestampUtc" INTEGER NOT NULL,
                        "ExpiresAtUtc" INTEGER NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS "IX_RateLimitEvents_BucketKey_TimestampUtc" ON "RateLimitEvents" ("BucketKey", "TimestampUtc");
                    CREATE INDEX IF NOT EXISTS "IX_RateLimitEvents_ExpiresAtUtc" ON "RateLimitEvents" ("ExpiresAtUtc");

                    CREATE TABLE IF NOT EXISTS "RateLimitCounters" (
                        "CounterKey" TEXT NOT NULL CONSTRAINT "PK_RateLimitCounters" PRIMARY KEY,
                        "Count" INTEGER NOT NULL DEFAULT 0,
                        "ExpiresAtUtc" INTEGER NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS "IX_RateLimitCounters_ExpiresAtUtc" ON "RateLimitCounters" ("ExpiresAtUtc");

                    CREATE TABLE IF NOT EXISTS "UserMachineLockouts" (
                        "Id" TEXT NOT NULL CONSTRAINT "PK_UserMachineLockouts" PRIMARY KEY,
                        "UserId" TEXT NOT NULL,
                        "MachineName" TEXT NOT NULL,
                        "LockoutCount" INTEGER NOT NULL DEFAULT 0,
                        "UpdatedAtUtc" INTEGER NOT NULL
                    );
                    CREATE UNIQUE INDEX IF NOT EXISTS "IX_UserMachineLockouts_UserId_MachineName" ON "UserMachineLockouts" ("UserId", "MachineName");
                    """;
                await createTrusted.ExecuteNonQueryAsync();
            }

            await EnsureColumnAsync("SelfServiceSessions", "PendingStepUpChallengeId", "TEXT NULL");
        }
        finally
        {
            if (wasClosed) await conn.CloseAsync();
        }
    }
}
