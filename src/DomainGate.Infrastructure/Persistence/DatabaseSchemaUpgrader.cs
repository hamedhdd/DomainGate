using System.Data;
using System.Data.Common;
using System.Text;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace DomainGate.Infrastructure.Persistence;

public enum DatabaseProviderKind
{
    Sqlite,
    SqlServer,
    PostgreSql
}

public enum SchemaColumnType
{
    Int32,
    Int64,
    Boolean,
    Text,
    DateTimeOffset,
    Guid
}

public sealed record SchemaColumnMigration(
    string Table,
    string Column,
    SchemaColumnType ColumnType,
    bool IsNullable,
    string? DefaultLiteral = null,
    int? MaxLength = null);

/// <summary>
/// Idempotent multi-provider schema upgrader (SQLite, SQL Server, PostgreSQL) with distributed
/// startup locking, actionable DDL permission diagnostics, DBA SQL script generation, and
/// a fail-fast startup DbSet schema guard.
/// </summary>
public static class DatabaseSchemaUpgrader
{
    public const string SqlServerLockResource = "DomainGateSchema";
    public const long PostgreSqlAdvisoryLockKey = 724918364201947123L;

    public static IReadOnlyList<SchemaColumnMigration> ColumnMigrations { get; } =
    [
        // PolicyRules
        new("PolicyRules", "AllowLoginScreenEnrollment", SchemaColumnType.Boolean, false, "0"),
        new("PolicyRules", "TrustedMachineWindowMinutes", SchemaColumnType.Int32, false, "0"),
        new("PolicyRules", "TrustedWindowIncludeLogon", SchemaColumnType.Boolean, false, "0"),
        new("PolicyRules", "RequirePushNumberMatching", SchemaColumnType.Boolean, false, "1"),
        new("PolicyRules", "AllowWebAppAuthenticators", SchemaColumnType.Boolean, false, "0"),
        new("PolicyRules", "AllowPrivilegedWebAppAuthenticators", SchemaColumnType.Boolean, false, "0"),

        // Users
        new("Users", "LoginEnrollmentCodeHash", SchemaColumnType.Text, true),
        new("Users", "LoginEnrollmentCodeExpiresAtUtc", SchemaColumnType.DateTimeOffset, true),
        new("Users", "LoginEnrollmentFailedAttempts", SchemaColumnType.Int32, false, "0"),
        new("Users", "PushPairingCodeHash", SchemaColumnType.Text, true),
        new("Users", "PushPairingCodeExpiresAtUtc", SchemaColumnType.DateTimeOffset, true),
        new("Users", "PushPairingCodeFailedAttempts", SchemaColumnType.Int32, false, "0"),
        new("Users", "PushPairingCodeRequiresEncryption", SchemaColumnType.Boolean, false, "0"),
        new("Users", "TemporaryBypassUntilUtc", SchemaColumnType.DateTimeOffset, true),
        new("Users", "TemporaryBypassRemainingUses", SchemaColumnType.Int32, true),
        new("Users", "TemporaryBypassReason", SchemaColumnType.Text, true),
        new("Users", "TemporaryBypassGrantedBy", SchemaColumnType.Text, true),
        new("Users", "LockoutCount", SchemaColumnType.Int32, false, "0"),

        // PushDevices
        new("PushDevices", "EncryptionPublicKeySpkiPem", SchemaColumnType.Text, true, null, 2048),
        new("PushDevices", "RelayRoutingId", SchemaColumnType.Text, false, "''", 64),
        new("PushDevices", "Platform", SchemaColumnType.Text, false, "'android-native'", 32),
        new("PushDevices", "WebAuthnCredentialId", SchemaColumnType.Text, true, null, 256),
        new("PushDevices", "WebAuthnRpId", SchemaColumnType.Text, true, null, 256),
        new("PushDevices", "WebAuthnOrigin", SchemaColumnType.Text, true, null, 256),
        new("PushDevices", "WebAuthnSignCount", SchemaColumnType.Int64, false, "0"),
        new("PushDevices", "ApprovalStatus", SchemaColumnType.Text, false, "'Approved'", 32),
        new("PushDevices", "ApprovedByAdmin", SchemaColumnType.Text, true, null, 128),
        new("PushDevices", "ApprovedAtUtc", SchemaColumnType.DateTimeOffset, true),
        new("PushDevices", "SigningKeyFingerprint", SchemaColumnType.Text, true, null, 64),

        // PushChallenges
        new("PushChallenges", "DecisionTokenIssued", SchemaColumnType.Boolean, false, "0"),
        new("PushChallenges", "DecisionTokenIssuedAtUtc", SchemaColumnType.DateTimeOffset, true),
        new("PushChallenges", "IsSelfService", SchemaColumnType.Boolean, false, "0"),
        new("PushChallenges", "RequireNumberMatch", SchemaColumnType.Boolean, false, "0"),
        new("PushChallenges", "MatchNumberChoicesCsv", SchemaColumnType.Text, true, null, 32),

        // RegisteredMachines
        new("RegisteredMachines", "ApprovalStatus", SchemaColumnType.Text, false, "'Approved'"),
        new("RegisteredMachines", "HmacKeyVersion", SchemaColumnType.Int32, false, "1"),
        new("RegisteredMachines", "QuarantinedAtUtc", SchemaColumnType.DateTimeOffset, true),
        new("RegisteredMachines", "QuarantineReason", SchemaColumnType.Text, true),
        new("RegisteredMachines", "EnrollmentRequestedFromIp", SchemaColumnType.Text, true),
        new("RegisteredMachines", "EnrollmentPickupTokenHash", SchemaColumnType.Text, true),
        new("RegisteredMachines", "EnrollmentPickupExpiresAtUtc", SchemaColumnType.DateTimeOffset, true),
        new("RegisteredMachines", "PendingApiKeyCiphertext", SchemaColumnType.Text, true),
        new("RegisteredMachines", "PendingApiKeyNonce", SchemaColumnType.Text, true),
        new("RegisteredMachines", "PendingApiKeyTag", SchemaColumnType.Text, true),

        // AdminAccounts
        new("AdminAccounts", "AuthSource", SchemaColumnType.Text, false, "'Local'"),
        new("AdminAccounts", "MustChangePassword", SchemaColumnType.Boolean, false, "0"),
        new("AdminAccounts", "LockoutCount", SchemaColumnType.Int32, false, "0"),
        new("AdminAccounts", "TotpKeyVersion", SchemaColumnType.Int32, false, "1"),

        // SelfServiceSessions (added in v2.1.1 after v2.1.0 initial table creation)
        new("SelfServiceSessions", "PendingStepUpChallengeId", SchemaColumnType.Guid, true)
    ];

    public static DatabaseProviderKind DetectProvider(DomainGateDbContext db) =>
        ParseProvider(db.Database.ProviderName);

    public static DatabaseProviderKind ParseProvider(string? providerName)
    {
        var name = providerName ?? string.Empty;
        if (name.Contains("SqlServer", StringComparison.OrdinalIgnoreCase))
            return DatabaseProviderKind.SqlServer;
        if (name.Contains("Npgsql", StringComparison.OrdinalIgnoreCase) ||
            name.Contains("Postgres", StringComparison.OrdinalIgnoreCase))
            return DatabaseProviderKind.PostgreSql;
        return DatabaseProviderKind.Sqlite;
    }

    /// <summary>
    /// Runs EnsureCreatedAsync and idempotent schema upgrades under a single database-wide exclusive lock
    /// (sp_getapplock on SQL Server; timed pg_try_advisory_lock on PostgreSQL) so simultaneous multi-node
    /// startups against either an empty or legacy database never race on CREATE TABLE or ALTER TABLE.
    /// </summary>
    public static async Task EnsureCreatedAndUpgradeAsync(
        DomainGateDbContext db,
        ILogger logger,
        CancellationToken ct = default)
    {
        var provider = DetectProvider(db);
        if (provider == DatabaseProviderKind.Sqlite)
        {
            await db.Database.EnsureCreatedAsync(ct);
            await db.Database.ExecuteSqlRawAsync("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;", ct);
            await UpgradeSchemaAsync(db, logger, ct);
            return;
        }

        // Create the database itself first if it does not exist yet (CREATE DATABASE is atomic and
        // needs no schema lock; once it exists we open the connection and hold the DB-wide lock across
        // both table creation via EnsureCreatedAsync and column/table upgrades).
        var creator = db.GetService<IRelationalDatabaseCreator>();
        try
        {
            if (!await creator.ExistsAsync(ct))
            {
                try
                {
                    await creator.CreateAsync(ct);
                    logger.LogInformation("Created empty {Provider} database before schema initialization.", provider);
                }
                catch
                {
                    // Another HA node may have created the database concurrently; rethrow if it still does not exist.
                    if (!await creator.ExistsAsync(ct))
                        throw;
                }
            }
        }
        catch (Exception ex) when (IsDdlPermissionException(ex, out string detail))
        {
            string dbName = db.Database.GetDbConnection().Database;
            if (string.IsNullOrWhiteSpace(dbName)) dbName = "DomainGate";
            string msg =
                $"Database '{dbName}' does not exist and the DomainGate service account cannot create it ({provider}: {detail}). " +
                "Create the database first (a DBA can do this; recommended for production) and give the account db_ddladmin plus read/write access " +
                "(or apply the script from --print-schema-upgrade-sql), or grant it dbcreator (SQL Server) / CREATEDB (PostgreSQL).";
            logger.LogCritical(ex, "{Message}", msg);
            throw new InvalidOperationException(msg, ex);
        }

        // Now open the database connection and hold the database-wide lock across BOTH EnsureCreatedAsync and UpgradeSchemaCoreAsync.
        var conn = db.Database.GetDbConnection();
        bool wasClosed = conn.State != ConnectionState.Open;
        if (wasClosed) await conn.OpenAsync(ct);

        bool lockAcquired = false;
        try
        {
            lockAcquired = await AcquireSchemaLockAsync(conn, provider, ct);
            await db.Database.EnsureCreatedAsync(ct);
            await UpgradeSchemaCoreAsync(conn, provider, logger, ct);
        }
        catch (Exception ex) when (IsDdlPermissionException(ex, out string detail))
        {
            ThrowDdlPermissionException(provider, detail, ex, logger);
        }
        finally
        {
            if (lockAcquired)
            {
                await ReleaseSchemaLockAsync(conn, provider, logger);
            }
            if (wasClosed) await conn.CloseAsync();
        }
    }

    public static async Task UpgradeSchemaAsync(
        DomainGateDbContext db,
        ILogger logger,
        CancellationToken ct = default)
    {
        var provider = DetectProvider(db);
        var conn = db.Database.GetDbConnection();
        bool wasClosed = conn.State != ConnectionState.Open;
        if (wasClosed) await conn.OpenAsync(ct);

        bool lockAcquired = false;
        try
        {
            lockAcquired = await AcquireSchemaLockAsync(conn, provider, ct);
            await UpgradeSchemaCoreAsync(conn, provider, logger, ct);
        }
        catch (Exception ex) when (IsDdlPermissionException(ex, out string detail))
        {
            ThrowDdlPermissionException(provider, detail, ex, logger);
        }
        finally
        {
            if (lockAcquired)
            {
                await ReleaseSchemaLockAsync(conn, provider, logger);
            }
            if (wasClosed) await conn.CloseAsync();
        }
    }

    private static async Task UpgradeSchemaCoreAsync(
        DbConnection conn,
        DatabaseProviderKind provider,
        ILogger logger,
        CancellationToken ct)
    {
        // 1. Ensure all tables added since v1.0 / v2.0.2 exist first (so subsequent column checks see them).
        foreach (var stmt in BuildCreateMissingTableStatements(provider))
        {
            using var cmd = conn.CreateCommand();
            cmd.CommandText = stmt;
            await cmd.ExecuteNonQueryAsync(ct);
        }

        // 2. Ensure all columns added across versions exist on every provider.
        foreach (var col in ColumnMigrations)
        {
            if (await ColumnExistsAsync(conn, provider, col.Table, col.Column, ct))
                continue;

            using var alter = conn.CreateCommand();
            alter.CommandText = BuildAddColumnSql(provider, col);
            await alter.ExecuteNonQueryAsync(ct);
            logger.LogInformation(
                "Applied {Provider} schema migration: added {Table}.{Column}.",
                provider, col.Table, col.Column);
        }
    }

    private static void ThrowDdlPermissionException(
        DatabaseProviderKind provider,
        string detail,
        Exception ex,
        ILogger logger)
    {
        string providerArg = provider switch
        {
            DatabaseProviderKind.SqlServer => "sqlserver",
            DatabaseProviderKind.PostgreSql => "postgres",
            _ => "sqlite"
        };
        string message =
            $"Database schema upgrade failed due to insufficient permissions ({provider}: {detail}). " +
            $"The DomainGate service account needs db_ddladmin (SQL Server) or table-owner rights (PostgreSQL) for this upgrade, " +
            $"or run 'DomainGate.Server.exe --print-schema-upgrade-sql {providerArg}' and have a DBA apply the script manually.";
        logger.LogCritical(ex, "{Message}", message);
        throw new InvalidOperationException(message, ex);
    }

    public static bool IsDdlPermissionException(Exception ex, out string detail)
    {
        for (Exception? cur = ex; cur is not null; cur = cur.InnerException)
        {
            if (cur is SqlException sqlEx && sqlEx.Number is 229 or 262 or 297 or 1088)
            {
                detail = $"SQL Server error {sqlEx.Number}: {sqlEx.Message}";
                return true;
            }
            if (cur is PostgresException pgEx && string.Equals(pgEx.SqlState, "42501", StringComparison.Ordinal))
            {
                detail = $"PostgreSQL SQLSTATE 42501: {pgEx.MessageText}";
                return true;
            }
        }

        detail = string.Empty;
        return false;
    }

    private static async Task<bool> AcquireSchemaLockAsync(
        DbConnection conn,
        DatabaseProviderKind provider,
        CancellationToken ct)
    {
        if (provider == DatabaseProviderKind.SqlServer)
        {
            using var cmd = conn.CreateCommand();
            cmd.CommandText =
                $"DECLARE @res int; EXEC @res = sp_getapplock @Resource = N'{SqlServerLockResource}', @LockMode = 'Exclusive', @LockOwner = 'Session', @LockTimeout = 60000; SELECT @res;";
            var obj = await cmd.ExecuteScalarAsync(ct);
            int code = obj is null or DBNull ? -999 : Convert.ToInt32(obj);
            if (code < 0)
            {
                throw new TimeoutException(
                    $"Could not acquire SQL Server schema upgrade applock '{SqlServerLockResource}' within 60s (sp_getapplock returned {code}).");
            }
            return true;
        }

        if (provider == DatabaseProviderKind.PostgreSql)
        {
            var deadline = DateTimeOffset.UtcNow.AddSeconds(60);
            while (true)
            {
                using var cmd = conn.CreateCommand();
                cmd.CommandText = $"SELECT pg_try_advisory_lock({PostgreSqlAdvisoryLockKey});";
                var obj = await cmd.ExecuteScalarAsync(ct);
                if (obj is bool acquired && acquired)
                    return true;

                if (DateTimeOffset.UtcNow >= deadline)
                {
                    throw new TimeoutException(
                        $"Could not acquire PostgreSQL schema upgrade advisory lock ({PostgreSqlAdvisoryLockKey}) within 60s.");
                }
                await Task.Delay(250, ct);
            }
        }

        return false;
    }

    private static async Task ReleaseSchemaLockAsync(
        DbConnection conn,
        DatabaseProviderKind provider,
        ILogger logger)
    {
        try
        {
            if (conn.State != ConnectionState.Open) return;

            if (provider == DatabaseProviderKind.SqlServer)
            {
                using var cmd = conn.CreateCommand();
                cmd.CommandText = $"EXEC sp_releaseapplock @Resource = N'{SqlServerLockResource}', @LockOwner = 'Session';";
                await cmd.ExecuteNonQueryAsync();
            }
            else if (provider == DatabaseProviderKind.PostgreSql)
            {
                using var cmd = conn.CreateCommand();
                cmd.CommandText = $"SELECT pg_advisory_unlock({PostgreSqlAdvisoryLockKey});";
                await cmd.ExecuteNonQueryAsync();
            }
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to explicitly release {Provider} schema upgrade lock (connection close will release it).", provider);
        }
    }

    /// <summary>
    /// Prints a complete, idempotent SQL upgrade script for DBAs running least-privilege service accounts.
    /// </summary>
    public static string GenerateUpgradeScript(DatabaseProviderKind provider)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"-- DomainGate Schema Upgrade Script ({provider})");
        sb.AppendLine("-- IMPORTANT: Back up your DomainGate database before applying this script.");
        sb.AppendLine("-- Safe to re-run (idempotent on SQL Server and PostgreSQL).");
        sb.AppendLine();

        sb.AppendLine("-- 1. Missing tables");
        foreach (var stmt in BuildCreateMissingTableStatements(provider))
        {
            sb.AppendLine(stmt.Trim());
            sb.AppendLine();
        }

        sb.AppendLine("-- 2. Missing columns");
        foreach (var col in ColumnMigrations)
        {
            string addSql = BuildAddColumnSql(provider, col);
            if (provider == DatabaseProviderKind.SqlServer)
            {
                sb.AppendLine(
                    $"IF NOT EXISTS (SELECT 1 FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = 'dbo' AND TABLE_NAME = N'{col.Table}' AND COLUMN_NAME = N'{col.Column}')");
                sb.AppendLine($"    {addSql}");
            }
            else
            {
                sb.AppendLine(addSql);
            }
        }

        return sb.ToString();
    }

    /// <summary>
    /// Startup schema guard: queries Take(1) on every DbSet in DomainGateDbContext.
    /// Fails startup immediately with an actionable error if any table or column is missing or mismatched.
    /// </summary>
    public static async Task VerifyAllDbSetsAsync(
        DomainGateDbContext db,
        ILogger logger,
        CancellationToken ct = default)
    {
        var checks = new (string Name, Func<Task> Probe)[]
        {
            (nameof(db.Users), () => db.Users.AsNoTracking().Take(1).ToListAsync(ct)),
            (nameof(db.TotpEnrollments), () => db.TotpEnrollments.AsNoTracking().Take(1).ToListAsync(ct)),
            (nameof(db.PushDevices), () => db.PushDevices.AsNoTracking().Take(1).ToListAsync(ct)),
            (nameof(db.PushChallenges), () => db.PushChallenges.AsNoTracking().Take(1).ToListAsync(ct)),
            (nameof(db.RecoveryCodes), () => db.RecoveryCodes.AsNoTracking().Take(1).ToListAsync(ct)),
            (nameof(db.RegisteredMachines), () => db.RegisteredMachines.AsNoTracking().Take(1).ToListAsync(ct)),
            (nameof(db.PolicyRules), () => db.PolicyRules.AsNoTracking().Take(1).ToListAsync(ct)),
            (nameof(db.AuditEvents), () => db.AuditEvents.AsNoTracking().Take(1).ToListAsync(ct)),
            (nameof(db.ConsumedDecisionTokens), () => db.ConsumedDecisionTokens.AsNoTracking().Take(1).ToListAsync(ct)),
            (nameof(db.TrustedMachineSessions), () => db.TrustedMachineSessions.AsNoTracking().Take(1).ToListAsync(ct)),
            (nameof(db.AdminAccounts), () => db.AdminAccounts.AsNoTracking().Take(1).ToListAsync(ct)),
            (nameof(db.AdminSessions), () => db.AdminSessions.AsNoTracking().Take(1).ToListAsync(ct)),
            (nameof(db.SelfServiceSessions), () => db.SelfServiceSessions.AsNoTracking().Take(1).ToListAsync(ct)),
            (nameof(db.RateLimitEvents), () => db.RateLimitEvents.AsNoTracking().Take(1).ToListAsync(ct)),
            (nameof(db.RateLimitCounters), () => db.RateLimitCounters.AsNoTracking().Take(1).ToListAsync(ct)),
            (nameof(db.UserMachineLockouts), () => db.UserMachineLockouts.AsNoTracking().Take(1).ToListAsync(ct)),
            (nameof(db.RelayIdentityKeys), () => db.RelayIdentityKeys.AsNoTracking().Take(1).ToListAsync(ct)),
        };

        foreach (var (name, probe) in checks)
        {
            try
            {
                await probe();
            }
            catch (Exception ex)
            {
                var message = $"Database schema is out of date: failed querying DbSet '{name}' ({ex.Message}).";
                logger.LogCritical(ex, "{Message}", message);
                throw new InvalidOperationException(message, ex);
            }
        }
    }

    public static string BuildAddColumnSql(DatabaseProviderKind provider, SchemaColumnMigration col)
    {
        string sqlType = MapColumnType(provider, col.ColumnType, col.MaxLength);
        string nullability = col.IsNullable ? "NULL" : "NOT NULL";
        string defaultClause = BuildDefaultClause(provider, col);

        return provider switch
        {
            DatabaseProviderKind.SqlServer =>
                $"ALTER TABLE [dbo].[{col.Table}] ADD [{col.Column}] {sqlType} {nullability}{defaultClause};",
            DatabaseProviderKind.PostgreSql =>
                $"ALTER TABLE \"{col.Table}\" ADD COLUMN IF NOT EXISTS \"{col.Column}\" {sqlType} {nullability}{defaultClause};",
            _ =>
                $"ALTER TABLE \"{col.Table}\" ADD COLUMN \"{col.Column}\" {sqlType} {nullability}{defaultClause};"
        };
    }

    public static string MapColumnType(DatabaseProviderKind provider, SchemaColumnType type, int? maxLength = null) =>
        (provider, type) switch
        {
            (DatabaseProviderKind.Sqlite, SchemaColumnType.Int32) => "INTEGER",
            (DatabaseProviderKind.Sqlite, SchemaColumnType.Int64) => "INTEGER",
            (DatabaseProviderKind.Sqlite, SchemaColumnType.Boolean) => "INTEGER",
            (DatabaseProviderKind.Sqlite, SchemaColumnType.Text) => "TEXT",
            (DatabaseProviderKind.Sqlite, SchemaColumnType.DateTimeOffset) => "INTEGER",
            (DatabaseProviderKind.Sqlite, SchemaColumnType.Guid) => "TEXT",

            (DatabaseProviderKind.SqlServer, SchemaColumnType.Int32) => "int",
            (DatabaseProviderKind.SqlServer, SchemaColumnType.Int64) => "bigint",
            (DatabaseProviderKind.SqlServer, SchemaColumnType.Boolean) => "bit",
            (DatabaseProviderKind.SqlServer, SchemaColumnType.Text) => maxLength.HasValue ? $"nvarchar({maxLength.Value})" : "nvarchar(max)",
            (DatabaseProviderKind.SqlServer, SchemaColumnType.DateTimeOffset) => "datetimeoffset",
            (DatabaseProviderKind.SqlServer, SchemaColumnType.Guid) => "uniqueidentifier",

            (DatabaseProviderKind.PostgreSql, SchemaColumnType.Int32) => "integer",
            (DatabaseProviderKind.PostgreSql, SchemaColumnType.Int64) => "bigint",
            (DatabaseProviderKind.PostgreSql, SchemaColumnType.Boolean) => "boolean",
            (DatabaseProviderKind.PostgreSql, SchemaColumnType.Text) => maxLength.HasValue ? $"character varying({maxLength.Value})" : "text",
            (DatabaseProviderKind.PostgreSql, SchemaColumnType.DateTimeOffset) => "timestamp with time zone",
            (DatabaseProviderKind.PostgreSql, SchemaColumnType.Guid) => "uuid",

            _ => throw new ArgumentOutOfRangeException(nameof(provider), provider, "Unsupported database provider.")
        };

    private static string BuildDefaultClause(DatabaseProviderKind provider, SchemaColumnMigration col)
    {
        if (string.IsNullOrWhiteSpace(col.DefaultLiteral))
            return string.Empty;

        string literal = col.DefaultLiteral;
        if (provider == DatabaseProviderKind.PostgreSql && col.ColumnType == SchemaColumnType.Boolean)
        {
            literal = literal switch
            {
                "0" => "FALSE",
                "1" => "TRUE",
                _ => literal
            };
        }

        return $" DEFAULT {literal}";
    }

    private static async Task<bool> ColumnExistsAsync(
        DbConnection conn,
        DatabaseProviderKind provider,
        string table,
        string column,
        CancellationToken ct)
    {
        if (provider == DatabaseProviderKind.Sqlite)
        {
            using var pragma = conn.CreateCommand();
            pragma.CommandText = $"PRAGMA table_info(\"{table}\");";
            using var reader = await pragma.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                if (string.Equals(reader.GetString(1), column, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        using var cmd = conn.CreateCommand();
        cmd.CommandText = provider == DatabaseProviderKind.SqlServer
            ? "SELECT 1 FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = 'dbo' AND TABLE_NAME = @table AND COLUMN_NAME = @column;"
            : "SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = @table AND column_name = @column;";

        var pTable = cmd.CreateParameter();
        pTable.ParameterName = "@table";
        pTable.Value = table;
        cmd.Parameters.Add(pTable);

        var pCol = cmd.CreateParameter();
        pCol.ParameterName = "@column";
        pCol.Value = column;
        cmd.Parameters.Add(pCol);

        var result = await cmd.ExecuteScalarAsync(ct);
        return result is not null && result != DBNull.Value;
    }

    public static IReadOnlyList<string> BuildCreateMissingTableStatements(DatabaseProviderKind provider) =>
        provider switch
        {
            DatabaseProviderKind.SqlServer => BuildSqlServerMissingTables(),
            DatabaseProviderKind.PostgreSql => BuildPostgreSqlMissingTables(),
            _ => BuildSqliteMissingTables()
        };

    private static IReadOnlyList<string> BuildSqliteMissingTables() =>
    [
        """
        CREATE TABLE IF NOT EXISTS "ConsumedDecisionTokens" (
            "Nonce" TEXT NOT NULL CONSTRAINT "PK_ConsumedDecisionTokens" PRIMARY KEY,
            "ExpiresAtUtc" INTEGER NOT NULL,
            "ConsumedAtUtc" INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS "IX_ConsumedDecisionTokens_ExpiresAtUtc" ON "ConsumedDecisionTokens" ("ExpiresAtUtc");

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

        CREATE TABLE IF NOT EXISTS "RelayIdentityKeys" (
            "KeyName" TEXT NOT NULL CONSTRAINT "PK_RelayIdentityKeys" PRIMARY KEY,
            "EncryptedPkcs8Base64" TEXT NOT NULL,
            "NonceBase64" TEXT NOT NULL,
            "TagBase64" TEXT NOT NULL,
            "KeyVersion" INTEGER NOT NULL DEFAULT 1,
            "PublicKeySpkiPem" TEXT NOT NULL,
            "CreatedAtUtc" INTEGER NOT NULL
        );
        """
    ];

    private static IReadOnlyList<string> BuildSqlServerMissingTables() =>
    [
        """
        IF OBJECT_ID(N'[dbo].[ConsumedDecisionTokens]', N'U') IS NULL
        BEGIN
            CREATE TABLE [dbo].[ConsumedDecisionTokens] (
                [Nonce] nvarchar(64) NOT NULL,
                [ExpiresAtUtc] datetimeoffset NOT NULL,
                [ConsumedAtUtc] datetimeoffset NOT NULL,
                CONSTRAINT [PK_ConsumedDecisionTokens] PRIMARY KEY ([Nonce])
            );
            CREATE INDEX [IX_ConsumedDecisionTokens_ExpiresAtUtc] ON [dbo].[ConsumedDecisionTokens] ([ExpiresAtUtc]);
        END;
        """,
        """
        IF OBJECT_ID(N'[dbo].[TrustedMachineSessions]', N'U') IS NULL
        BEGIN
            CREATE TABLE [dbo].[TrustedMachineSessions] (
                [Id] uniqueidentifier NOT NULL,
                [UserId] uniqueidentifier NOT NULL,
                [MachineName] nvarchar(128) NOT NULL,
                [TrustedUntilUtc] datetimeoffset NOT NULL,
                [CreatedAtUtc] datetimeoffset NOT NULL,
                [LastUsedAtUtc] datetimeoffset NOT NULL,
                CONSTRAINT [PK_TrustedMachineSessions] PRIMARY KEY ([Id]),
                CONSTRAINT [FK_TrustedMachineSessions_Users_UserId] FOREIGN KEY ([UserId]) REFERENCES [dbo].[Users] ([Id]) ON DELETE CASCADE
            );
            CREATE UNIQUE INDEX [IX_TrustedMachineSessions_UserId_MachineName] ON [dbo].[TrustedMachineSessions] ([UserId], [MachineName]);
            CREATE INDEX [IX_TrustedMachineSessions_TrustedUntilUtc] ON [dbo].[TrustedMachineSessions] ([TrustedUntilUtc]);
        END;
        """,
        """
        IF OBJECT_ID(N'[dbo].[AdminSessions]', N'U') IS NULL
        BEGIN
            CREATE TABLE [dbo].[AdminSessions] (
                [TokenHash] nvarchar(128) NOT NULL,
                [AdminId] uniqueidentifier NOT NULL,
                [Username] nvarchar(128) NOT NULL,
                [Role] nvarchar(32) NOT NULL,
                [MfaVerified] bit NOT NULL,
                [ExpiresAtUtc] datetimeoffset NOT NULL,
                [LastActivityUtc] datetimeoffset NOT NULL,
                CONSTRAINT [PK_AdminSessions] PRIMARY KEY ([TokenHash])
            );
            CREATE INDEX [IX_AdminSessions_AdminId] ON [dbo].[AdminSessions] ([AdminId]);
            CREATE INDEX [IX_AdminSessions_ExpiresAtUtc] ON [dbo].[AdminSessions] ([ExpiresAtUtc]);
        END;
        """,
        """
        IF OBJECT_ID(N'[dbo].[SelfServiceSessions]', N'U') IS NULL
        BEGIN
            CREATE TABLE [dbo].[SelfServiceSessions] (
                [TokenHash] nvarchar(128) NOT NULL,
                [UserId] uniqueidentifier NOT NULL,
                [Domain] nvarchar(64) NOT NULL,
                [SamAccountName] nvarchar(128) NOT NULL,
                [ExpiresAtUtc] datetimeoffset NOT NULL,
                [StepUpPushVerifiedAtUtc] datetimeoffset NULL,
                [PendingStepUpChallengeId] uniqueidentifier NULL,
                CONSTRAINT [PK_SelfServiceSessions] PRIMARY KEY ([TokenHash])
            );
            CREATE INDEX [IX_SelfServiceSessions_UserId] ON [dbo].[SelfServiceSessions] ([UserId]);
            CREATE INDEX [IX_SelfServiceSessions_ExpiresAtUtc] ON [dbo].[SelfServiceSessions] ([ExpiresAtUtc]);
        END;
        """,
        """
        IF OBJECT_ID(N'[dbo].[RateLimitEvents]', N'U') IS NULL
        BEGIN
            CREATE TABLE [dbo].[RateLimitEvents] (
                [Id] uniqueidentifier NOT NULL,
                [BucketKey] nvarchar(256) NOT NULL,
                [TimestampUtc] datetimeoffset NOT NULL,
                [ExpiresAtUtc] datetimeoffset NOT NULL,
                CONSTRAINT [PK_RateLimitEvents] PRIMARY KEY ([Id])
            );
            CREATE INDEX [IX_RateLimitEvents_BucketKey_TimestampUtc] ON [dbo].[RateLimitEvents] ([BucketKey], [TimestampUtc]);
            CREATE INDEX [IX_RateLimitEvents_ExpiresAtUtc] ON [dbo].[RateLimitEvents] ([ExpiresAtUtc]);
        END;
        """,
        """
        IF OBJECT_ID(N'[dbo].[RateLimitCounters]', N'U') IS NULL
        BEGIN
            CREATE TABLE [dbo].[RateLimitCounters] (
                [CounterKey] nvarchar(300) NOT NULL,
                [Count] int NOT NULL DEFAULT 0,
                [ExpiresAtUtc] datetimeoffset NOT NULL,
                CONSTRAINT [PK_RateLimitCounters] PRIMARY KEY ([CounterKey])
            );
            CREATE INDEX [IX_RateLimitCounters_ExpiresAtUtc] ON [dbo].[RateLimitCounters] ([ExpiresAtUtc]);
        END;
        """,
        """
        IF OBJECT_ID(N'[dbo].[UserMachineLockouts]', N'U') IS NULL
        BEGIN
            CREATE TABLE [dbo].[UserMachineLockouts] (
                [Id] uniqueidentifier NOT NULL,
                [UserId] uniqueidentifier NOT NULL,
                [MachineName] nvarchar(128) NOT NULL,
                [LockoutCount] int NOT NULL DEFAULT 0,
                [UpdatedAtUtc] datetimeoffset NOT NULL,
                CONSTRAINT [PK_UserMachineLockouts] PRIMARY KEY ([Id])
            );
            CREATE UNIQUE INDEX [IX_UserMachineLockouts_UserId_MachineName] ON [dbo].[UserMachineLockouts] ([UserId], [MachineName]);
        END;
        """,
        """
        IF OBJECT_ID(N'[dbo].[RelayIdentityKeys]', N'U') IS NULL
        BEGIN
            CREATE TABLE [dbo].[RelayIdentityKeys] (
                [KeyName] nvarchar(64) NOT NULL,
                [EncryptedPkcs8Base64] nvarchar(max) NOT NULL,
                [NonceBase64] nvarchar(64) NOT NULL,
                [TagBase64] nvarchar(64) NOT NULL,
                [KeyVersion] int NOT NULL DEFAULT 1,
                [PublicKeySpkiPem] nvarchar(2048) NOT NULL,
                [CreatedAtUtc] datetimeoffset NOT NULL,
                CONSTRAINT [PK_RelayIdentityKeys] PRIMARY KEY ([KeyName])
            );
        END;
        """
    ];

    private static IReadOnlyList<string> BuildPostgreSqlMissingTables() =>
    [
        """
        CREATE TABLE IF NOT EXISTS "ConsumedDecisionTokens" (
            "Nonce" character varying(64) NOT NULL,
            "ExpiresAtUtc" timestamp with time zone NOT NULL,
            "ConsumedAtUtc" timestamp with time zone NOT NULL,
            CONSTRAINT "PK_ConsumedDecisionTokens" PRIMARY KEY ("Nonce")
        );
        CREATE INDEX IF NOT EXISTS "IX_ConsumedDecisionTokens_ExpiresAtUtc" ON "ConsumedDecisionTokens" ("ExpiresAtUtc");

        CREATE TABLE IF NOT EXISTS "TrustedMachineSessions" (
            "Id" uuid NOT NULL,
            "UserId" uuid NOT NULL,
            "MachineName" character varying(128) NOT NULL,
            "TrustedUntilUtc" timestamp with time zone NOT NULL,
            "CreatedAtUtc" timestamp with time zone NOT NULL,
            "LastUsedAtUtc" timestamp with time zone NOT NULL,
            CONSTRAINT "PK_TrustedMachineSessions" PRIMARY KEY ("Id"),
            CONSTRAINT "FK_TrustedMachineSessions_Users_UserId" FOREIGN KEY ("UserId") REFERENCES "Users" ("Id") ON DELETE CASCADE
        );
        CREATE UNIQUE INDEX IF NOT EXISTS "IX_TrustedMachineSessions_UserId_MachineName" ON "TrustedMachineSessions" ("UserId", "MachineName");
        CREATE INDEX IF NOT EXISTS "IX_TrustedMachineSessions_TrustedUntilUtc" ON "TrustedMachineSessions" ("TrustedUntilUtc");

        CREATE TABLE IF NOT EXISTS "AdminSessions" (
            "TokenHash" character varying(128) NOT NULL,
            "AdminId" uuid NOT NULL,
            "Username" character varying(128) NOT NULL,
            "Role" character varying(32) NOT NULL,
            "MfaVerified" boolean NOT NULL,
            "ExpiresAtUtc" timestamp with time zone NOT NULL,
            "LastActivityUtc" timestamp with time zone NOT NULL,
            CONSTRAINT "PK_AdminSessions" PRIMARY KEY ("TokenHash")
        );
        CREATE INDEX IF NOT EXISTS "IX_AdminSessions_AdminId" ON "AdminSessions" ("AdminId");
        CREATE INDEX IF NOT EXISTS "IX_AdminSessions_ExpiresAtUtc" ON "AdminSessions" ("ExpiresAtUtc");

        CREATE TABLE IF NOT EXISTS "SelfServiceSessions" (
            "TokenHash" character varying(128) NOT NULL,
            "UserId" uuid NOT NULL,
            "Domain" character varying(64) NOT NULL,
            "SamAccountName" character varying(128) NOT NULL,
            "ExpiresAtUtc" timestamp with time zone NOT NULL,
            "StepUpPushVerifiedAtUtc" timestamp with time zone NULL,
            "PendingStepUpChallengeId" uuid NULL,
            CONSTRAINT "PK_SelfServiceSessions" PRIMARY KEY ("TokenHash")
        );
        CREATE INDEX IF NOT EXISTS "IX_SelfServiceSessions_UserId" ON "SelfServiceSessions" ("UserId");
        CREATE INDEX IF NOT EXISTS "IX_SelfServiceSessions_ExpiresAtUtc" ON "SelfServiceSessions" ("ExpiresAtUtc");

        CREATE TABLE IF NOT EXISTS "RateLimitEvents" (
            "Id" uuid NOT NULL,
            "BucketKey" character varying(256) NOT NULL,
            "TimestampUtc" timestamp with time zone NOT NULL,
            "ExpiresAtUtc" timestamp with time zone NOT NULL,
            CONSTRAINT "PK_RateLimitEvents" PRIMARY KEY ("Id")
        );
        CREATE INDEX IF NOT EXISTS "IX_RateLimitEvents_BucketKey_TimestampUtc" ON "RateLimitEvents" ("BucketKey", "TimestampUtc");
        CREATE INDEX IF NOT EXISTS "IX_RateLimitEvents_ExpiresAtUtc" ON "RateLimitEvents" ("ExpiresAtUtc");

        CREATE TABLE IF NOT EXISTS "RateLimitCounters" (
            "CounterKey" character varying(300) NOT NULL,
            "Count" integer NOT NULL DEFAULT 0,
            "ExpiresAtUtc" timestamp with time zone NOT NULL,
            CONSTRAINT "PK_RateLimitCounters" PRIMARY KEY ("CounterKey")
        );
        CREATE INDEX IF NOT EXISTS "IX_RateLimitCounters_ExpiresAtUtc" ON "RateLimitCounters" ("ExpiresAtUtc");

        CREATE TABLE IF NOT EXISTS "UserMachineLockouts" (
            "Id" uuid NOT NULL,
            "UserId" uuid NOT NULL,
            "MachineName" character varying(128) NOT NULL,
            "LockoutCount" integer NOT NULL DEFAULT 0,
            "UpdatedAtUtc" timestamp with time zone NOT NULL,
            CONSTRAINT "PK_UserMachineLockouts" PRIMARY KEY ("Id")
        );
        CREATE UNIQUE INDEX IF NOT EXISTS "IX_UserMachineLockouts_UserId_MachineName" ON "UserMachineLockouts" ("UserId", "MachineName");

        CREATE TABLE IF NOT EXISTS "RelayIdentityKeys" (
            "KeyName" character varying(64) NOT NULL,
            "EncryptedPkcs8Base64" text NOT NULL,
            "NonceBase64" character varying(64) NOT NULL,
            "TagBase64" character varying(64) NOT NULL,
            "KeyVersion" integer NOT NULL DEFAULT 1,
            "PublicKeySpkiPem" character varying(2048) NOT NULL,
            "CreatedAtUtc" timestamp with time zone NOT NULL,
            CONSTRAINT "PK_RelayIdentityKeys" PRIMARY KEY ("KeyName")
        );
        """
    ];
}
