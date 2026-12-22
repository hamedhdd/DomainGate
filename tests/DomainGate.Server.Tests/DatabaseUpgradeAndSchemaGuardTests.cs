using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DomainGate.Core.Crypto;
using DomainGate.Core.Models;
using DomainGate.Infrastructure.Crypto;
using DomainGate.Infrastructure.Persistence;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace DomainGate.Server.Tests;

public sealed class DatabaseUpgradeAndSchemaGuardTests
{
    [Fact]
    public async Task UpgradeFromV202Schema_AppliesAllTablesAndColumns_AndMachineAuthSucceeds()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "DomainGateUpgradeV202_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "legacy-v202.db");
        string masterKeyB64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

        // Provision keys identically to InfrastructureServiceCollectionExtensions so the v2.0.2 machine row authenticates.
        var (vaultKey, _, tokenHashKey) = MasterKeyProvider.LoadOrProvisionAllKeys(Path.Combine(tempDir, "data"), masterKeyB64);
        var protector = new AesGcmSecretProtector(vaultKey);
        var tokenHasher = new HmacTokenHasher(tokenHashKey);

        string apiKeyPrefix = "dgm_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant();
        string fullApiKey = apiKeyPrefix + "." + Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
        string apiKeyHash = tokenHasher.Hash(fullApiKey);
        byte[] hmacKeyBytes = RandomNumberGenerator.GetBytes(32);
        string hmacKeyB64 = Convert.ToBase64String(hmacKeyBytes);
        var encHmac = protector.Encrypt(hmacKeyBytes);

        // 1. Build a database with the exact v2.0.2 schema (no AdminSessions, SelfServiceSessions,
        //    RateLimitEvents, RateLimitCounters, UserMachineLockouts; no HmacKeyVersion, QuarantinedAtUtc,
        //    QuarantineReason, LockoutCount, TotpKeyVersion, IsSelfService).
        await using (var conn = new SqliteConnection($"Data Source={dbPath}"))
        {
            await conn.OpenAsync();
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE "Users" (
                    "Id" TEXT NOT NULL PRIMARY KEY,
                    "Domain" TEXT NOT NULL,
                    "SamAccountName" TEXT NOT NULL,
                    "UserPrincipalName" TEXT NULL,
                    "DisplayName" TEXT NOT NULL,
                    "IsBreakGlass" INTEGER NOT NULL,
                    "IsDisabled" INTEGER NOT NULL,
                    "FailedAttempts" INTEGER NOT NULL,
                    "LockoutUntilUtc" INTEGER NULL,
                    "PreferredCompletionMode" INTEGER NOT NULL,
                    "CreatedAtUtc" INTEGER NOT NULL,
                    "LastAuthenticatedAtUtc" INTEGER NULL,
                    "LoginEnrollmentCodeHash" TEXT NULL,
                    "LoginEnrollmentCodeExpiresAtUtc" INTEGER NULL,
                    "LoginEnrollmentFailedAttempts" INTEGER NOT NULL,
                    "PushPairingCodeHash" TEXT NULL,
                    "PushPairingCodeExpiresAtUtc" INTEGER NULL,
                    "PushPairingCodeFailedAttempts" INTEGER NOT NULL,
                    "TemporaryBypassUntilUtc" INTEGER NULL,
                    "TemporaryBypassRemainingUses" INTEGER NULL,
                    "TemporaryBypassReason" TEXT NULL,
                    "TemporaryBypassGrantedBy" TEXT NULL
                );
                CREATE TABLE "TotpEnrollments" (
                    "Id" TEXT NOT NULL PRIMARY KEY,
                    "UserId" TEXT NOT NULL,
                    "Label" TEXT NOT NULL,
                    "EncryptedSecretBase64" TEXT NOT NULL,
                    "NonceBase64" TEXT NOT NULL,
                    "TagBase64" TEXT NOT NULL,
                    "KeyVersion" INTEGER NOT NULL,
                    "Digits" INTEGER NOT NULL,
                    "PeriodSeconds" INTEGER NOT NULL,
                    "HashAlgorithm" TEXT NOT NULL,
                    "IsConfirmed" INTEGER NOT NULL,
                    "IsActive" INTEGER NOT NULL,
                    "LastUsedTimeStep" INTEGER NOT NULL,
                    "CreatedAtUtc" INTEGER NOT NULL
                );
                CREATE TABLE "PushDevices" (
                    "Id" TEXT NOT NULL PRIMARY KEY,
                    "UserId" TEXT NOT NULL,
                    "DeviceName" TEXT NOT NULL,
                    "PublicKeySpkiPem" TEXT NOT NULL,
                    "DeviceTokenHash" TEXT NOT NULL,
                    "IsActive" INTEGER NOT NULL,
                    "CreatedAtUtc" INTEGER NOT NULL,
                    "LastSeenAtUtc" INTEGER NULL
                );
                CREATE TABLE "PushChallenges" (
                    "Id" TEXT NOT NULL PRIMARY KEY,
                    "UserId" TEXT NOT NULL,
                    "MachineName" TEXT NOT NULL,
                    "ClientIp" TEXT NOT NULL,
                    "Scenario" INTEGER NOT NULL,
                    "MatchNumber" TEXT NOT NULL,
                    "ChallengeNonce" TEXT NOT NULL,
                    "Status" INTEGER NOT NULL,
                    "MatchFailures" INTEGER NOT NULL,
                    "CreatedAtUtc" INTEGER NOT NULL,
                    "ExpiresAtUtc" INTEGER NOT NULL,
                    "ResolvedAtUtc" INTEGER NULL,
                    "ResolvedByDeviceId" TEXT NULL,
                    "DecisionTokenIssued" INTEGER NOT NULL,
                    "DecisionTokenIssuedAtUtc" INTEGER NULL,
                    "CorrelationId" TEXT NOT NULL
                );
                CREATE TABLE "RecoveryCodes" (
                    "Id" TEXT NOT NULL PRIMARY KEY,
                    "UserId" TEXT NOT NULL,
                    "CodeHash" TEXT NOT NULL,
                    "IsUsed" INTEGER NOT NULL,
                    "UsedAtUtc" INTEGER NULL,
                    "CreatedAtUtc" INTEGER NOT NULL
                );
                CREATE TABLE "RegisteredMachines" (
                    "Id" TEXT NOT NULL PRIMARY KEY,
                    "MachineName" TEXT NOT NULL,
                    "Domain" TEXT NOT NULL,
                    "ClientCertThumbprint" TEXT NULL,
                    "ApiKeyPrefix" TEXT NOT NULL,
                    "ApiKeyHash" TEXT NOT NULL,
                    "EncryptedHmacKeyBase64" TEXT NOT NULL,
                    "HmacNonceBase64" TEXT NOT NULL,
                    "HmacTagBase64" TEXT NOT NULL,
                    "IsActive" INTEGER NOT NULL,
                    "ApprovalStatus" TEXT NOT NULL,
                    "EnrollmentRequestedFromIp" TEXT NULL,
                    "EnrollmentPickupTokenHash" TEXT NULL,
                    "EnrollmentPickupExpiresAtUtc" INTEGER NULL,
                    "PendingApiKeyCiphertext" TEXT NULL,
                    "PendingApiKeyNonce" TEXT NULL,
                    "PendingApiKeyTag" TEXT NULL,
                    "AgentVersion" TEXT NOT NULL,
                    "CreatedAtUtc" INTEGER NOT NULL,
                    "LastSeenAtUtc" INTEGER NULL
                );
                CREATE TABLE "PolicyRules" (
                    "Id" TEXT NOT NULL PRIMARY KEY,
                    "Name" TEXT NOT NULL,
                    "Priority" INTEGER NOT NULL,
                    "TargetAdGroup" TEXT NOT NULL,
                    "TargetOuDn" TEXT NULL,
                    "RequireForLogon" INTEGER NOT NULL,
                    "RequireForUnlock" INTEGER NOT NULL,
                    "RequireForRdp" INTEGER NOT NULL,
                    "RequireForUac" INTEGER NOT NULL,
                    "AllowUnenrolledGrace" INTEGER NOT NULL,
                    "AllowLoginScreenEnrollment" INTEGER NOT NULL,
                    "TrustedMachineWindowMinutes" INTEGER NOT NULL,
                    "TrustedWindowIncludeLogon" INTEGER NOT NULL,
                    "BypassBreakGlass" INTEGER NOT NULL,
                    "FailBehavior" INTEGER NOT NULL,
                    "IsEnabled" INTEGER NOT NULL,
                    "UpdatedAtUtc" INTEGER NOT NULL
                );
                CREATE TABLE "AuditEvents" (
                    "Id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
                    "TimestampUtc" INTEGER NOT NULL,
                    "CorrelationId" TEXT NOT NULL,
                    "EventType" TEXT NOT NULL,
                    "Outcome" TEXT NOT NULL,
                    "Domain" TEXT NOT NULL,
                    "Username" TEXT NOT NULL,
                    "MachineName" TEXT NOT NULL,
                    "ClientIp" TEXT NOT NULL,
                    "Scenario" INTEGER NOT NULL,
                    "FactorUsed" TEXT NULL,
                    "Detail" TEXT NOT NULL
                );
                CREATE TABLE "ConsumedDecisionTokens" (
                    "Nonce" TEXT NOT NULL PRIMARY KEY,
                    "ExpiresAtUtc" INTEGER NOT NULL,
                    "ConsumedAtUtc" INTEGER NOT NULL
                );
                CREATE TABLE "TrustedMachineSessions" (
                    "Id" TEXT NOT NULL PRIMARY KEY,
                    "UserId" TEXT NOT NULL,
                    "MachineName" TEXT NOT NULL,
                    "TrustedUntilUtc" INTEGER NOT NULL,
                    "CreatedAtUtc" INTEGER NOT NULL,
                    "LastUsedAtUtc" INTEGER NOT NULL
                );
                CREATE TABLE "AdminAccounts" (
                    "Id" TEXT NOT NULL PRIMARY KEY,
                    "Username" TEXT NOT NULL,
                    "PasswordHash" TEXT NOT NULL,
                    "Role" TEXT NOT NULL,
                    "AuthSource" TEXT NOT NULL,
                    "IsActive" INTEGER NOT NULL,
                    "FailedAttempts" INTEGER NOT NULL,
                    "LockoutUntilUtc" INTEGER NULL,
                    "EncryptedTotpSecretBase64" TEXT NULL,
                    "TotpNonceBase64" TEXT NULL,
                    "TotpTagBase64" TEXT NULL,
                    "IsMfaEnrolled" INTEGER NOT NULL,
                    "TotpLastUsedTimeStep" INTEGER NOT NULL,
                    "CreatedAtUtc" INTEGER NOT NULL,
                    "LastLoginAtUtc" INTEGER NULL
                );
                """;
            await cmd.ExecuteNonQueryAsync();

            long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            await using var insertMachine = conn.CreateCommand();
            insertMachine.CommandText = """
                INSERT INTO "RegisteredMachines"
                ("Id","MachineName","Domain","ApiKeyPrefix","ApiKeyHash","EncryptedHmacKeyBase64","HmacNonceBase64","HmacTagBase64","IsActive","ApprovalStatus","AgentVersion","CreatedAtUtc")
                VALUES ($id,'WS-LEGACY-01','CORP',$prefix,$hash,$enc,$nonce,$tag,1,'Approved','2.0.2',$now);
                """;
            insertMachine.Parameters.AddWithValue("$id", Guid.NewGuid().ToString().ToUpperInvariant());
            insertMachine.Parameters.AddWithValue("$prefix", apiKeyPrefix);
            insertMachine.Parameters.AddWithValue("$hash", apiKeyHash);
            insertMachine.Parameters.AddWithValue("$enc", encHmac.CiphertextBase64);
            insertMachine.Parameters.AddWithValue("$nonce", encHmac.NonceBase64);
            insertMachine.Parameters.AddWithValue("$tag", encHmac.TagBase64);
            insertMachine.Parameters.AddWithValue("$now", nowMs);
            await insertMachine.ExecuteNonQueryAsync();
        }

        // 2. Boot the full server against the legacy v2.0.2 DB — triggers DatabaseInitializer.InitializeAsync,
        //    DatabaseSchemaUpgrader.UpgradeSchemaAsync, and DatabaseSchemaUpgrader.VerifyAllDbSetsAsync.
        try
        {
            await using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
            {
                builder.UseContentRoot(tempDir);
                builder.UseSetting("Database:Provider", "Sqlite");
                builder.UseSetting("Database:ConnectionString", $"Data Source={dbPath}");
                builder.UseSetting("ActiveDirectory:Mode", "Local");
                builder.UseSetting("ActiveDirectory:DefaultDomain", "CORP");
                builder.UseSetting("ActiveDirectory:DnsDomainName", "corp.local");
                builder.UseSetting("DomainGate:MasterKeyBase64", masterKeyB64);
                builder.UseSetting("DomainGate:BootstrapAdminUser", "secadmin");
                builder.UseSetting("DomainGate:BootstrapAdminPassword", "StrongTestAdmin!2026");
            });

            using var client = factory.CreateClient();

            // 3. Exercise live HMAC-signed machine auth from the pre-existing v2.0.2 machine row.
            string path = "/api/v1/auth/policy";
            string bodyText = JsonSerializer.Serialize(new
            {
                domain = "CORP",
                username = "jdoe",
                machineName = "WS-LEGACY-01",
                clientIp = "10.0.0.50",
                scenario = "InteractiveLogon"
            });
            string bodyHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(bodyText))).ToLowerInvariant();
            long ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            string canonical = $"{ts}.POST.{path}.{bodyHash}";
            string sigHex = Convert.ToHexString(HMACSHA256.HashData(hmacKeyBytes, Encoding.UTF8.GetBytes(canonical))).ToLowerInvariant();

            using var req = new HttpRequestMessage(HttpMethod.Post, path);
            req.Content = new StringContent(bodyText, Encoding.UTF8, "application/json");
            req.Headers.Add("X-DomainGate-Machine-Key", fullApiKey);
            req.Headers.Add("X-DomainGate-Timestamp", ts.ToString());
            req.Headers.Add("X-DomainGate-Signature", sigHex);
            req.Headers.Add("X-DomainGate-Request-Nonce", Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant());

            var resp = await client.SendAsync(req);
            string respBody = await resp.Content.ReadAsStringAsync();
            Assert.True(resp.StatusCode == HttpStatusCode.OK, $"Expected 200 OK, got {(int)resp.StatusCode} {resp.StatusCode}: {respBody}");
            Assert.True(resp.Headers.Contains("X-DomainGate-Response-Signature"));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task VerifyAllDbSetsAsync_ThrowsActionableError_WhenRequiredColumnIsMissing()
    {
        await using var conn = new SqliteConnection("Data Source=:memory:");
        await conn.OpenAsync();

        var options = new DbContextOptionsBuilder<DomainGateDbContext>()
            .UseSqlite(conn)
            .Options;

        await using var db = new DomainGateDbContext(options);
        await db.Database.EnsureCreatedAsync();

        // Simulate an un-migrated schema by dropping HmacKeyVersion from RegisteredMachines.
        await db.Database.ExecuteSqlRawAsync("ALTER TABLE \"RegisteredMachines\" DROP COLUMN \"HmacKeyVersion\";");

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DatabaseSchemaUpgrader.VerifyAllDbSetsAsync(db, NullLogger.Instance));

        Assert.Contains("Database schema is out of date", ex.Message);
        Assert.Contains("RegisteredMachines", ex.Message);
    }

    [Theory]
    [InlineData(DatabaseProviderKind.SqlServer)]
    [InlineData(DatabaseProviderKind.PostgreSql)]
    [InlineData(DatabaseProviderKind.Sqlite)]
    public void MultiProviderDdl_CoversAllAddedTablesAndColumns_WithValidProviderSyntax(DatabaseProviderKind provider)
    {
        var optsBuilder = new DbContextOptionsBuilder<DomainGateDbContext>();
        switch (provider)
        {
            case DatabaseProviderKind.SqlServer:
                optsBuilder.UseSqlServer("Server=.;Database=DomainGateDesignTime;Trusted_Connection=True;");
                break;
            case DatabaseProviderKind.PostgreSql:
                optsBuilder.UseNpgsql("Host=localhost;Database=DomainGateDesignTime;Username=postgres;");
                break;
            default:
                optsBuilder.UseSqlite("Data Source=:memory:");
                break;
        }

        using var db = new DomainGateDbContext(optsBuilder.Options);
        var model = db.Model;

        // 1. Every column migration must match a real property on the EF Core entity and produce valid provider SQL.
        foreach (var col in DatabaseSchemaUpgrader.ColumnMigrations)
        {
            var entity = model.GetEntityTypes().FirstOrDefault(e =>
                string.Equals(e.GetTableName(), col.Table, StringComparison.OrdinalIgnoreCase));
            Assert.NotNull(entity);
            Assert.Contains(entity!.GetProperties(), p =>
                string.Equals(p.GetColumnName(), col.Column, StringComparison.OrdinalIgnoreCase));

            string sql = DatabaseSchemaUpgrader.BuildAddColumnSql(provider, col);
            if (provider == DatabaseProviderKind.SqlServer)
            {
                Assert.StartsWith($"ALTER TABLE [dbo].[{col.Table}] ADD [{col.Column}]", sql);
                Assert.DoesNotContain("ADD COLUMN", sql);
            }
            else if (provider == DatabaseProviderKind.PostgreSql)
            {
                Assert.StartsWith($"ALTER TABLE \"{col.Table}\" ADD COLUMN IF NOT EXISTS \"{col.Column}\"", sql);
                if (col.ColumnType == SchemaColumnType.Boolean && col.DefaultLiteral is not null)
                {
                    Assert.DoesNotContain("DEFAULT 0", sql);
                    Assert.Contains("DEFAULT FALSE", sql);
                }
            }
            else
            {
                Assert.StartsWith($"ALTER TABLE \"{col.Table}\" ADD COLUMN \"{col.Column}\"", sql);
            }
        }

        // 2. Every table added since v1.0 must have idempotent CREATE TABLE DDL containing every EF Core model column.
        string allTableDdl = string.Join("\n", DatabaseSchemaUpgrader.BuildCreateMissingTableStatements(provider));
        string[] addedTables =
        [
            "ConsumedDecisionTokens",
            "TrustedMachineSessions",
            "AdminSessions",
            "SelfServiceSessions",
            "RateLimitEvents",
            "RateLimitCounters",
            "UserMachineLockouts"
        ];

        foreach (string table in addedTables)
        {
            if (provider == DatabaseProviderKind.SqlServer)
            {
                Assert.Contains($"IF OBJECT_ID(N'[dbo].[{table}]', N'U') IS NULL", allTableDdl);
            }
            else
            {
                Assert.Contains($"CREATE TABLE IF NOT EXISTS \"{table}\"", allTableDdl);
            }

            var entity = model.GetEntityTypes().First(e =>
                string.Equals(e.GetTableName(), table, StringComparison.OrdinalIgnoreCase));
            foreach (var prop in entity.GetProperties())
            {
                string colName = prop.GetColumnName();
                string token = provider == DatabaseProviderKind.SqlServer ? $"[{colName}]" : $"\"{colName}\"";
                Assert.Contains(token, allTableDdl);
            }
        }
    }
}
