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
using Microsoft.Data.SqlClient;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Xunit;

namespace DomainGate.Server.Tests;

[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
internal sealed class EnvVarFactAttribute : FactAttribute
{
    public EnvVarFactAttribute(string envVarName, string providerLabel)
    {
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(envVarName)))
        {
            Skip = $"Skipped: set {envVarName} to run against a real {providerLabel} instance.";
        }
    }
}

public sealed class DatabaseUpgradeAndSchemaGuardTests
{
    [Fact]
    public async Task UpgradeFromV202Schema_AppliesAllTablesAndColumns_AndMachineAuthSucceeds()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "DomainGateUpgradeV202_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "legacy-v202.db");
        string masterKeyB64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

        var (apiKeyPrefix, fullApiKey, apiKeyHash, hmacKeyBytes, encHmac) = CreateMachineCredentials(tempDir, masterKeyB64);

        // 1. Build a SQLite database with the exact v2.0.2 schema.
        await using (var conn = new SqliteConnection($"Data Source={dbPath}"))
        {
            await conn.OpenAsync();
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = V202SqliteSchema;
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

        // 2. Boot the full server against the legacy v2.0.2 DB and exercise live HMAC machine auth.
        try
        {
            await BootServerAndAssertMachineAuthAsync(
                tempDir, "Sqlite", $"Data Source={dbPath}", masterKeyB64, fullApiKey, hmacKeyBytes);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [EnvVarFact("DOMAINGATE_TEST_SQLSERVER_CONNSTR", "SQL Server")]
    public async Task UpgradeFromV202Schema_RealSqlServer_AppliesAllTablesAndColumns_AndMachineAuthSucceeds()
    {
        string adminConnStr = Environment.GetEnvironmentVariable("DOMAINGATE_TEST_SQLSERVER_CONNSTR")!;

        string dbName = "DomainGateV202_" + Guid.NewGuid().ToString("N")[..10];
        string tempDir = Path.Combine(Path.GetTempPath(), dbName);
        Directory.CreateDirectory(tempDir);
        string masterKeyB64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var (apiKeyPrefix, fullApiKey, apiKeyHash, hmacKeyBytes, encHmac) = CreateMachineCredentials(tempDir, masterKeyB64);

        var csb = new SqlConnectionStringBuilder(adminConnStr);
        await using (var masterConn = new SqlConnection(csb.ConnectionString))
        {
            await masterConn.OpenAsync();
            await using var createDb = masterConn.CreateCommand();
            createDb.CommandText = $"CREATE DATABASE [{dbName}];";
            await createDb.ExecuteNonQueryAsync();
        }

        csb.InitialCatalog = dbName;
        string testConnStr = csb.ConnectionString;

        try
        {
            // 1. Create exact v2.0.2 SQL Server schema and seed a v2.0.2 machine row.
            await using (var conn = new SqlConnection(testConnStr))
            {
                await conn.OpenAsync();
                await using var ddl = conn.CreateCommand();
                ddl.CommandText = V202SqlServerSchema;
                await ddl.ExecuteNonQueryAsync();

                await using var ins = conn.CreateCommand();
                ins.CommandText = """
                    INSERT INTO [dbo].[RegisteredMachines]
                    ([Id],[MachineName],[Domain],[ApiKeyPrefix],[ApiKeyHash],[EncryptedHmacKeyBase64],[HmacNonceBase64],[HmacTagBase64],[IsActive],[ApprovalStatus],[AgentVersion],[CreatedAtUtc])
                    VALUES (@id,N'WS-LEGACY-01',N'CORP',@prefix,@hash,@enc,@nonce,@tag,1,N'Approved',N'2.0.2',@now);
                    """;
                ins.Parameters.AddWithValue("@id", Guid.NewGuid());
                ins.Parameters.AddWithValue("@prefix", apiKeyPrefix);
                ins.Parameters.AddWithValue("@hash", apiKeyHash);
                ins.Parameters.AddWithValue("@enc", encHmac.CiphertextBase64);
                ins.Parameters.AddWithValue("@nonce", encHmac.NonceBase64);
                ins.Parameters.AddWithValue("@tag", encHmac.TagBase64);
                ins.Parameters.AddWithValue("@now", DateTimeOffset.UtcNow);
                await ins.ExecuteNonQueryAsync();
            }

            // 2. Prove two nodes upgrading concurrently serialize cleanly via sp_getapplock without racing.
            var opts = new DbContextOptionsBuilder<DomainGateDbContext>().UseSqlServer(testConnStr).Options;
            await Task.WhenAll(
                Task.Run(async () =>
                {
                    await using var db1 = new DomainGateDbContext(opts);
                    await DatabaseSchemaUpgrader.UpgradeSchemaAsync(db1, NullLogger.Instance);
                }),
                Task.Run(async () =>
                {
                    await using var db2 = new DomainGateDbContext(opts);
                    await DatabaseSchemaUpgrader.UpgradeSchemaAsync(db2, NullLogger.Instance);
                }));

            // 3. Prove the printed DBA upgrade script is also idempotent on real SQL Server.
            await using (var conn = new SqlConnection(testConnStr))
            {
                await conn.OpenAsync();
                await using var scriptCmd = conn.CreateCommand();
                scriptCmd.CommandText = DatabaseSchemaUpgrader.GenerateUpgradeScript(DatabaseProviderKind.SqlServer);
                await scriptCmd.ExecuteNonQueryAsync();
            }

            // 4. Boot full server (InitializeAsync + VerifyAllDbSetsAsync) and exercise live HMAC machine auth.
            await BootServerAndAssertMachineAuthAsync(
                tempDir, "SqlServer", testConnStr, masterKeyB64, fullApiKey, hmacKeyBytes);
        }
        finally
        {
            SqlConnection.ClearAllPools();
            try
            {
                var dropCsb = new SqlConnectionStringBuilder(adminConnStr);
                await using var masterConn = new SqlConnection(dropCsb.ConnectionString);
                await masterConn.OpenAsync();
                await using var drop = masterConn.CreateCommand();
                drop.CommandText = $"ALTER DATABASE [{dbName}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [{dbName}];";
                await drop.ExecuteNonQueryAsync();
            }
            catch { }
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [EnvVarFact("DOMAINGATE_TEST_POSTGRES_CONNSTR", "PostgreSQL")]
    public async Task UpgradeFromV202Schema_RealPostgreSql_AppliesAllTablesAndColumns_AndMachineAuthSucceeds()
    {
        string adminConnStr = Environment.GetEnvironmentVariable("DOMAINGATE_TEST_POSTGRES_CONNSTR")!;

        string dbName = "domaingate_v202_" + Guid.NewGuid().ToString("N")[..10];
        string tempDir = Path.Combine(Path.GetTempPath(), dbName);
        Directory.CreateDirectory(tempDir);
        string masterKeyB64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var (apiKeyPrefix, fullApiKey, apiKeyHash, hmacKeyBytes, encHmac) = CreateMachineCredentials(tempDir, masterKeyB64);

        var csb = new NpgsqlConnectionStringBuilder(adminConnStr);
        await using (var adminConn = new NpgsqlConnection(csb.ConnectionString))
        {
            await adminConn.OpenAsync();
            await using var createDb = adminConn.CreateCommand();
            createDb.CommandText = $"CREATE DATABASE \"{dbName}\";";
            await createDb.ExecuteNonQueryAsync();
        }

        csb.Database = dbName;
        string testConnStr = csb.ConnectionString;

        try
        {
            // 1. Create exact v2.0.2 PostgreSQL schema and seed a v2.0.2 machine row.
            await using (var conn = new NpgsqlConnection(testConnStr))
            {
                await conn.OpenAsync();
                await using var ddl = conn.CreateCommand();
                ddl.CommandText = V202PostgreSqlSchema;
                await ddl.ExecuteNonQueryAsync();

                await using var ins = conn.CreateCommand();
                ins.CommandText = """
                    INSERT INTO "RegisteredMachines"
                    ("Id","MachineName","Domain","ApiKeyPrefix","ApiKeyHash","EncryptedHmacKeyBase64","HmacNonceBase64","HmacTagBase64","IsActive","ApprovalStatus","AgentVersion","CreatedAtUtc")
                    VALUES (@id,'WS-LEGACY-01','CORP',@prefix,@hash,@enc,@nonce,@tag,TRUE,'Approved','2.0.2',@now);
                    """;
                ins.Parameters.AddWithValue("@id", Guid.NewGuid());
                ins.Parameters.AddWithValue("@prefix", apiKeyPrefix);
                ins.Parameters.AddWithValue("@hash", apiKeyHash);
                ins.Parameters.AddWithValue("@enc", encHmac.CiphertextBase64);
                ins.Parameters.AddWithValue("@nonce", encHmac.NonceBase64);
                ins.Parameters.AddWithValue("@tag", encHmac.TagBase64);
                ins.Parameters.AddWithValue("@now", DateTimeOffset.UtcNow);
                await ins.ExecuteNonQueryAsync();
            }

            // 2. Prove two nodes upgrading concurrently serialize cleanly via pg_advisory_lock without racing.
            var opts = new DbContextOptionsBuilder<DomainGateDbContext>().UseNpgsql(testConnStr).Options;
            await Task.WhenAll(
                Task.Run(async () =>
                {
                    await using var db1 = new DomainGateDbContext(opts);
                    await DatabaseSchemaUpgrader.UpgradeSchemaAsync(db1, NullLogger.Instance);
                }),
                Task.Run(async () =>
                {
                    await using var db2 = new DomainGateDbContext(opts);
                    await DatabaseSchemaUpgrader.UpgradeSchemaAsync(db2, NullLogger.Instance);
                }));

            // 3. Prove the printed DBA upgrade script is also idempotent on real PostgreSQL.
            await using (var conn = new NpgsqlConnection(testConnStr))
            {
                await conn.OpenAsync();
                await using var scriptCmd = conn.CreateCommand();
                scriptCmd.CommandText = DatabaseSchemaUpgrader.GenerateUpgradeScript(DatabaseProviderKind.PostgreSql);
                await scriptCmd.ExecuteNonQueryAsync();
            }

            // 4. Boot full server (InitializeAsync + VerifyAllDbSetsAsync) and exercise live HMAC machine auth.
            await BootServerAndAssertMachineAuthAsync(
                tempDir, "PostgreSQL", testConnStr, masterKeyB64, fullApiKey, hmacKeyBytes);
        }
        finally
        {
            NpgsqlConnection.ClearAllPools();
            try
            {
                var dropCsb = new NpgsqlConnectionStringBuilder(adminConnStr);
                await using var adminConn = new NpgsqlConnection(dropCsb.ConnectionString);
                await adminConn.OpenAsync();
                await using var drop = adminConn.CreateCommand();
                drop.CommandText = $"DROP DATABASE IF EXISTS \"{dbName}\" WITH (FORCE);";
                await drop.ExecuteNonQueryAsync();
            }
            catch { }
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [EnvVarFact("DOMAINGATE_TEST_SQLSERVER_CONNSTR", "SQL Server")]
    public async Task FreshInstall_RealSqlServer_MissingDatabase_CreatesDatabaseAndBootsCleanly()
    {
        string adminConnStr = Environment.GetEnvironmentVariable("DOMAINGATE_TEST_SQLSERVER_CONNSTR")!;
        string dbName = "DomainGateFresh_" + Guid.NewGuid().ToString("N")[..10];
        string tempDir = Path.Combine(Path.GetTempPath(), dbName);
        Directory.CreateDirectory(tempDir);
        string masterKeyB64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

        var csb = new SqlConnectionStringBuilder(adminConnStr) { InitialCatalog = dbName };
        string testConnStr = csb.ConnectionString;

        try
        {
            // Point the server at a database name that does NOT exist yet — EnsureCreatedAndUpgradeAsync must create it.
            await using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
            {
                builder.UseContentRoot(tempDir);
                builder.UseSetting("Database:Provider", "SqlServer");
                builder.UseSetting("Database:ConnectionString", testConnStr);
                builder.UseSetting("ActiveDirectory:Mode", "Local");
                builder.UseSetting("ActiveDirectory:DefaultDomain", "CORP");
                builder.UseSetting("ActiveDirectory:DnsDomainName", "corp.local");
                builder.UseSetting("DomainGate:MasterKeyBase64", masterKeyB64);
                builder.UseSetting("DomainGate:BootstrapAdminUser", "secadmin");
                builder.UseSetting("DomainGate:BootstrapAdminPassword", "StrongTestAdmin!2026");
            });

            using var client = factory.CreateClient();
            var health = await client.GetAsync("/api/v1/health");
            Assert.Equal(HttpStatusCode.OK, health.StatusCode);
        }
        finally
        {
            SqlConnection.ClearAllPools();
            try
            {
                var dropCsb = new SqlConnectionStringBuilder(adminConnStr);
                await using var masterConn = new SqlConnection(dropCsb.ConnectionString);
                await masterConn.OpenAsync();
                await using var drop = masterConn.CreateCommand();
                drop.CommandText = $"IF DB_ID(N'{dbName}') IS NOT NULL BEGIN ALTER DATABASE [{dbName}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [{dbName}]; END;";
                await drop.ExecuteNonQueryAsync();
            }
            catch { }
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [EnvVarFact("DOMAINGATE_TEST_POSTGRES_CONNSTR", "PostgreSQL")]
    public async Task FreshInstall_RealPostgreSql_MissingDatabase_CreatesDatabaseAndBootsCleanly()
    {
        string adminConnStr = Environment.GetEnvironmentVariable("DOMAINGATE_TEST_POSTGRES_CONNSTR")!;
        string dbName = "domaingate_fresh_" + Guid.NewGuid().ToString("N")[..10];
        string tempDir = Path.Combine(Path.GetTempPath(), dbName);
        Directory.CreateDirectory(tempDir);
        string masterKeyB64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

        var csb = new NpgsqlConnectionStringBuilder(adminConnStr) { Database = dbName };
        string testConnStr = csb.ConnectionString;

        try
        {
            // Point the server at a database name that does NOT exist yet — EnsureCreatedAndUpgradeAsync must create it.
            await using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
            {
                builder.UseContentRoot(tempDir);
                builder.UseSetting("Database:Provider", "PostgreSQL");
                builder.UseSetting("Database:ConnectionString", testConnStr);
                builder.UseSetting("ActiveDirectory:Mode", "Local");
                builder.UseSetting("ActiveDirectory:DefaultDomain", "CORP");
                builder.UseSetting("ActiveDirectory:DnsDomainName", "corp.local");
                builder.UseSetting("DomainGate:MasterKeyBase64", masterKeyB64);
                builder.UseSetting("DomainGate:BootstrapAdminUser", "secadmin");
                builder.UseSetting("DomainGate:BootstrapAdminPassword", "StrongTestAdmin!2026");
            });

            using var client = factory.CreateClient();
            var health = await client.GetAsync("/api/v1/health");
            Assert.Equal(HttpStatusCode.OK, health.StatusCode);
        }
        finally
        {
            NpgsqlConnection.ClearAllPools();
            try
            {
                var dropCsb = new NpgsqlConnectionStringBuilder(adminConnStr);
                await using var adminConn = new NpgsqlConnection(dropCsb.ConnectionString);
                await adminConn.OpenAsync();
                await using var drop = adminConn.CreateCommand();
                drop.CommandText = $"DROP DATABASE IF EXISTS \"{dbName}\" WITH (FORCE);";
                await drop.ExecuteNonQueryAsync();
            }
            catch { }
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
                    Assert.DoesNotContain("DEFAULT 1", sql);
                    string expectedPgBool = col.DefaultLiteral == "1" ? "DEFAULT TRUE" : "DEFAULT FALSE";
                    Assert.Contains(expectedPgBool, sql);
                }
            }
            else
            {
                Assert.StartsWith($"ALTER TABLE \"{col.Table}\" ADD COLUMN \"{col.Column}\"", sql);
            }
        }

        string script = DatabaseSchemaUpgrader.GenerateUpgradeScript(provider);
        Assert.Contains("Back up your DomainGate database", script);

        string[] addedTables =
        [
            "ConsumedDecisionTokens",
            "TrustedMachineSessions",
            "AdminSessions",
            "SelfServiceSessions",
            "RateLimitEvents",
            "RateLimitCounters",
            "UserMachineLockouts",
            "RelayIdentityKeys"
        ];

        foreach (string table in addedTables)
        {
            if (provider == DatabaseProviderKind.SqlServer)
            {
                Assert.Contains($"IF OBJECT_ID(N'[dbo].[{table}]', N'U') IS NULL", script);
            }
            else
            {
                Assert.Contains($"CREATE TABLE IF NOT EXISTS \"{table}\"", script);
            }

            var entity = model.GetEntityTypes().First(e =>
                string.Equals(e.GetTableName(), table, StringComparison.OrdinalIgnoreCase));
            foreach (var prop in entity.GetProperties())
            {
                string colName = prop.GetColumnName();
                string token = provider == DatabaseProviderKind.SqlServer ? $"[{colName}]" : $"\"{colName}\"";
                Assert.Contains(token, script);
            }
        }
    }

    private static (string Prefix, string FullApiKey, string ApiKeyHash, byte[] HmacKeyBytes, EncryptedPayload EncHmac)
        CreateMachineCredentials(string tempDir, string masterKeyB64)
    {
        var (vaultKey, _, tokenHashKey) = MasterKeyProvider.LoadOrProvisionAllKeys(Path.Combine(tempDir, "data"), masterKeyB64);
        var protector = new AesGcmSecretProtector(vaultKey);
        var tokenHasher = new HmacTokenHasher(tokenHashKey);

        string apiKeyPrefix = "dgm_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant();
        string fullApiKey = apiKeyPrefix + "." + Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
        string apiKeyHash = tokenHasher.Hash(fullApiKey);
        byte[] hmacKeyBytes = RandomNumberGenerator.GetBytes(32);
        var encHmac = protector.Encrypt(hmacKeyBytes);
        return (apiKeyPrefix, fullApiKey, apiKeyHash, hmacKeyBytes, encHmac);
    }

    private static async Task BootServerAndAssertMachineAuthAsync(
        string tempDir,
        string providerName,
        string connectionString,
        string masterKeyB64,
        string fullApiKey,
        byte[] hmacKeyBytes)
    {
        await using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseContentRoot(tempDir);
            builder.UseSetting("Database:Provider", providerName);
            builder.UseSetting("Database:ConnectionString", connectionString);
            builder.UseSetting("ActiveDirectory:Mode", "Local");
            builder.UseSetting("ActiveDirectory:DefaultDomain", "CORP");
            builder.UseSetting("ActiveDirectory:DnsDomainName", "corp.local");
            builder.UseSetting("DomainGate:MasterKeyBase64", masterKeyB64);
            builder.UseSetting("DomainGate:BootstrapAdminUser", "secadmin");
            builder.UseSetting("DomainGate:BootstrapAdminPassword", "StrongTestAdmin!2026");
        });

        using var client = factory.CreateClient();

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

    private const string V202SqliteSchema = """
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

    private const string V202SqlServerSchema = """
        CREATE TABLE [dbo].[Users] (
            [Id] uniqueidentifier NOT NULL PRIMARY KEY,
            [Domain] nvarchar(64) NOT NULL,
            [SamAccountName] nvarchar(128) NOT NULL,
            [UserPrincipalName] nvarchar(256) NULL,
            [DisplayName] nvarchar(256) NOT NULL,
            [IsBreakGlass] bit NOT NULL,
            [IsDisabled] bit NOT NULL,
            [FailedAttempts] int NOT NULL,
            [LockoutUntilUtc] datetimeoffset NULL,
            [PreferredCompletionMode] int NOT NULL,
            [CreatedAtUtc] datetimeoffset NOT NULL,
            [LastAuthenticatedAtUtc] datetimeoffset NULL,
            [LoginEnrollmentCodeHash] nvarchar(max) NULL,
            [LoginEnrollmentCodeExpiresAtUtc] datetimeoffset NULL,
            [LoginEnrollmentFailedAttempts] int NOT NULL,
            [PushPairingCodeHash] nvarchar(max) NULL,
            [PushPairingCodeExpiresAtUtc] datetimeoffset NULL,
            [PushPairingCodeFailedAttempts] int NOT NULL,
            [TemporaryBypassUntilUtc] datetimeoffset NULL,
            [TemporaryBypassRemainingUses] int NULL,
            [TemporaryBypassReason] nvarchar(max) NULL,
            [TemporaryBypassGrantedBy] nvarchar(max) NULL
        );
        CREATE TABLE [dbo].[TotpEnrollments] (
            [Id] uniqueidentifier NOT NULL PRIMARY KEY,
            [UserId] uniqueidentifier NOT NULL,
            [Label] nvarchar(128) NOT NULL,
            [EncryptedSecretBase64] nvarchar(max) NOT NULL,
            [NonceBase64] nvarchar(max) NOT NULL,
            [TagBase64] nvarchar(max) NOT NULL,
            [KeyVersion] int NOT NULL,
            [Digits] int NOT NULL,
            [PeriodSeconds] int NOT NULL,
            [HashAlgorithm] nvarchar(16) NOT NULL,
            [IsConfirmed] bit NOT NULL,
            [IsActive] bit NOT NULL,
            [LastUsedTimeStep] bigint NOT NULL,
            [CreatedAtUtc] datetimeoffset NOT NULL
        );
        CREATE TABLE [dbo].[PushDevices] (
            [Id] uniqueidentifier NOT NULL PRIMARY KEY,
            [UserId] uniqueidentifier NOT NULL,
            [DeviceName] nvarchar(128) NOT NULL,
            [PublicKeySpkiPem] nvarchar(2048) NOT NULL,
            [DeviceTokenHash] nvarchar(max) NOT NULL,
            [IsActive] bit NOT NULL,
            [CreatedAtUtc] datetimeoffset NOT NULL,
            [LastSeenAtUtc] datetimeoffset NULL
        );
        CREATE TABLE [dbo].[PushChallenges] (
            [Id] uniqueidentifier NOT NULL PRIMARY KEY,
            [UserId] uniqueidentifier NOT NULL,
            [MachineName] nvarchar(128) NOT NULL,
            [ClientIp] nvarchar(64) NOT NULL,
            [Scenario] int NOT NULL,
            [MatchNumber] nvarchar(8) NOT NULL,
            [ChallengeNonce] nvarchar(128) NOT NULL,
            [Status] int NOT NULL,
            [MatchFailures] int NOT NULL,
            [CreatedAtUtc] datetimeoffset NOT NULL,
            [ExpiresAtUtc] datetimeoffset NOT NULL,
            [ResolvedAtUtc] datetimeoffset NULL,
            [ResolvedByDeviceId] uniqueidentifier NULL,
            [DecisionTokenIssued] bit NOT NULL,
            [DecisionTokenIssuedAtUtc] datetimeoffset NULL,
            [CorrelationId] nvarchar(64) NOT NULL
        );
        CREATE TABLE [dbo].[RecoveryCodes] (
            [Id] uniqueidentifier NOT NULL PRIMARY KEY,
            [UserId] uniqueidentifier NOT NULL,
            [CodeHash] nvarchar(512) NOT NULL,
            [IsUsed] bit NOT NULL,
            [UsedAtUtc] datetimeoffset NULL,
            [CreatedAtUtc] datetimeoffset NOT NULL
        );
        CREATE TABLE [dbo].[RegisteredMachines] (
            [Id] uniqueidentifier NOT NULL PRIMARY KEY,
            [MachineName] nvarchar(128) NOT NULL,
            [Domain] nvarchar(64) NOT NULL,
            [ClientCertThumbprint] nvarchar(128) NULL,
            [ApiKeyPrefix] nvarchar(24) NOT NULL,
            [ApiKeyHash] nvarchar(max) NOT NULL,
            [EncryptedHmacKeyBase64] nvarchar(max) NOT NULL,
            [HmacNonceBase64] nvarchar(max) NOT NULL,
            [HmacTagBase64] nvarchar(max) NOT NULL,
            [IsActive] bit NOT NULL,
            [ApprovalStatus] nvarchar(max) NOT NULL,
            [EnrollmentRequestedFromIp] nvarchar(max) NULL,
            [EnrollmentPickupTokenHash] nvarchar(max) NULL,
            [EnrollmentPickupExpiresAtUtc] datetimeoffset NULL,
            [PendingApiKeyCiphertext] nvarchar(max) NULL,
            [PendingApiKeyNonce] nvarchar(max) NULL,
            [PendingApiKeyTag] nvarchar(max) NULL,
            [AgentVersion] nvarchar(max) NOT NULL,
            [CreatedAtUtc] datetimeoffset NOT NULL,
            [LastSeenAtUtc] datetimeoffset NULL
        );
        CREATE TABLE [dbo].[PolicyRules] (
            [Id] uniqueidentifier NOT NULL PRIMARY KEY,
            [Name] nvarchar(128) NOT NULL,
            [Priority] int NOT NULL,
            [TargetAdGroup] nvarchar(256) NOT NULL,
            [TargetOuDn] nvarchar(512) NULL,
            [RequireForLogon] bit NOT NULL,
            [RequireForUnlock] bit NOT NULL,
            [RequireForRdp] bit NOT NULL,
            [RequireForUac] bit NOT NULL,
            [AllowUnenrolledGrace] bit NOT NULL,
            [AllowLoginScreenEnrollment] bit NOT NULL,
            [TrustedMachineWindowMinutes] int NOT NULL,
            [TrustedWindowIncludeLogon] bit NOT NULL,
            [BypassBreakGlass] bit NOT NULL,
            [FailBehavior] int NOT NULL,
            [IsEnabled] bit NOT NULL,
            [UpdatedAtUtc] datetimeoffset NOT NULL
        );
        CREATE TABLE [dbo].[AuditEvents] (
            [Id] bigint IDENTITY(1,1) NOT NULL PRIMARY KEY,
            [TimestampUtc] datetimeoffset NOT NULL,
            [CorrelationId] nvarchar(64) NOT NULL,
            [EventType] nvarchar(64) NOT NULL,
            [Outcome] nvarchar(64) NOT NULL,
            [Domain] nvarchar(64) NOT NULL,
            [Username] nvarchar(128) NOT NULL,
            [MachineName] nvarchar(128) NOT NULL,
            [ClientIp] nvarchar(64) NOT NULL,
            [Scenario] int NOT NULL,
            [FactorUsed] nvarchar(32) NULL,
            [Detail] nvarchar(512) NOT NULL
        );
        CREATE TABLE [dbo].[ConsumedDecisionTokens] (
            [Nonce] nvarchar(64) NOT NULL PRIMARY KEY,
            [ExpiresAtUtc] datetimeoffset NOT NULL,
            [ConsumedAtUtc] datetimeoffset NOT NULL
        );
        CREATE TABLE [dbo].[TrustedMachineSessions] (
            [Id] uniqueidentifier NOT NULL PRIMARY KEY,
            [UserId] uniqueidentifier NOT NULL,
            [MachineName] nvarchar(128) NOT NULL,
            [TrustedUntilUtc] datetimeoffset NOT NULL,
            [CreatedAtUtc] datetimeoffset NOT NULL,
            [LastUsedAtUtc] datetimeoffset NOT NULL
        );
        CREATE TABLE [dbo].[AdminAccounts] (
            [Id] uniqueidentifier NOT NULL PRIMARY KEY,
            [Username] nvarchar(128) NOT NULL,
            [PasswordHash] nvarchar(max) NOT NULL,
            [Role] nvarchar(max) NOT NULL,
            [AuthSource] nvarchar(max) NOT NULL,
            [IsActive] bit NOT NULL,
            [FailedAttempts] int NOT NULL,
            [LockoutUntilUtc] datetimeoffset NULL,
            [EncryptedTotpSecretBase64] nvarchar(max) NULL,
            [TotpNonceBase64] nvarchar(max) NULL,
            [TotpTagBase64] nvarchar(max) NULL,
            [IsMfaEnrolled] bit NOT NULL,
            [TotpLastUsedTimeStep] bigint NOT NULL,
            [CreatedAtUtc] datetimeoffset NOT NULL,
            [LastLoginAtUtc] datetimeoffset NULL
        );
        """;

    private const string V202PostgreSqlSchema = """
        CREATE TABLE "Users" (
            "Id" uuid NOT NULL PRIMARY KEY,
            "Domain" character varying(64) NOT NULL,
            "SamAccountName" character varying(128) NOT NULL,
            "UserPrincipalName" character varying(256) NULL,
            "DisplayName" character varying(256) NOT NULL,
            "IsBreakGlass" boolean NOT NULL,
            "IsDisabled" boolean NOT NULL,
            "FailedAttempts" integer NOT NULL,
            "LockoutUntilUtc" timestamp with time zone NULL,
            "PreferredCompletionMode" integer NOT NULL,
            "CreatedAtUtc" timestamp with time zone NOT NULL,
            "LastAuthenticatedAtUtc" timestamp with time zone NULL,
            "LoginEnrollmentCodeHash" text NULL,
            "LoginEnrollmentCodeExpiresAtUtc" timestamp with time zone NULL,
            "LoginEnrollmentFailedAttempts" integer NOT NULL,
            "PushPairingCodeHash" text NULL,
            "PushPairingCodeExpiresAtUtc" timestamp with time zone NULL,
            "PushPairingCodeFailedAttempts" integer NOT NULL,
            "TemporaryBypassUntilUtc" timestamp with time zone NULL,
            "TemporaryBypassRemainingUses" integer NULL,
            "TemporaryBypassReason" text NULL,
            "TemporaryBypassGrantedBy" text NULL
        );
        CREATE TABLE "TotpEnrollments" (
            "Id" uuid NOT NULL PRIMARY KEY,
            "UserId" uuid NOT NULL,
            "Label" character varying(128) NOT NULL,
            "EncryptedSecretBase64" text NOT NULL,
            "NonceBase64" text NOT NULL,
            "TagBase64" text NOT NULL,
            "KeyVersion" integer NOT NULL,
            "Digits" integer NOT NULL,
            "PeriodSeconds" integer NOT NULL,
            "HashAlgorithm" character varying(16) NOT NULL,
            "IsConfirmed" boolean NOT NULL,
            "IsActive" boolean NOT NULL,
            "LastUsedTimeStep" bigint NOT NULL,
            "CreatedAtUtc" timestamp with time zone NOT NULL
        );
        CREATE TABLE "PushDevices" (
            "Id" uuid NOT NULL PRIMARY KEY,
            "UserId" uuid NOT NULL,
            "DeviceName" character varying(128) NOT NULL,
            "PublicKeySpkiPem" character varying(2048) NOT NULL,
            "DeviceTokenHash" text NOT NULL,
            "IsActive" boolean NOT NULL,
            "CreatedAtUtc" timestamp with time zone NOT NULL,
            "LastSeenAtUtc" timestamp with time zone NULL
        );
        CREATE TABLE "PushChallenges" (
            "Id" uuid NOT NULL PRIMARY KEY,
            "UserId" uuid NOT NULL,
            "MachineName" character varying(128) NOT NULL,
            "ClientIp" character varying(64) NOT NULL,
            "Scenario" integer NOT NULL,
            "MatchNumber" character varying(8) NOT NULL,
            "ChallengeNonce" character varying(128) NOT NULL,
            "Status" integer NOT NULL,
            "MatchFailures" integer NOT NULL,
            "CreatedAtUtc" timestamp with time zone NOT NULL,
            "ExpiresAtUtc" timestamp with time zone NOT NULL,
            "ResolvedAtUtc" timestamp with time zone NULL,
            "ResolvedByDeviceId" uuid NULL,
            "DecisionTokenIssued" boolean NOT NULL,
            "DecisionTokenIssuedAtUtc" timestamp with time zone NULL,
            "CorrelationId" character varying(64) NOT NULL
        );
        CREATE TABLE "RecoveryCodes" (
            "Id" uuid NOT NULL PRIMARY KEY,
            "UserId" uuid NOT NULL,
            "CodeHash" character varying(512) NOT NULL,
            "IsUsed" boolean NOT NULL,
            "UsedAtUtc" timestamp with time zone NULL,
            "CreatedAtUtc" timestamp with time zone NOT NULL
        );
        CREATE TABLE "RegisteredMachines" (
            "Id" uuid NOT NULL PRIMARY KEY,
            "MachineName" character varying(128) NOT NULL,
            "Domain" character varying(64) NOT NULL,
            "ClientCertThumbprint" character varying(128) NULL,
            "ApiKeyPrefix" character varying(24) NOT NULL,
            "ApiKeyHash" text NOT NULL,
            "EncryptedHmacKeyBase64" text NOT NULL,
            "HmacNonceBase64" text NOT NULL,
            "HmacTagBase64" text NOT NULL,
            "IsActive" boolean NOT NULL,
            "ApprovalStatus" text NOT NULL,
            "EnrollmentRequestedFromIp" text NULL,
            "EnrollmentPickupTokenHash" text NULL,
            "EnrollmentPickupExpiresAtUtc" timestamp with time zone NULL,
            "PendingApiKeyCiphertext" text NULL,
            "PendingApiKeyNonce" text NULL,
            "PendingApiKeyTag" text NULL,
            "AgentVersion" text NOT NULL,
            "CreatedAtUtc" timestamp with time zone NOT NULL,
            "LastSeenAtUtc" timestamp with time zone NULL
        );
        CREATE TABLE "PolicyRules" (
            "Id" uuid NOT NULL PRIMARY KEY,
            "Name" character varying(128) NOT NULL,
            "Priority" integer NOT NULL,
            "TargetAdGroup" character varying(256) NOT NULL,
            "TargetOuDn" character varying(512) NULL,
            "RequireForLogon" boolean NOT NULL,
            "RequireForUnlock" boolean NOT NULL,
            "RequireForRdp" boolean NOT NULL,
            "RequireForUac" boolean NOT NULL,
            "AllowUnenrolledGrace" boolean NOT NULL,
            "AllowLoginScreenEnrollment" boolean NOT NULL,
            "TrustedMachineWindowMinutes" integer NOT NULL,
            "TrustedWindowIncludeLogon" boolean NOT NULL,
            "BypassBreakGlass" boolean NOT NULL,
            "FailBehavior" integer NOT NULL,
            "IsEnabled" boolean NOT NULL,
            "UpdatedAtUtc" timestamp with time zone NOT NULL
        );
        CREATE TABLE "AuditEvents" (
            "Id" bigint GENERATED BY DEFAULT AS IDENTITY NOT NULL PRIMARY KEY,
            "TimestampUtc" timestamp with time zone NOT NULL,
            "CorrelationId" character varying(64) NOT NULL,
            "EventType" character varying(64) NOT NULL,
            "Outcome" character varying(64) NOT NULL,
            "Domain" character varying(64) NOT NULL,
            "Username" character varying(128) NOT NULL,
            "MachineName" character varying(128) NOT NULL,
            "ClientIp" character varying(64) NOT NULL,
            "Scenario" integer NOT NULL,
            "FactorUsed" character varying(32) NULL,
            "Detail" character varying(512) NOT NULL
        );
        CREATE TABLE "ConsumedDecisionTokens" (
            "Nonce" character varying(64) NOT NULL PRIMARY KEY,
            "ExpiresAtUtc" timestamp with time zone NOT NULL,
            "ConsumedAtUtc" timestamp with time zone NOT NULL
        );
        CREATE TABLE "TrustedMachineSessions" (
            "Id" uuid NOT NULL PRIMARY KEY,
            "UserId" uuid NOT NULL,
            "MachineName" character varying(128) NOT NULL,
            "TrustedUntilUtc" timestamp with time zone NOT NULL,
            "CreatedAtUtc" timestamp with time zone NOT NULL,
            "LastUsedAtUtc" timestamp with time zone NOT NULL
        );
        CREATE TABLE "AdminAccounts" (
            "Id" uuid NOT NULL PRIMARY KEY,
            "Username" character varying(128) NOT NULL,
            "PasswordHash" text NOT NULL,
            "Role" text NOT NULL,
            "AuthSource" text NOT NULL,
            "IsActive" boolean NOT NULL,
            "FailedAttempts" integer NOT NULL,
            "LockoutUntilUtc" timestamp with time zone NULL,
            "EncryptedTotpSecretBase64" text NULL,
            "TotpNonceBase64" text NULL,
            "TotpTagBase64" text NULL,
            "IsMfaEnrolled" boolean NOT NULL,
            "TotpLastUsedTimeStep" bigint NOT NULL,
            "CreatedAtUtc" timestamp with time zone NOT NULL,
            "LastLoginAtUtc" timestamp with time zone NULL
        );
        """;

    [Fact]
    public async Task DatabaseStartupRetry_RetriesTransientConnectivityFailures_AndSucceedsWhenDatabaseRecovers()
    {
        int attempts = 0;
        await DatabaseStartupRetry.ExecuteAsync(
            _ =>
            {
                attempts++;
                if (attempts == 1)
                    throw new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.ConnectionRefused);
                if (attempts == 2)
                    throw new NpgsqlException("Failed to connect to 10.0.0.10:5432",
                        new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.HostUnreachable));
                if (attempts == 3)
                    throw new PostgresException("the database system is starting up", "FATAL", "FATAL", "57P03");
                return Task.CompletedTask;
            },
            NullLogger.Instance,
            CancellationToken.None,
            maxWindow: TimeSpan.FromSeconds(10),
            backoffSchedule: [TimeSpan.FromMilliseconds(10), TimeSpan.FromMilliseconds(15)]);

        Assert.Equal(4, attempts);
    }

    [Fact]
    public async Task DatabaseStartupRetry_DoesNotRetrySchemaPermissionOrAuthErrors()
    {
        int permAttempts = 0;
        await Assert.ThrowsAsync<PostgresException>(() =>
            DatabaseStartupRetry.ExecuteAsync(
                _ =>
                {
                    permAttempts++;
                    throw new PostgresException("permission denied for table Users", "ERROR", "ERROR", "42501");
                },
                NullLogger.Instance,
                CancellationToken.None,
                maxWindow: TimeSpan.FromSeconds(10),
                backoffSchedule: [TimeSpan.FromMilliseconds(10)]));
        Assert.Equal(1, permAttempts);

        int schemaAttempts = 0;
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DatabaseStartupRetry.ExecuteAsync(
                _ =>
                {
                    schemaAttempts++;
                    throw new InvalidOperationException("Database schema is out of date.");
                },
                NullLogger.Instance,
                CancellationToken.None,
                maxWindow: TimeSpan.FromSeconds(10),
                backoffSchedule: [TimeSpan.FromMilliseconds(10)]));
        Assert.Equal(1, schemaAttempts);

        // Wrapped transient errors (e.g. VerifyAllDbSetsAsync wrapping a transient DB failure in InvalidOperationException)
        // MUST still be recognized as transient, whereas InvalidOperationException wrapping a permission error MUST fail fast.
        var wrappedTransientPg = new InvalidOperationException("Database schema probe interrupted",
            new PostgresException("the database system is starting up", "FATAL", "FATAL", "57P03"));
        Assert.True(DatabaseStartupRetry.IsTransientConnectionFailure(wrappedTransientPg));

        var wrappedTransientDb = new InvalidOperationException("Database schema probe interrupted",
            new TransientTestDbException("Database is not currently available (simulated 40613)"));
        Assert.True(DatabaseStartupRetry.IsTransientConnectionFailure(wrappedTransientDb));

        var wrappedPermPg = new InvalidOperationException("Permission denied",
            new PostgresException("permission denied for table Users", "ERROR", "ERROR", "42501"));
        Assert.False(DatabaseStartupRetry.IsTransientConnectionFailure(wrappedPermPg));
    }

    private sealed class TransientTestDbException(string message) : System.Data.Common.DbException(message)
    {
        public override bool IsTransient => true;
    }

    [Fact]
    public async Task DatabaseStartupRetry_RespectsCancellationTokenDuringBackoff()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(60));
        int attempts = 0;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            DatabaseStartupRetry.ExecuteAsync(
                _ =>
                {
                    attempts++;
                    throw new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.ConnectionRefused);
                },
                NullLogger.Instance,
                cts.Token,
                maxWindow: TimeSpan.FromMinutes(3),
                backoffSchedule: [TimeSpan.FromSeconds(30)]));
        Assert.Equal(1, attempts);
    }
}
