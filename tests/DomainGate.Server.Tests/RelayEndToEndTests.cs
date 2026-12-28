using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DomainGate.Core.Crypto;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
using DomainGate.Infrastructure.ActiveDirectory;
using DomainGate.Infrastructure.Crypto;
using DomainGate.Infrastructure.Logging;
using DomainGate.Infrastructure.Persistence;
using DomainGate.Infrastructure.Security;
using DomainGate.Infrastructure.Services;
using DomainGate.Relay;
using DomainGate.Relay.Protocol;
using DomainGate.Server.Relay;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace DomainGate.Server.Tests;

public sealed class RelayEndToEndTests
{
    private static string NewNonce() => Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();

    [Fact]
    public void RelayCrypto_EciesRoundTrip_ClientNonceReplayBinding_AndQrPayload()
    {
        using var recipient = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        byte[] recipientSpki = recipient.ExportSubjectPublicKeyInfo();
        byte[] plaintext = Encoding.UTF8.GetBytes("{\"machineName\":\"DC01\",\"user\":\"ABR\\\\alice\",\"scenario\":\"RemoteDesktop\"}");
        byte[] aad = Encoding.UTF8.GetBytes("corp-main|00112233445566778899aabbccddeeff");

        var env = RelayCrypto.EciesEncrypt(recipientSpki, plaintext, aad);
        byte[] decrypted = RelayCrypto.EciesDecrypt(recipient, env, aad);
        Assert.Equal(plaintext, decrypted);

        // Tampered AAD or ciphertext must fail authentication
        Assert.ThrowsAny<CryptographicException>(() =>
            RelayCrypto.EciesDecrypt(recipient, env, Encoding.UTF8.GetBytes("wrong-aad")));

        var badTag = env with { TagB64 = Convert.ToBase64String(new byte[16]) };
        Assert.ThrowsAny<CryptographicException>(() =>
            RelayCrypto.EciesDecrypt(recipient, badTag, aad));

        // Server response signature binds clientNonce, action, and deviceId (anti-replay)
        using var serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] serverSpki = serverKey.ExportSubjectPublicKeyInfo();
        string nonce1 = NewNonce();
        string nonce2 = NewNonce();
        string canon1 = RelayCrypto.BuildServerResponseCanonical("corp-a", nonce1, "pending", "dev-1", 200, "{}");
        string sig1 = RelayCrypto.SignUtf8DerBase64(serverKey, canon1);
        Assert.True(RelayCrypto.VerifyUtf8SignatureBase64(serverSpki, canon1, sig1));

        // Replaying sig1 under a different clientNonce, action, or deviceId MUST fail
        string canonDifferentNonce = RelayCrypto.BuildServerResponseCanonical("corp-a", nonce2, "pending", "dev-1", 200, "{}");
        string canonDifferentAction = RelayCrypto.BuildServerResponseCanonical("corp-a", nonce1, "respond", "dev-1", 200, "{}");
        Assert.False(RelayCrypto.VerifyUtf8SignatureBase64(serverSpki, canonDifferentNonce, sig1));
        Assert.False(RelayCrypto.VerifyUtf8SignatureBase64(serverSpki, canonDifferentAction, sig1));

        // QR pairing payload round-trip + deterministic fingerprint format
        string fp = RelayCrypto.ComputePublicKeyFingerprint(serverSpki);
        Assert.StartsWith("SHA256:", fp);
        Assert.Equal(46, fp.Length);

        var qr = new PairingQrPayload(2, "https://relay.example.com", "corp-a", "ABR", "alice", "AB12-CD34",
            Convert.ToBase64String(serverSpki), fp);
        string uri = RelayCrypto.EncodePairingQrUri(qr);
        Assert.StartsWith("domaingate://pair?d=", uri);
        var decoded = RelayCrypto.DecodePairingQrUri(uri);
        Assert.Equal(qr, decoded);
    }

    [Fact]
    public void RelayKeyStore_ThrowsInProductionMode_WhenAccessedBeforeDbInitialization()
    {
        using var prodStore = new RelayKeyStore();
        Assert.Throws<InvalidOperationException>(() => _ = prodStore.RelayClientPublicKeyPem);
        Assert.Throws<InvalidOperationException>(() => _ = prodStore.ServerSigningKeyFingerprint);

        using var testStore = new RelayKeyStore(allowEphemeralFallbackForTests: true);
        Assert.StartsWith("SHA256:", testStore.ServerSigningKeyFingerprint);
    }

    [Fact]
    public void MatchNumberChoices_RandomGeneratorAndServerSecretFallback_PreventPublicSeedOracle()
    {
        // 1. CSPRNG generator produces 3 sorted distinct 2-digit numbers containing the real number
        var gen1 = RelayCrypto.GenerateRandomMatchNumberChoices("47");
        Assert.Equal(3, gen1.Count);
        Assert.Contains("47", gen1);
        Assert.Equal(3, gen1.Distinct().Count());
        Assert.True(string.CompareOrdinal(gen1[0], gen1[1]) < 0 && string.CompareOrdinal(gen1[1], gen1[2]) < 0);

        // Parse CSV round-trip
        var parsed = RelayCrypto.ParseMatchNumberChoicesCsv(string.Join(',', gen1));
        Assert.Equal(gen1, parsed);

        // 2. Server-secret fallback is deterministic for the same server secret, but changes with a different secret
        Guid id = Guid.NewGuid();
        byte[] secretA = RandomNumberGenerator.GetBytes(32);
        byte[] secretB = RandomNumberGenerator.GetBytes(32);

        var first = RelayCrypto.BuildMatchNumberChoicesFromServerSecret(secretA, id, "47");
        var second = RelayCrypto.BuildMatchNumberChoicesFromServerSecret(secretA, id, "47");
        Assert.Equal(3, first.Count);
        Assert.Equal(first, second);
        Assert.Contains("47", first);
        Assert.Equal(3, first.Distinct().Count());
        Assert.True(string.CompareOrdinal(first[0], first[1]) < 0 && string.CompareOrdinal(first[1], first[2]) < 0);

        // Verify a phone without the server secret cannot reproduce decoys from public fields alone
        Assert.Throws<ArgumentException>(() => RelayCrypto.BuildMatchNumberChoicesFromServerSecret(new byte[4], id, "47"));
        bool differsAcrossDifferentSecret = Enumerable.Range(0, 10).Any(_ =>
        {
            var gid = Guid.NewGuid();
            var a = RelayCrypto.BuildMatchNumberChoicesFromServerSecret(secretA, gid, "47");
            var b = RelayCrypto.BuildMatchNumberChoicesFromServerSecret(secretB, gid, "47");
            return !a.SequenceEqual(b);
        });
        Assert.True(differsAcrossDifferentSecret);
    }

    [Fact]
    public void RelayListenEndpointParser_RefusesHttpsDowngrade_UnsupportedHostnames_AndPortCollisions()
    {
        // Refuses https:// (never silently downgrades to plaintext HTTP)
        Assert.Throws<InvalidOperationException>(() =>
            RelayListenEndpointParser.ParsePublicHttpUrls("https://0.0.0.0:8488", internalStatusPort: 8489));
        Assert.Throws<InvalidOperationException>(() =>
            RelayListenEndpointParser.ParsePublicHttpUrls("https://*:8488", internalStatusPort: 8489));

        // Refuses unrecognized hostnames (never silently drops them)
        Assert.Throws<InvalidOperationException>(() =>
            RelayListenEndpointParser.ParsePublicHttpUrls("http://relay.corp.internal:8488", internalStatusPort: 8489));

        // Refuses empty URLs and port collisions with loopback InternalStatusPort
        Assert.Throws<InvalidOperationException>(() =>
            RelayListenEndpointParser.ParsePublicHttpUrls("", internalStatusPort: 8489));
        Assert.Throws<InvalidOperationException>(() =>
            RelayListenEndpointParser.ParsePublicHttpUrls("http://127.0.0.1:8489", internalStatusPort: 8489));
        Assert.Throws<InvalidOperationException>(() =>
            RelayListenEndpointParser.ParsePublicHttpUrls("http://0.0.0.0:8489", internalStatusPort: 8489));

        // Valid multi-endpoint HTTP list parses cleanly
        var eps = RelayListenEndpointParser.ParsePublicHttpUrls(
            "http://127.0.0.1:8488;http://172.23.0.1:8488;http://localhost:8080;http://*:8081",
            internalStatusPort: 8489);
        Assert.Equal(4, eps.Count);
        Assert.Equal(RelayBindKind.SpecificIp, eps[0].Kind);
        Assert.Equal(IPAddress.Loopback, eps[0].Address);
        Assert.Equal(8488, eps[0].Port);
        Assert.Equal(RelayBindKind.SpecificIp, eps[1].Kind);
        Assert.Equal(IPAddress.Parse("172.23.0.1"), eps[1].Address);
        Assert.Equal(RelayBindKind.Localhost, eps[2].Kind);
        Assert.Equal(8080, eps[2].Port);
        Assert.Equal(RelayBindKind.AnyIp, eps[3].Kind);
        Assert.Equal(8081, eps[3].Port);
    }

    [Fact]
    public async Task WrongMatchNumber_FailsOnFirstAttempt_CountsTowardDenyCooldown_AndWritesSecurityAlert()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "dg-wrong-match-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "wm.db");
        byte[] masterKey = RandomNumberGenerator.GetBytes(32);

        try
        {
            var services = new ServiceCollection();
            services.AddDbContext<DomainGateDbContext>(opt => opt.UseSqlite($"Data Source={dbPath}"));
            services.AddSingleton<ISecretProtector>(new AesGcmSecretProtector(masterKey));
            services.AddSingleton<IPasswordHasher, Argon2PasswordHasher>();
            services.AddSingleton<ITokenHasher>(new HmacTokenHasher(masterKey));
            services.AddSingleton<ITotpAlgorithm, TotpAlgorithm>();
            services.AddSingleton<IPushSignatureVerifier, PushSignatureVerifier>();
            services.AddSingleton<IDecisionTokenService>(new HmacDecisionTokenService(masterKey));
            services.AddSingleton<IRateLimiter, SlidingWindowRateLimiter>();
            services.AddSingleton<IDomainCanonicalizer>(IdentityDomainCanonicalizer.Instance);
            services.AddScoped<IUserRepository, UserRepository>();
            services.AddScoped<IPushChallengeRepository, PushChallengeRepository>();
            services.AddScoped<IMachineRepository, MachineRepository>();
            services.AddScoped<IAuditRepository, AuditRepository>();
            services.AddScoped<IAuditLogger, CompositeAuditLogger>();
            services.AddScoped<IMfaFactorProvider, TotpFactorProvider>();
            services.AddScoped<IMfaFactorProvider, RecoveryCodeFactorProvider>();
            services.AddScoped<MfaOrchestrator>();
            services.AddLogging();
            await using var sp = services.BuildServiceProvider();
            using var scope = sp.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            await db.Database.EnsureCreatedAsync();

            var user = new UserAccount { Domain = "ABR", SamAccountName = "bob", DisplayName = "Bob" };
            using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var device = new PushDevice
            {
                User = user,
                UserId = user.Id,
                DeviceName = "Test Phone",
                PublicKeySpkiPem = phoneKey.ExportSubjectPublicKeyInfoPem(),
                RelayRoutingId = "route-bob",
                DeviceTokenHash = "hash",
                IsActive = true
            };
            db.Users.Add(user);
            db.PushDevices.Add(device);
            await db.SaveChangesAsync();

            var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();

            // Attempt 1: initiate push and tap ONE wrong number -> challenge MUST fail immediately!
            var init1 = await orch.InitiatePushAsync(new PushInitiationRequest(
                "ABR", "bob", "WS01", "10.0.0.5", LogonScenario.RemoteDesktop, "corr-wm-1", ForceNumberMatch: true));
            Assert.True(init1.Succeeded);
            var row1 = await db.PushChallenges.AsNoTracking().FirstAsync(c => c.Id == init1.ChallengeId);
            var choices1 = RelayCrypto.ParseMatchNumberChoicesCsv(row1.MatchNumberChoicesCsv);
            Assert.Equal(3, choices1.Count);
            Assert.Contains(init1.MatchNumber, choices1);
            string wrongChoice1 = choices1.First(c => c != init1.MatchNumber);

            string wrongSig1 = RelayCrypto.SignUtf8DerBase64(phoneKey,
                RelayCrypto.BuildApprovalPayloadV2("corp", row1.Id, row1.ChallengeNonce, wrongChoice1, approved: true));
            var (acc1, msg1) = await orch.RespondToPushAsync(new PushResponseRequest(
                row1.Id, device.Id, true, wrongChoice1, wrongSig1, "10.0.0.5", "corr-wm-1", false, "corp"));
            Assert.False(acc1);
            Assert.Contains("Wrong number", msg1);

            var statusAfterFirstWrong = await orch.GetPushStatusAsync(row1.Id, "WS01");
            Assert.Equal(PushChallengeStatus.FailedMatch, statusAfterFirstWrong.Status);

            // Trying the REAL number immediately afterwards on the same challenge MUST fail (no 2nd try!)
            string realSig1 = RelayCrypto.SignUtf8DerBase64(phoneKey,
                RelayCrypto.BuildApprovalPayloadV2("corp", row1.Id, row1.ChallengeNonce, init1.MatchNumber, approved: true));
            var (acc1Retry, _) = await orch.RespondToPushAsync(new PushResponseRequest(
                row1.Id, device.Id, true, init1.MatchNumber, realSig1, "10.0.0.5", "corr-wm-1b", false, "corp"));
            Assert.False(acc1Retry);
            Assert.True(await db.AuditEvents.AnyAsync(a => a.EventType == "SecurityAlert_PushWrongMatchNumber"));

            // Attempts 2 & 3 within 10 minutes -> 3rd wrong tap triggers 5-minute fatigue cooldown + alert!
            for (int i = 2; i <= 3; i++)
            {
                var init = await orch.InitiatePushAsync(new PushInitiationRequest(
                    "ABR", "bob", "WS01", "10.0.0.5", LogonScenario.RemoteDesktop, $"corr-wm-{i}", ForceNumberMatch: true));
                Assert.True(init.Succeeded);
                var row = await db.PushChallenges.AsNoTracking().FirstAsync(c => c.Id == init.ChallengeId);
                string wrong = RelayCrypto.ParseMatchNumberChoicesCsv(row.MatchNumberChoicesCsv).First(c => c != init.MatchNumber);
                string sig = RelayCrypto.SignUtf8DerBase64(phoneKey,
                    RelayCrypto.BuildApprovalPayloadV2("corp", row.Id, row.ChallengeNonce, wrong, approved: true));
                var (acc, _) = await orch.RespondToPushAsync(new PushResponseRequest(
                    row.Id, device.Id, true, wrong, sig, "10.0.0.5", $"corr-wm-{i}", false, "corp"));
                Assert.False(acc);
            }

            var updatedBob = await db.Users.AsNoTracking().FirstAsync(u => u.Id == user.Id);
            Assert.NotNull(updatedBob.LockoutUntilUtc);
            Assert.True(updatedBob.LockoutUntilUtc!.Value > DateTimeOffset.UtcNow.AddMinutes(4));
            Assert.True(await db.AuditEvents.AnyAsync(a => a.EventType == "SecurityAlert_PushFatigueDetected"));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void RelayClientOptions_RefusesInsecureHttpUrl_UnlessExplicitlyAllowedForDev()
    {
        var prodOpts = new RelayClientOptions { Url = "http://relay.example.com", TenantId = "acme" };
        Assert.Throws<InvalidOperationException>(() => prodOpts.BuildWebSocketConnectUri());

        var httpsOpts = new RelayClientOptions { Url = "https://relay.example.com", TenantId = "acme" };
        Assert.Equal("wss://relay.example.com/v1/connect", httpsOpts.BuildWebSocketConnectUri().ToString());

        var devOpts = new RelayClientOptions
        {
            Url = "http://127.0.0.1:8080",
            TenantId = "acme",
            AllowInsecureHttpForDevelopment = true
        };
        Assert.Equal("ws://127.0.0.1:8080/v1/connect", devOpts.BuildWebSocketConnectUri().ToString());
    }

    [Fact]
    public async Task HaRelayKeyStore_SharesIdenticalKeysAcrossTwoNodes_ViaEncryptedDatabase()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "dg-ha-keys-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "shared-ha.db");
        byte[] sharedHaMasterKey = RandomNumberGenerator.GetBytes(32);

        try
        {
            var opts = new DbContextOptionsBuilder<DomainGateDbContext>()
                .UseSqlite($"Data Source={dbPath}").Options;
            await using (var setupDb = new DomainGateDbContext(opts))
            {
                await setupDb.Database.EnsureCreatedAsync();
            }

            // Node 1 boots and provisions cluster keys in DB encrypted with HaMasterKey
            using var node1Keys = new RelayKeyStore();
            await using (var db1 = new DomainGateDbContext(opts))
            {
                await node1Keys.InitializeFromDatabaseAsync(db1, new AesGcmSecretProtector(sharedHaMasterKey));
            }

            // Node 2 boots with the same DB and same HaMasterKey -> MUST load identical keys!
            using var node2Keys = new RelayKeyStore();
            await using (var db2 = new DomainGateDbContext(opts))
            {
                await node2Keys.InitializeFromDatabaseAsync(db2, new AesGcmSecretProtector(sharedHaMasterKey));
            }

            Assert.Equal(node1Keys.RelayClientPublicKeyPem, node2Keys.RelayClientPublicKeyPem);
            Assert.Equal(node1Keys.ServerSigningPublicKeyB64, node2Keys.ServerSigningPublicKeyB64);
            Assert.Equal(node1Keys.ServerSigningKeyFingerprint, node2Keys.ServerSigningKeyFingerprint);

            // Node 2's response signature verifies against Node 1's pinned public key
            string nonce = NewNonce();
            string sig = node2Keys.SignServerResponse("corp", nonce, "pending", "dev-1", 200, "{}");
            string canon = RelayCrypto.BuildServerResponseCanonical("corp", nonce, "pending", "dev-1", 200, "{}");
            Assert.True(RelayCrypto.VerifyUtf8SignatureBase64(node1Keys.ServerSigningPublicKeySpkiDer, canon, sig));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task NumberMatching_SafeByDefault_AlwaysOnForRdpAndErrors_OneTapOnlyLocalUnlockOptOut()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "dg-nummatch-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "nm.db");

        try
        {
            var opts = new DbContextOptionsBuilder<DomainGateDbContext>().UseSqlite($"Data Source={dbPath}").Options;
            await using var db = new DomainGateDbContext(opts);
            await db.Database.EnsureCreatedAsync();

            // Rule explicitly opting out of number matching
            db.PolicyRules.Add(new DomainPolicyRule
            {
                Name = "OptOutOneTap",
                Priority = 10,
                TargetAdGroup = "*",
                RequirePushNumberMatching = false,
                IsEnabled = true
            });
            await db.SaveChangesAsync();

            var usersRepo = new UserRepository(db);
            var policyRepo = new PolicyRepository(db);
            var audit = new CompositeAuditLogger(db, NullLogger<CompositeAuditLogger>.Instance, []);

            // 1. Healthy AD lookup with explicit opt-out rule
            var healthyAd = new StubAdService(new AdUserInfo("ABR", "alice", "alice@abr.test", "CN=Alice,DC=abr,DC=test", "Alice", [], true));
            var engine = new PolicyEngine(usersRepo, policyRepo, healthyAd, audit);

            // RemoteDesktop MUST ALWAYS require number matching even when rule opts out
            Assert.True(await engine.ShouldRequirePushNumberMatchingAsync("ABR", "alice", LogonScenario.RemoteDesktop, "10.0.1.50"));
            Assert.True(await engine.ShouldRequirePushNumberMatchingAsync("ABR", "alice", LogonScenario.RemoteDesktop, ""));

            // Local unlock with an external remote client IP MUST require number matching
            Assert.True(await engine.ShouldRequirePushNumberMatchingAsync("ABR", "alice", LogonScenario.WorkstationUnlock, "198.51.100.10"));

            // Local console unlock (empty or loopback IP) with explicit opt-out rule -> One-Tap allowed!
            Assert.False(await engine.ShouldRequirePushNumberMatchingAsync("ABR", "alice", LogonScenario.WorkstationUnlock, ""));
            Assert.False(await engine.ShouldRequirePushNumberMatchingAsync("ABR", "alice", LogonScenario.WorkstationUnlock, "127.0.0.1"));

            // 2. Failing / unreachable AD lookup MUST fail safe to number matching = true
            var failingEngine = new PolicyEngine(usersRepo, policyRepo, new ThrowingAdService(), audit);
            Assert.True(await failingEngine.ShouldRequirePushNumberMatchingAsync("ABR", "alice", LogonScenario.WorkstationUnlock, ""));

            // 3. Default DomainPolicyRule entity defaults RequirePushNumberMatching = true
            Assert.True(new DomainPolicyRule().RequirePushNumberMatching);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task OutboundRelay_FullZeroKnowledgeE2E_NumberMatch_OneTapLocalUnlock_AntiReplay_AndLockoutPreservation()
    {
        // 1. Set up isolated DC database & services (NO inbound HTTP listener on DC!)
        string tempDir = Path.Combine(Path.GetTempPath(), "dg-relay-e2e-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "dc.db");
        byte[] masterKey = RandomNumberGenerator.GetBytes(32);

        using var relayKeys = new RelayKeyStore();
        const string tenantId = "acme-prod";

        // Initialize DB & HA RelayKeyStore from DB BEFORE starting Relay so Relay pins DB-backed key
        var dbOpts = new DbContextOptionsBuilder<DomainGateDbContext>().UseSqlite($"Data Source={dbPath}").Options;
        await using (var initDb = new DomainGateDbContext(dbOpts))
        {
            await initDb.Database.EnsureCreatedAsync();
            initDb.PolicyRules.Add(new DomainPolicyRule
            {
                Name = "Allow Local Unlock One-Tap",
                Priority = 100,
                TargetAdGroup = "*",
                RequirePushNumberMatching = false,
                IsEnabled = true
            });
            await initDb.SaveChangesAsync();
            await relayKeys.InitializeFromDatabaseAsync(initDb, new AesGcmSecretProtector(masterKey));
        }

        // 2. Start real DomainGate.Relay Kestrel server pinned to DC's DB-backed RelayClientPublicKeyPem
        var relayOpts = new RelayOptions
        {
            TenantId = tenantId,
            AllowedServerPublicKeyPems = [relayKeys.RelayClientPublicKeyPem],
            MaxPayloadBytes = 65536,
            RpcTimeoutSeconds = 10
        };
        var tokenStore = new RelayTokenStore(relayOpts);
        var wakeCapture = new RecordingPushSender();

        var relayBuilder = WebApplication.CreateBuilder();
        relayBuilder.WebHost.UseUrls("http://127.0.0.1:0");
        relayBuilder.Services.AddSingleton(relayOpts);
        relayBuilder.Services.AddSingleton<IRelayTokenStore>(tokenStore);
        relayBuilder.Services.AddSingleton<IPushNotificationSender>(wakeCapture);
        relayBuilder.Services.AddSingleton<RelayConnectionPool>();

        await using var relayApp = relayBuilder.Build();
        relayApp.UseWebSockets();
        relayApp.MapGet("/health", () => Results.Ok(new { status = "healthy" }));
        relayApp.MapGet("/v1/connect", async (HttpContext ctx, RelayConnectionPool pool) =>
        {
            if (!ctx.WebSockets.IsWebSocketRequest) return Results.BadRequest();
            if (!pool.TryValidateConnectHandshake(
                ctx.Request.Headers["X-DG-Tenant"],
                ctx.Request.Headers["X-DG-Timestamp"],
                ctx.Request.Headers["X-DG-Nonce"],
                ctx.Request.Headers["X-DG-Signature"]))
                return Results.Unauthorized();
            using var ws = await ctx.WebSockets.AcceptWebSocketAsync();
            await pool.HandleServerSocketAsync(ws, ctx.RequestAborted);
            return Results.Empty;
        });
        relayApp.MapPost("/v1/t/{tid}/rpc", async (string tid, HttpContext ctx, RelayOptions o, RelayConnectionPool pool) =>
        {
            if (!string.Equals(tid, o.TenantId, StringComparison.OrdinalIgnoreCase)) return Results.NotFound();
            var rpcReq = await JsonSerializer.DeserializeAsync<RelayRpcRequest>(ctx.Request.Body, RelayJson.Options, ctx.RequestAborted);
            if (rpcReq is null || !RelayCrypto.IsValidClientNonce(rpcReq.ClientNonce))
                return Results.BadRequest(new { error = "clientNonce required." });
            var (avail, resp) = await pool.ForwardRpcAsync(rpcReq with { ClientIp = "203.0.113.55" }, ctx.RequestAborted);
            if (!avail) return Results.StatusCode(503);
            if (resp is null) return Results.StatusCode(504);
            return Results.Json(resp, RelayJson.Options);
        });
        relayApp.MapPost("/v1/t/{tid}/push-token", async (string tid, HttpContext ctx, RelayOptions o, RelayConnectionPool pool, IRelayTokenStore ts) =>
        {
            if (!string.Equals(tid, o.TenantId, StringComparison.OrdinalIgnoreCase)) return Results.NotFound();
            var body = await JsonSerializer.DeserializeAsync<RegisterPushTokenRequest>(ctx.Request.Body, RelayJson.Options, ctx.RequestAborted);
            string canonical = $"DGv2|PUSHREG|{o.TenantId}|{body!.DeviceRoutingId.Trim()}";
            if (!pool.VerifyAgainstAnyAllowedServerKey(canonical, body.RoutingSecret))
                return Results.Unauthorized();
            ts.Upsert(body.DeviceRoutingId.Trim(), body.Platform, body.PushToken);
            return Results.Ok(new { registered = true });
        });
        relayApp.MapGet("/v1/t/{tid}/wake-stream", async (string tid, HttpContext ctx, RelayOptions o, RelayConnectionPool pool) =>
        {
            if (!ctx.WebSockets.IsWebSocketRequest) return Results.BadRequest();
            if (!string.Equals(tid, o.TenantId, StringComparison.OrdinalIgnoreCase)) return Results.NotFound();
            string? rid = ctx.Request.Headers["X-DG-Routing-Id"].FirstOrDefault();
            string? rsec = ctx.Request.Headers["X-DG-Routing-Secret"].FirstOrDefault();
            if (string.IsNullOrWhiteSpace(rid) || string.IsNullOrWhiteSpace(rsec)) return Results.Unauthorized();
            if (!pool.VerifyAgainstAnyAllowedServerKey($"DGv2|PUSHREG|{o.TenantId}|{rid.Trim()}", rsec)) return Results.Unauthorized();
            using var ws = await ctx.WebSockets.AcceptWebSocketAsync();
            await pool.HandlePhoneWakeStreamAsync(rid.Trim(), ws, ctx.RequestAborted);
            return Results.Empty;
        });

        await relayApp.StartAsync();
        string relayBaseUrl = relayApp.Services.GetRequiredService<IServer>()
            .Features.Get<IServerAddressesFeature>()!.Addresses.First();

        // 3. Build DC DI container + outbound RelayConnectorHostedService
        var dcServices = new ServiceCollection();
        var relayClientOpts = new RelayClientOptions
        {
            Url = relayBaseUrl,
            TenantId = tenantId,
            AllowInsecureHttpForDevelopment = true
        };

        dcServices.AddDbContext<DomainGateDbContext>(opt => opt.UseSqlite($"Data Source={dbPath}"));
        dcServices.AddSingleton<ISecretProtector>(new AesGcmSecretProtector(masterKey));
        dcServices.AddSingleton<IPasswordHasher, Argon2PasswordHasher>();
        dcServices.AddSingleton<ITokenHasher>(new HmacTokenHasher(masterKey));
        dcServices.AddSingleton<ITotpAlgorithm, TotpAlgorithm>();
        dcServices.AddSingleton<IPushSignatureVerifier, PushSignatureVerifier>();
        dcServices.AddSingleton<IDecisionTokenService>(new HmacDecisionTokenService(masterKey));
        dcServices.AddSingleton<IRateLimiter, SlidingWindowRateLimiter>();
        dcServices.AddSingleton<IDomainCanonicalizer>(IdentityDomainCanonicalizer.Instance);
        dcServices.AddSingleton<IActiveDirectoryService>(
            new StubAdService(new AdUserInfo("ABR", "hamed", "hamed@abr.test", "CN=Hamed,DC=abr,DC=test", "Hamed", [], true)));
        dcServices.AddSingleton(relayKeys);
        dcServices.AddSingleton(relayClientOpts);
        dcServices.AddSingleton<RelayRpcDispatcher>();
        dcServices.AddSingleton<RelayConnectorHostedService>();
        dcServices.AddSingleton<IPushWakeupNotifier>(sp => sp.GetRequiredService<RelayConnectorHostedService>());
        dcServices.AddScoped<IUserRepository, UserRepository>();
        dcServices.AddScoped<IPolicyRepository, PolicyRepository>();
        dcServices.AddScoped<IMachineRepository, MachineRepository>();
        dcServices.AddScoped<IPushChallengeRepository, PushChallengeRepository>();
        dcServices.AddScoped<IAuditRepository, AuditRepository>();
        dcServices.AddScoped<IAuditLogger, CompositeAuditLogger>();
        dcServices.AddScoped<IMfaFactorProvider, TotpFactorProvider>();
        dcServices.AddScoped<IMfaFactorProvider, RecoveryCodeFactorProvider>();
        dcServices.AddScoped<IPolicyEngine, PolicyEngine>();
        dcServices.AddScoped<EnrollmentService>();
        dcServices.AddScoped<MfaOrchestrator>();
        dcServices.AddLogging();

        await using var dcSp = dcServices.BuildServiceProvider();

        // Start outbound WSS connector from DC -> Relay
        var connector = dcSp.GetRequiredService<RelayConnectorHostedService>();
        using var cts = new CancellationTokenSource();
        await connector.StartAsync(cts.Token);

        for (int i = 0; i < 50 && !connector.GetStatusSnapshot().Connected; i++)
            await Task.Delay(100);
        Assert.True(connector.GetStatusSnapshot().Connected, $"RelayConnector failed to connect: {connector.GetStatusSnapshot().LastError}");

        using var phoneHttp = new HttpClient { BaseAddress = new Uri(relayBaseUrl) };

        // Minimal /health must NOT disclose tenantId or device counts
        string rawHealth = await phoneHttp.GetStringAsync("/health");
        Assert.DoesNotContain(tenantId, rawHealth, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("registeredDevices", rawHealth, StringComparison.OrdinalIgnoreCase);

        // 4. Admin creates user & issues one-time pairing code
        string pairingCode;
        using (var scope = dcSp.CreateScope())
        {
            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
            var user = await enroll.EnsureUserAsync("ABR", "hamed", "Hamed");
            var issued = await enroll.IssuePushPairingCodeAsync(user.Id, 15, "secadmin");
            pairingCode = issued.PairingCode;
        }

        using var phoneSignKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var phoneEncKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

        // 5a. Relay pairing WITHOUT encryptionPublicKeySpkiB64 MUST be rejected (HTTP 400)
        var noEncPairBody = new RelayPairRequest("ABR", "hamed", pairingCode, "BadPhone", phoneSignKey.ExportSubjectPublicKeyInfoPem(), null);
        var noEncRpc = new RelayRpcRequest("pair", null, null, null, JsonSerializer.Serialize(noEncPairBody, RelayJson.Options), NewNonce());
        var noEncResp = await (await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/rpc", noEncRpc, RelayJson.Options))
            .Content.ReadFromJsonAsync<RelayRpcResponse>(RelayJson.Options);
        Assert.Equal(400, noEncResp!.StatusCode);

        // 5b. Missing clientNonce MUST be rejected by Relay (HTTP 400)
        var missingNonceResp = await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/rpc",
            new RelayRpcRequest("pending", null, null, null, "{}", ""), RelayJson.Options);
        Assert.Equal(HttpStatusCode.BadRequest, missingNonceResp.StatusCode);

        // 5c. Valid pairing WITH P-256 ECIES encryption key & fresh clientNonce succeeds and returns signed response bound to clientNonce
        string pairNonce = NewNonce();
        var pairBody = new RelayPairRequest(
            "ABR", "hamed", pairingCode, "Pixel 9 Pro",
            phoneSignKey.ExportSubjectPublicKeyInfoPem(),
            Convert.ToBase64String(phoneEncKey.ExportSubjectPublicKeyInfo()));
        var pairRpc = new RelayRpcRequest("pair", null, null, null, JsonSerializer.Serialize(pairBody, RelayJson.Options), pairNonce);
        var pairHttpResp = await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/rpc", pairRpc, RelayJson.Options);
        Assert.Equal(HttpStatusCode.OK, pairHttpResp.StatusCode);

        var pairEnvelope = await pairHttpResp.Content.ReadFromJsonAsync<RelayRpcResponse>(RelayJson.Options);
        Assert.NotNull(pairEnvelope);
        Assert.Equal(200, pairEnvelope!.StatusCode);
        Assert.Equal(pairNonce, pairEnvelope.ClientNonce);
        string expectedPairCanon = RelayCrypto.BuildServerResponseCanonical(tenantId, pairNonce, "pair", "", 200, pairEnvelope.BodyJson);
        Assert.True(RelayCrypto.VerifyUtf8SignatureBase64(relayKeys.ServerSigningPublicKeySpkiDer, expectedPairCanon, pairEnvelope.ServerSignatureBase64!));

        var pairData = JsonSerializer.Deserialize<RelayPairResponse>(pairEnvelope.BodyJson, RelayJson.Options)!;
        Assert.Equal(relayKeys.ServerSigningKeyFingerprint, pairData.ServerKeyFingerprint);

        // 6. Register FCM token (forged rejected 401; real accepted 200)
        var badTokenReg = await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/push-token",
            new RegisterPushTokenRequest(pairData.DeviceRoutingId, "Zm9yZ2Vk", "android", "fcm-tok-bad"), RelayJson.Options);
        Assert.Equal(HttpStatusCode.Unauthorized, badTokenReg.StatusCode);

        var goodTokenReg = await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/push-token",
            new RegisterPushTokenRequest(pairData.DeviceRoutingId, pairData.RoutingSecret, "android", "fcm-tok-real-123"), RelayJson.Options);
        Assert.Equal(HttpStatusCode.OK, goodTokenReg.StatusCode);

        // 6b. Phone opens zero-knowledge wake-stream WebSocket to receive instant push notifications without Firebase
        using var phoneWakeWs = new System.Net.WebSockets.ClientWebSocket();
        phoneWakeWs.Options.SetRequestHeader("X-DG-Routing-Id", pairData.DeviceRoutingId);
        phoneWakeWs.Options.SetRequestHeader("X-DG-Routing-Secret", pairData.RoutingSecret);
        string wsWakeUrl = relayBaseUrl.Replace("http://", "ws://") + $"/v1/t/{tenantId}/wake-stream";
        await phoneWakeWs.ConnectAsync(new Uri(wsWakeUrl), cts.Token);

        // 7. RemoteDesktop push ALWAYS requires 2-digit number matching (even though rule has RequirePushNumberMatching=false)
        PushInitiationResult rdpInit;
        using (var scope = dcSp.CreateScope())
        {
            var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
            rdpInit = await orch.InitiatePushAsync(new PushInitiationRequest(
                "ABR", "hamed", "RDP-SRV-01", "10.0.5.22", LogonScenario.RemoteDesktop, "corr-e2e-rdp"));
        }
        Assert.True(rdpInit.Succeeded);
        Assert.True(rdpInit.RequireNumberMatch);
        Assert.Equal(2, rdpInit.MatchNumber.Length);

        // Confirm opaque wake arrived instantaneously over phone's wake-stream WebSocket (zero PII!)
        byte[] wakeBuf = new byte[1024];
        using var wakeRecvCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var wakeRes = await phoneWakeWs.ReceiveAsync(wakeBuf, wakeRecvCts.Token);
        string wakeMsg = Encoding.UTF8.GetString(wakeBuf, 0, wakeRes.Count);
        Assert.Contains("dg_wake", wakeMsg);
        Assert.Contains(rdpInit.ChallengeId.ToString("N"), wakeMsg);
        Assert.DoesNotContain("RDP-SRV-01", wakeMsg, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("hamed", wakeMsg, StringComparison.OrdinalIgnoreCase);

        // Confirm non-blocking wakeup also arrived at FCM IPushNotificationSender
        for (int i = 0; i < 30 && wakeCapture.Sent.Count == 0; i++) await Task.Delay(50);
        Assert.Single(wakeCapture.Sent);
        Assert.Equal(pairData.DeviceRoutingId, wakeCapture.Sent[0].Target.DeviceRoutingId);

        // 8. Phone fetches pending challenges -> strictly ECIES encrypted, server signature verified over clientNonce
        string pendNonce = NewNonce();
        var pendRpc = new RelayRpcRequest("pending", pairData.DeviceId.ToString(), pairData.DeviceBearerToken, null, "{}", pendNonce);
        var pendEnv = await (await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/rpc", pendRpc, RelayJson.Options))
            .Content.ReadFromJsonAsync<RelayRpcResponse>(RelayJson.Options);
        Assert.Equal(200, pendEnv!.StatusCode);
        Assert.Equal(pendNonce, pendEnv.ClientNonce);
        Assert.True(RelayCrypto.VerifyUtf8SignatureBase64(
            relayKeys.ServerSigningPublicKeySpkiDer,
            RelayCrypto.BuildServerResponseCanonical(tenantId, pendNonce, "pending", pairData.DeviceId.ToString(), 200, pendEnv.BodyJson),
            pendEnv.ServerSignatureBase64!));
        Assert.DoesNotContain("RDP-SRV-01", pendEnv.BodyJson, StringComparison.OrdinalIgnoreCase);

        var pendData = JsonSerializer.Deserialize<RelayPendingResponse>(pendEnv.BodyJson, RelayJson.Options)!;
        var item = Assert.Single(pendData.Challenges);
        var details = JsonSerializer.Deserialize<DecryptedChallengeDetails>(
            RelayCrypto.EciesDecrypt(phoneEncKey, item.EncryptedDetails, Encoding.UTF8.GetBytes($"{tenantId}|{item.ChallengeId:N}")),
            RelayJson.Options)!;
        Assert.Equal("RDP-SRV-01", details.MachineName);
        Assert.True(details.RequireNumberMatch);
        Assert.NotNull(details.MatchNumberChoices);
        Assert.Equal(3, details.MatchNumberChoices!.Count);
        Assert.Contains(rdpInit.MatchNumber, details.MatchNumberChoices);

        // Polling /pending a second time for the same challenge MUST return the exact persisted CSPRNG choices
        var pendEnvRepeat = await (await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/rpc", pendRpc with { ClientNonce = NewNonce() }, RelayJson.Options))
            .Content.ReadFromJsonAsync<RelayRpcResponse>(RelayJson.Options);
        var itemRepeat = Assert.Single(JsonSerializer.Deserialize<RelayPendingResponse>(pendEnvRepeat!.BodyJson, RelayJson.Options)!.Challenges);
        var detailsRepeat = JsonSerializer.Deserialize<DecryptedChallengeDetails>(
            RelayCrypto.EciesDecrypt(phoneEncKey, itemRepeat.EncryptedDetails, Encoding.UTF8.GetBytes($"{tenantId}|{itemRepeat.ChallengeId:N}")),
            RelayJson.Options)!;
        Assert.Equal(details.MatchNumberChoices, detailsRepeat.MatchNumberChoices);

        // Approve RDP with the 2-digit match number
        string rdpApproveSig = RelayCrypto.SignUtf8DerBase64(phoneSignKey,
            RelayCrypto.BuildApprovalPayloadV2(tenantId, details.ChallengeId, details.ChallengeNonce, rdpInit.MatchNumber, approved: true));
        var approveRpc = new RelayRpcRequest("respond", pairData.DeviceId.ToString(), pairData.DeviceBearerToken, null,
            JsonSerializer.Serialize(new RelayRespondRequest(details.ChallengeId, true, rdpInit.MatchNumber, rdpApproveSig, false), RelayJson.Options),
            NewNonce());
        var approveResp = await (await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/rpc", approveRpc, RelayJson.Options))
            .Content.ReadFromJsonAsync<RelayRpcResponse>(RelayJson.Options);
        Assert.Equal(200, approveResp!.StatusCode);

        using (var scope = dcSp.CreateScope())
        {
            var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
            var status = await orch.GetPushStatusAsync(details.ChallengeId, "RDP-SRV-01");
            Assert.Equal(PushChallengeStatus.Approved, status.Status);
            Assert.False(string.IsNullOrWhiteSpace(status.DecisionToken));
        }

        // 9. Local WorkstationUnlock with explicit opt-out rule allows One-Tap (empty matchNumber)
        PushInitiationResult unlockInit;
        using (var scope = dcSp.CreateScope())
        {
            var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
            unlockInit = await orch.InitiatePushAsync(new PushInitiationRequest(
                "ABR", "hamed", "LAPTOP-01", "", LogonScenario.WorkstationUnlock, "corr-e2e-unlock"));
        }
        Assert.True(unlockInit.Succeeded);
        Assert.False(unlockInit.RequireNumberMatch);
        Assert.Equal(string.Empty, unlockInit.MatchNumber);

        // 10. Fraud report MUST NOT shorten an existing longer lockout (60m lockout preserved!)
        DateTimeOffset longLockout = DateTimeOffset.UtcNow.AddMinutes(60);
        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var user = await db.Users.FirstAsync(u => u.SamAccountName == "hamed");
            user.LockoutUntilUtc = longLockout;
            await db.SaveChangesAsync();
        }

        var pend2 = JsonSerializer.Deserialize<RelayPendingResponse>(
            (await (await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/rpc", pendRpc with { ClientNonce = NewNonce() }, RelayJson.Options))
                .Content.ReadFromJsonAsync<RelayRpcResponse>(RelayJson.Options))!.BodyJson, RelayJson.Options)!;
        var item2 = Assert.Single(pend2.Challenges);
        var details2 = JsonSerializer.Deserialize<DecryptedChallengeDetails>(
            RelayCrypto.EciesDecrypt(phoneEncKey, item2.EncryptedDetails, Encoding.UTF8.GetBytes($"{tenantId}|{item2.ChallengeId:N}")),
            RelayJson.Options)!;

        string fraudSig = RelayCrypto.SignUtf8DerBase64(phoneSignKey,
            RelayCrypto.BuildApprovalPayloadV2(tenantId, details2.ChallengeId, details2.ChallengeNonce, "", approved: false, fraudReported: true));
        var fraudRpc = new RelayRpcRequest("respond", pairData.DeviceId.ToString(), pairData.DeviceBearerToken, null,
            JsonSerializer.Serialize(new RelayRespondRequest(details2.ChallengeId, false, "", fraudSig, FraudReported: true), RelayJson.Options),
            NewNonce());
        var fraudResp = await (await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/rpc", fraudRpc, RelayJson.Options))
            .Content.ReadFromJsonAsync<RelayRpcResponse>(RelayJson.Options);
        Assert.Equal(200, fraudResp!.StatusCode);

        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            Assert.True(await db.AuditEvents.AnyAsync(a => a.EventType == "SecurityAlert_PushFraudReported"));
            var user = await db.Users.AsNoTracking().FirstAsync(u => u.SamAccountName == "hamed");
            // Existing 60-minute lockout MUST NOT have been shortened to 5 minutes!
            Assert.NotNull(user.LockoutUntilUtc);
            Assert.True(user.LockoutUntilUtc!.Value >= longLockout.AddSeconds(-2),
                $"Expected lockout >= {longLockout:O}, got {user.LockoutUntilUtc:O}");
        }

        // 11. Unregistered FCM token eviction test
        wakeCapture.SimulateUnregistered = true;
        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var user = await db.Users.FirstAsync(u => u.SamAccountName == "hamed");
            user.LockoutUntilUtc = null;
            await db.SaveChangesAsync();

            var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
            var init3 = await orch.InitiatePushAsync(new PushInitiationRequest(
                "ABR", "hamed", "LAPTOP-01", "", LogonScenario.WorkstationUnlock, "corr-e2e-evict"));
            Assert.True(init3.Succeeded);
        }
        for (int i = 0; i < 30 && tokenStore.Get(pairData.DeviceRoutingId) is not null; i++) await Task.Delay(50);
        Assert.Null(tokenStore.Get(pairData.DeviceRoutingId));

        // Clean shutdown
        cts.Cancel();
        await connector.StopAsync(CancellationToken.None);
        await relayApp.StopAsync();
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(tempDir, recursive: true); } catch { }
    }

    [Fact]
    public async Task WebPushCrypto_VapidJwt_SsrfGuard_And410Eviction_WorkEndToEnd()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "dg-webpush-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        string vapidPath = Path.Combine(tempDir, "vapid.key.json");

        try
        {
            var opts = new RelayOptions
            {
                TenantId = "corp-pwa",
                VapidKeyPath = vapidPath,
                VapidSubject = "mailto:secops@corp.example"
            };

            // 1. VAPID keypair generates, persists, reloads identically, and signs valid ES256 (P1363) JWT
            string pub1;
            string jwt;
            using (var v1 = new VapidKeyStore(opts))
            {
                pub1 = v1.PublicKeyBase64Url;
                Assert.Equal(65, v1.UncompressedPublicKeyBytes.Length);
                Assert.Equal(0x04, v1.UncompressedPublicKeyBytes[0]);
                jwt = v1.CreateVapidJwt("https://web.push.apple.com");
            }
            using (var v2 = new VapidKeyStore(opts))
            {
                Assert.Equal(pub1, v2.PublicKeyBase64Url);
                string[] parts = jwt.Split('.');
                Assert.Equal(3, parts.Length);
                byte[] sig = RelayCrypto.Base64UrlDecode(parts[2]);
                Assert.Equal(64, sig.Length); // RFC 8292 ES256 uses 64-byte IEEE P1363 signature

                // Verify JWT signature against uncompressed public key
                var pubParams = new ECParameters
                {
                    Curve = ECCurve.NamedCurves.nistP256,
                    Q = new ECPoint
                    {
                        X = v2.UncompressedPublicKeyBytes[1..33],
                        Y = v2.UncompressedPublicKeyBytes[33..65]
                    }
                };
                using var verifyKey = ECDsa.Create(pubParams);
                Assert.True(verifyKey.VerifyData(
                    Encoding.UTF8.GetBytes($"{parts[0]}.{parts[1]}"),
                    sig,
                    HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
            }

            // 2. RFC 8291 aes128gcm round-trip encryption & decryption
            using var subscriberEcdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            string p256dh = RelayCrypto.Base64UrlEncode(WebPushCrypto.ExportUncompressedPoint(subscriberEcdh));
            byte[] authBytes = RandomNumberGenerator.GetBytes(16);
            string auth = RelayCrypto.Base64UrlEncode(authBytes);
            string wakeJson = """{"type":"dg_wake","challengeId":"0123456789abcdef0123456789abcdef","expiresAtUtc":"2026-12-28T10:00:00Z"}""";

            byte[] encrypted = WebPushCrypto.EncryptAes128Gcm(p256dh, auth, Encoding.UTF8.GetBytes(wakeJson));
            byte[] decrypted = WebPushCrypto.DecryptAes128Gcm(subscriberEcdh, authBytes, encrypted);
            Assert.Equal(wakeJson, Encoding.UTF8.GetString(decrypted));

            // 3. SSRF defense: allow genuine Apple/Google/Mozilla/Windows push hosts; block internal/arbitrary hosts & private IPs
            string appleSub = JsonSerializer.Serialize(new WebPushSubscriptionPayload("https://web.push.apple.com/QAbc123", p256dh, auth), RelayJson.Options);
            Assert.True(WebPushNotificationSender.TryParseAndValidateSubscription(appleSub, opts, out _, out _));

            string fcmSub = JsonSerializer.Serialize(new WebPushSubscriptionPayload("https://fcm.googleapis.com/fcm/send/abc", p256dh, auth), RelayJson.Options);
            Assert.True(WebPushNotificationSender.TryParseAndValidateSubscription(fcmSub, opts, out _, out _));

            string ssrfLocal = JsonSerializer.Serialize(new WebPushSubscriptionPayload("http://127.0.0.1:8489/internal/status", p256dh, auth), RelayJson.Options);
            Assert.False(WebPushNotificationSender.TryParseAndValidateSubscription(ssrfLocal, opts, out _, out _));

            string ssrfMeta = JsonSerializer.Serialize(new WebPushSubscriptionPayload("https://169.254.169.254/latest/meta-data", p256dh, auth), RelayJson.Options);
            Assert.False(WebPushNotificationSender.TryParseAndValidateSubscription(ssrfMeta, opts, out _, out _));

            string ssrfEvil = JsonSerializer.Serialize(new WebPushSubscriptionPayload("https://attacker.example.com/push", p256dh, auth), RelayJson.Options);
            Assert.False(WebPushNotificationSender.TryParseAndValidateSubscription(ssrfEvil, opts, out _, out _));

            Assert.True(WebPushNotificationSender.IsBlockedPrivateOrLocalIp(IPAddress.Loopback));
            Assert.True(WebPushNotificationSender.IsBlockedPrivateOrLocalIp(IPAddress.Parse("10.0.0.1")));
            Assert.True(WebPushNotificationSender.IsBlockedPrivateOrLocalIp(IPAddress.Parse("169.254.169.254")));
            Assert.True(WebPushNotificationSender.IsBlockedPrivateOrLocalIp(IPAddress.Parse("100.64.12.34")));
            Assert.False(WebPushNotificationSender.IsBlockedPrivateOrLocalIp(IPAddress.Parse("17.253.144.10")));

            // 4. Live WebPushNotificationSender delivers encrypted aes128gcm + VAPID header & detects HTTP 410 Gone
            using var vapid = new VapidKeyStore(opts);
            byte[]? capturedBody = null;
            string? capturedAuth = null;
            HttpStatusCode nextStatus = HttpStatusCode.Created;

            var stubHandler = new StubHttpMessageHandler(async req =>
            {
                capturedAuth = req.Headers.GetValues("Authorization").FirstOrDefault();
                capturedBody = await req.Content!.ReadAsByteArrayAsync();
                return new HttpResponseMessage(nextStatus);
            });

            using var sender = new WebPushNotificationSender(vapid, opts, NullLogger<WebPushNotificationSender>.Instance, stubHandler);
            var stored = new StoredPushToken("route-ios-1", "webpush", appleSub, DateTimeOffset.UtcNow);
            var wake = new PushWakeMessage("route-ios-1", Guid.NewGuid(), DateTimeOffset.UtcNow.AddSeconds(60));

            var okRes = await sender.SendWakeupAsync(stored, wake);
            Assert.True(okRes.Sent);
            Assert.False(okRes.TokenUnregistered);
            Assert.NotNull(capturedAuth);
            Assert.StartsWith("vapid t=", capturedAuth!);
            Assert.Contains($"k={vapid.PublicKeyBase64Url}", capturedAuth!);
            Assert.NotNull(capturedBody);

            // Decrypt the exact HTTP body captured from WebPushNotificationSender and verify zero PII!
            string plainDelivered = Encoding.UTF8.GetString(WebPushCrypto.DecryptAes128Gcm(subscriberEcdh, authBytes, capturedBody!));
            Assert.Contains("dg_wake", plainDelivered);
            Assert.Contains(wake.ChallengeId.ToString("N"), plainDelivered);

            // HTTP 410 Gone signals TokenUnregistered = true for automatic eviction
            nextStatus = HttpStatusCode.Gone;
            var goneRes = await sender.SendWakeupAsync(stored, wake);
            Assert.False(goneRes.Sent);
            Assert.True(goneRes.TokenUnregistered);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    private sealed class StubHttpMessageHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            handler(request);
    }

    private sealed class StubAdService(AdUserInfo? user) : IActiveDirectoryService
    {
        public Task<AdUserInfo?> ResolveUserAsync(string domain, string username, CancellationToken ct = default) =>
            Task.FromResult(user);
    }

    private sealed class ThrowingAdService : IActiveDirectoryService
    {
        public Task<AdUserInfo?> ResolveUserAsync(string domain, string username, CancellationToken ct = default) =>
            throw new InvalidOperationException("Simulated AD LDAP outage");
    }

    private sealed class RecordingPushSender : IPushNotificationSender
    {
        public bool IsConfigured => true;
        public string ProviderName => "TestRecorder";
        public bool SimulateUnregistered { get; set; }
        public List<(StoredPushToken Target, PushWakeMessage Wake)> Sent { get; } = [];

        public Task<PushWakeupDeliveryResult> SendWakeupAsync(StoredPushToken target, PushWakeMessage wake, CancellationToken ct = default)
        {
            Sent.Add((target, wake));
            return Task.FromResult(new PushWakeupDeliveryResult(!SimulateUnregistered, TokenUnregistered: SimulateUnregistered));
        }
    }
}
