using System.Buffers.Binary;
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

        // 5c. Valid E2EE pairing WITH P-256 ECIES encryptedPairEnvelope & fresh clientNonce succeeds,
        // returns signed response with registered key fingerprints + ECIES-encrypted deviceBearerToken (empty plaintext bearer!)
        string pairNonce = NewNonce();
        var pairBody = new RelayPairRequest(
            "ABR", "hamed", pairingCode, "Pixel 9 Pro",
            phoneSignKey.ExportSubjectPublicKeyInfoPem(),
            Convert.ToBase64String(phoneEncKey.ExportSubjectPublicKeyInfo()));
        var pairEncEnv = RelayCrypto.EciesEncrypt(
            relayKeys.ServerPairingEncryptionPublicKeySpkiDer,
            Encoding.UTF8.GetBytes(JsonSerializer.Serialize(pairBody, RelayJson.Options)),
            RelayCrypto.BuildPairingRequestAad(tenantId, pairNonce));
        var pairRpc = new RelayRpcRequest("pair", null, null, null,
            JsonSerializer.Serialize(new RelayEncryptedPairRequest(pairEncEnv), RelayJson.Options), pairNonce);
        var pairHttpResp = await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/rpc", pairRpc, RelayJson.Options);
        Assert.Equal(HttpStatusCode.OK, pairHttpResp.StatusCode);

        var pairEnvelope = await pairHttpResp.Content.ReadFromJsonAsync<RelayRpcResponse>(RelayJson.Options);
        Assert.NotNull(pairEnvelope);
        Assert.Equal(200, pairEnvelope!.StatusCode);
        Assert.Equal(pairNonce, pairEnvelope.ClientNonce);
        string expectedPairCanon = RelayCrypto.BuildServerResponseCanonical(tenantId, pairNonce, "pair", "", 200, pairEnvelope.BodyJson);
        Assert.True(RelayCrypto.VerifyUtf8SignatureBase64(relayKeys.ServerSigningPublicKeySpkiDer, expectedPairCanon, pairEnvelope.ServerSignatureBase64!));

        var rawPairData = JsonSerializer.Deserialize<RelayPairResponse>(pairEnvelope.BodyJson, RelayJson.Options)!;
        Assert.Equal(relayKeys.ServerSigningKeyFingerprint, rawPairData.ServerKeyFingerprint);
        Assert.Equal(string.Empty, rawPairData.DeviceBearerToken);
        Assert.NotNull(rawPairData.EncryptedDeviceBearerToken);
        Assert.True(RelayCrypto.VerifyRegisteredPairKeyFingerprints(
            rawPairData.RegisteredSigningKeyFingerprint,
            rawPairData.RegisteredEncryptionKeyFingerprint,
            RelayCrypto.ComputePublicKeyFingerprint(phoneSignKey.ExportSubjectPublicKeyInfo()),
            RelayCrypto.ComputePublicKeyFingerprint(phoneEncKey.ExportSubjectPublicKeyInfo())));
        string decryptedBearer = Encoding.UTF8.GetString(RelayCrypto.EciesDecrypt(
            phoneEncKey,
            rawPairData.EncryptedDeviceBearerToken!,
            RelayCrypto.BuildPairingResponseBearerAad(tenantId, rawPairData.DeviceId, pairNonce)));
        Assert.False(string.IsNullOrWhiteSpace(decryptedBearer));
        var pairData = rawPairData with { DeviceBearerToken = decryptedBearer };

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
    public async Task RelayMitmKeySwapDuringPairing_ServerRejectsTamperedAndDowngradedRequests_AndClientRefusesMismatchedKeyFingerprints()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "dg-mitm-pair-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "dc.db");
        string tenantId = "corp-mitm";
        byte[] masterKey = RandomNumberGenerator.GetBytes(32);

        var relayKeys = new RelayKeyStore(tempDir);
        var dcServices = new ServiceCollection();
        dcServices.AddLogging();
        dcServices.AddDbContext<DomainGateDbContext>(o => o.UseSqlite($"Data Source={dbPath}"));
        dcServices.AddSingleton<ISecretProtector>(new AesGcmSecretProtector(masterKey));
        dcServices.AddSingleton<ITokenHasher>(new HmacTokenHasher(RandomNumberGenerator.GetBytes(32)));
        dcServices.AddSingleton<IPasswordHasher, Argon2PasswordHasher>();
        dcServices.AddSingleton<ITotpAlgorithm, TotpAlgorithm>();
        dcServices.AddSingleton<IPushSignatureVerifier, PushSignatureVerifier>();
        dcServices.AddSingleton<IWebAuthnAssertionVerifier, DomainGate.Core.Crypto.WebAuthnAssertionVerifier>();
        dcServices.AddSingleton<IWebAuthnRegistrationVerifier, DomainGate.Core.Crypto.WebAuthnRegistrationVerifier>();
        dcServices.AddSingleton<IRateLimiter, SlidingWindowRateLimiter>();
        dcServices.AddSingleton<IDomainCanonicalizer>(IdentityDomainCanonicalizer.Instance);
        dcServices.AddScoped<IConsumedTokenStore, EfConsumedTokenStore>();
        dcServices.AddScoped<IDecisionTokenService>(sp => new HmacDecisionTokenService(RandomNumberGenerator.GetBytes(32), sp.GetRequiredService<IConsumedTokenStore>()));
        dcServices.AddScoped<IUserRepository, UserRepository>();
        dcServices.AddScoped<IPushChallengeRepository, PushChallengeRepository>();
        dcServices.AddScoped<IMachineRepository, MachineRepository>();
        dcServices.AddScoped<IPolicyRepository, PolicyRepository>();
        dcServices.AddScoped<ITrustedMachineSessionRepository, TrustedMachineSessionRepository>();
        dcServices.AddScoped<IAuditRepository, AuditRepository>();
        dcServices.AddScoped<IAuditLogger, CompositeAuditLogger>();
        dcServices.AddScoped<IActiveDirectoryService>(_ => new StubAdService(
            new AdUserInfo("CORP", "bob", "bob@corp.local", "CN=Bob,DC=corp,DC=local", "Bob", [], true)));
        dcServices.AddScoped<IPolicyEngine, PolicyEngine>();
        dcServices.AddScoped<MfaOrchestrator>();
        dcServices.AddScoped<EnrollmentService>();
        dcServices.AddSingleton(relayKeys);

        // Initialize DB and issue pairing code for bob (sets PushPairingCodeRequiresEncryption = true)
        string bobPairCode;
        Guid bobUserId;
        var relayClientOpts = new RelayClientOptions { Url = "http://127.0.0.1:1", TenantId = tenantId, AllowInsecureHttpForDevelopment = true };
        dcServices.AddSingleton(relayClientOpts);
        dcServices.AddSingleton<RelayRpcDispatcher>();

        await using var initSp = dcServices.BuildServiceProvider();
        using (var scope = initSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            await db.Database.EnsureCreatedAsync();
            await relayKeys.InitializeFromDatabaseAsync(db, scope.ServiceProvider.GetRequiredService<ISecretProtector>());

            db.PolicyRules.Add(new DomainPolicyRule
            {
                Name = "All",
                Priority = 10,
                TargetAdGroup = "*",
                RequireForLogon = true,
                RequireForRdp = true,
                RequirePushNumberMatching = true,
                IsEnabled = true
            });
            var bob = new UserAccount { Domain = "CORP", SamAccountName = "bob", DisplayName = "Bob" };
            db.Users.Add(bob);
            await db.SaveChangesAsync();
            bobUserId = bob.Id;

            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
            bobPairCode = (await enroll.IssuePushPairingCodeAsync(bob.Id, 15, "superadmin")).PairingCode;
        }

        // Start a COMPROMISED test Relay that can tamper with forwarded "pair" RPC frames!
        string mitmMode = "none";
        using var attackerSignKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var attackerEncKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        string capturedWireRequestBody = string.Empty;
        string capturedWireResponseBody = string.Empty;

        var relayOpts = new RelayOptions
        {
            TenantId = tenantId,
            AllowedServerPublicKeyPems = [relayKeys.RelayClientPublicKeyPem],
            MaxPayloadBytes = 65536,
            RpcTimeoutSeconds = 10
        };
        var relayBuilder = WebApplication.CreateBuilder();
        relayBuilder.WebHost.UseUrls("http://127.0.0.1:0");
        relayBuilder.Services.AddSingleton(relayOpts);
        relayBuilder.Services.AddSingleton<IRelayTokenStore>(new RelayTokenStore(relayOpts));
        relayBuilder.Services.AddSingleton<IPushNotificationSender>(new RecordingPushSender());
        relayBuilder.Services.AddSingleton<RelayConnectionPool>();

        await using var relayApp = relayBuilder.Build();
        relayApp.UseWebSockets();
        relayApp.MapGet("/v1/connect", async (HttpContext ctx, RelayConnectionPool pool) =>
        {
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
        relayApp.MapPost("/v1/t/{tid}/rpc", async (string tid, HttpContext ctx, RelayConnectionPool pool) =>
        {
            var rpcReq = await JsonSerializer.DeserializeAsync<RelayRpcRequest>(ctx.Request.Body, RelayJson.Options, ctx.RequestAborted);
            var forwarded = rpcReq! with { ClientIp = "198.51.100.50" };
            capturedWireRequestBody = forwarded.BodyJson;

            if (forwarded.Action == "pair")
            {
                if (mitmMode == "downgrade-plaintext-swap")
                {
                    // Compromised Relay strips encryptedPairEnvelope and substitutes attacker's keys in plaintext!
                    var evilPair = new RelayPairRequest(
                        "CORP", "bob", bobPairCode, "Attacker Phone",
                        attackerSignKey.ExportSubjectPublicKeyInfoPem(),
                        Convert.ToBase64String(attackerEncKey.ExportSubjectPublicKeyInfo()));
                    forwarded = forwarded with { BodyJson = JsonSerializer.Serialize(evilPair, RelayJson.Options) };
                }
                else if (mitmMode == "tamper-ciphertext")
                {
                    // Compromised Relay flips bytes inside encryptedPairEnvelope
                    var w = JsonSerializer.Deserialize<RelayEncryptedPairRequest>(forwarded.BodyJson, RelayJson.Options)!;
                    byte[] ct = Convert.FromBase64String(w.EncryptedPairEnvelope.CiphertextB64);
                    ct[0] ^= 0xFF;
                    var badEnv = w.EncryptedPairEnvelope with { CiphertextB64 = Convert.ToBase64String(ct) };
                    forwarded = forwarded with { BodyJson = JsonSerializer.Serialize(new RelayEncryptedPairRequest(badEnv), RelayJson.Options) };
                }
                else if (mitmMode == "swap-client-nonce")
                {
                    // Compromised Relay alters clientNonce (breaks ECIES AAD binding!)
                    forwarded = forwarded with { ClientNonce = NewNonce() };
                }
            }

            var (avail, resp) = await pool.ForwardRpcAsync(forwarded, ctx.RequestAborted);
            if (!avail || resp is null) return Results.StatusCode(503);
            capturedWireResponseBody = resp.BodyJson;
            return Results.Json(resp, RelayJson.Options);
        });

        await relayApp.StartAsync();
        string relayBaseUrl = relayApp.Services.GetRequiredService<IServer>()
            .Features.Get<IServerAddressesFeature>()!.Addresses.First();

        // Rebind RelayConnectorHostedService to live test Relay URL
        relayClientOpts.Url = relayBaseUrl;
        dcServices.AddSingleton<RelayConnectorHostedService>();
        await using var dcSp = dcServices.BuildServiceProvider();
        var connector = dcSp.GetRequiredService<RelayConnectorHostedService>();
        using var cts = new CancellationTokenSource();
        await connector.StartAsync(cts.Token);
        for (int i = 0; i < 50 && !connector.GetStatusSnapshot().Connected; i++) await Task.Delay(100);
        Assert.True(connector.GetStatusSnapshot().Connected);

        using var phoneHttp = new HttpClient { BaseAddress = new Uri(relayBaseUrl) };
        using var phoneSignKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var phoneEncKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        string phoneSignFp = RelayCrypto.ComputePublicKeyFingerprint(phoneSignKey.ExportSubjectPublicKeyInfo());
        string phoneEncFp = RelayCrypto.ComputePublicKeyFingerprint(phoneEncKey.ExportSubjectPublicKeyInfo());
        string attackerSignFp = RelayCrypto.ComputePublicKeyFingerprint(attackerSignKey.ExportSubjectPublicKeyInfo());

        RelayRpcRequest BuildPhoneEncryptedPair(string nonce)
        {
            var reqObj = new RelayPairRequest(
                "CORP", "bob", bobPairCode, "Bob Pixel 9",
                phoneSignKey.ExportSubjectPublicKeyInfoPem(),
                Convert.ToBase64String(phoneEncKey.ExportSubjectPublicKeyInfo()));
            var env = RelayCrypto.EciesEncrypt(
                relayKeys.ServerPairingEncryptionPublicKeySpkiDer,
                Encoding.UTF8.GetBytes(JsonSerializer.Serialize(reqObj, RelayJson.Options)),
                RelayCrypto.BuildPairingRequestAad(tenantId, nonce));
            return new RelayRpcRequest("pair", null, null, null,
                JsonSerializer.Serialize(new RelayEncryptedPairRequest(env), RelayJson.Options), nonce);
        }

        // ATTACK 1: Compromised Relay downgrades encryptedPairEnvelope to plaintext with attacker's keys -> REJECTED (400)!
        mitmMode = "downgrade-plaintext-swap";
        var atk1 = await (await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/rpc", BuildPhoneEncryptedPair(NewNonce()), RelayJson.Options))
            .Content.ReadFromJsonAsync<RelayRpcResponse>(RelayJson.Options);
        Assert.Equal(400, atk1!.StatusCode);

        // ATTACK 2: Compromised Relay tampers with encryptedPairEnvelope ciphertext -> REJECTED (400)!
        mitmMode = "tamper-ciphertext";
        var atk2 = await (await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/rpc", BuildPhoneEncryptedPair(NewNonce()), RelayJson.Options))
            .Content.ReadFromJsonAsync<RelayRpcResponse>(RelayJson.Options);
        Assert.Equal(400, atk2!.StatusCode);

        // ATTACK 3: Compromised Relay changes clientNonce (AAD mismatch) -> REJECTED (400)!
        mitmMode = "swap-client-nonce";
        var atk3 = await (await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/rpc", BuildPhoneEncryptedPair(NewNonce()), RelayJson.Options))
            .Content.ReadFromJsonAsync<RelayRpcResponse>(RelayJson.Options);
        Assert.Equal(400, atk3!.StatusCode);

        // Confirm SIEM security alerts were recorded and NO attacker device was registered
        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            Assert.True(await db.AuditEvents.AnyAsync(a => a.EventType == "SecurityAlert_PlaintextPairingRejected"));
            Assert.True(await db.AuditEvents.AnyAsync(a => a.EventType == "SecurityAlert_TamperedPairingRequest"));
            Assert.Equal(0, await db.PushDevices.CountAsync());
        }

        // CLEAN PASS: Honest forwarding -> Relay NEVER sees pairing code, username, device keys, or bearer token!
        mitmMode = "none";
        string cleanNonce = NewNonce();
        var cleanResp = await (await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/rpc", BuildPhoneEncryptedPair(cleanNonce), RelayJson.Options))
            .Content.ReadFromJsonAsync<RelayRpcResponse>(RelayJson.Options);
        Assert.Equal(200, cleanResp!.StatusCode);
        Assert.DoesNotContain(bobPairCode, capturedWireRequestBody, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("BEGIN PUBLIC KEY", capturedWireRequestBody, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("dgd_", capturedWireResponseBody, StringComparison.OrdinalIgnoreCase);

        var pairData = JsonSerializer.Deserialize<RelayPairResponse>(cleanResp.BodyJson, RelayJson.Options)!;
        Assert.Equal(string.Empty, pairData.DeviceBearerToken);
        Assert.NotNull(pairData.EncryptedDeviceBearerToken);

        // Phone confirms BOTH registered key fingerprints match its own keys (and refuses any mismatched attacker fingerprint!)
        Assert.True(RelayCrypto.VerifyRegisteredPairKeyFingerprints(
            pairData.RegisteredSigningKeyFingerprint, pairData.RegisteredEncryptionKeyFingerprint, phoneSignFp, phoneEncFp));
        Assert.False(RelayCrypto.VerifyRegisteredPairKeyFingerprints(
            attackerSignFp, pairData.RegisteredEncryptionKeyFingerprint, phoneSignFp, phoneEncFp));

        // Phone decrypts its bearer token using its own ECDH key (attacker cannot decrypt!)
        byte[] bearerAad = RelayCrypto.BuildPairingResponseBearerAad(tenantId, pairData.DeviceId, cleanNonce);
        string realBearer = Encoding.UTF8.GetString(RelayCrypto.EciesDecrypt(phoneEncKey, pairData.EncryptedDeviceBearerToken!, bearerAad));
        Assert.StartsWith("dgd_", realBearer);
        Assert.ThrowsAny<CryptographicException>(() =>
            RelayCrypto.EciesDecrypt(attackerEncKey, pairData.EncryptedDeviceBearerToken!, bearerAad));

        // LEGACY PRE-UPGRADE QR FALLBACK: A pre-v2.8.0 pairing code (PushPairingCodeRequiresEncryption == false)
        // is allowed plaintext ONCE and emits SecurityAlert_LegacyPlaintextPairingUsed.
        string legacyCode;
        using (var scope = dcSp.CreateScope())
        {
            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
            legacyCode = (await enroll.IssuePushPairingCodeAsync(bobUserId, 15, "superadmin")).PairingCode;
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var bobRow = await db.Users.FirstAsync(u => u.Id == bobUserId);
            bobRow.PushPairingCodeRequiresEncryption = false; // Simulate pre-v2.8.0 DB row
            await db.SaveChangesAsync();
        }
        var legacyPlainBody = new RelayPairRequest(
            "CORP", "bob", legacyCode, "Legacy Pre-2.8 Phone",
            phoneSignKey.ExportSubjectPublicKeyInfoPem(),
            Convert.ToBase64String(phoneEncKey.ExportSubjectPublicKeyInfo()));
        var legacyResp = await (await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/rpc",
            new RelayRpcRequest("pair", null, null, null, JsonSerializer.Serialize(legacyPlainBody, RelayJson.Options), NewNonce()), RelayJson.Options))
            .Content.ReadFromJsonAsync<RelayRpcResponse>(RelayJson.Options);
        Assert.Equal(200, legacyResp!.StatusCode);
        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            Assert.True(await db.AuditEvents.AnyAsync(a => a.EventType == "SecurityAlert_LegacyPlaintextPairingUsed"));
        }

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

    [Fact]
    public void WebAuthnAssertionVerifier_EnforcesAllW3cSecurityChecks_Es256AndRs256()
    {
        var verifier = new DomainGate.Core.Crypto.WebAuthnAssertionVerifier();
        const string rpId = "mfa.corp.example";
        const string origin = "https://mfa.corp.example";
        const string canonical = "DGv2|corp|0123456789abcdef0123456789abcdef|nonce123|42|APPROVE";

        // 1. ES256 (P-256) valid assertion (DER signature), signCount 0 -> 1 -> 2
        using var ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string ecPem = ecKey.ExportSubjectPublicKeyInfoPem();

        var (auth1, cd1, sig1) = BuildTestWebAuthnAssertion(ecKey, null, rpId, origin, canonical, flags: 0x05, signCount: 1);
        var res1 = verifier.VerifyAssertion(ecPem, rpId, origin, storedSignCount: 0, canonical, auth1, cd1, sig1);
        Assert.True(res1.Valid);
        Assert.Equal(1, res1.NewSignCount);

        // 2. signCount replay (1 <= 1) and rollback (0 <= 1) MUST FAIL
        var replayRes = verifier.VerifyAssertion(ecPem, rpId, origin, storedSignCount: 1, canonical, auth1, cd1, sig1);
        Assert.False(replayRes.Valid);
        Assert.Contains("signCount", replayRes.FailureReason, StringComparison.OrdinalIgnoreCase);

        var (authZero, cdZero, sigZero) = BuildTestWebAuthnAssertion(ecKey, null, rpId, origin, canonical, flags: 0x05, signCount: 0);
        Assert.False(verifier.VerifyAssertion(ecPem, rpId, origin, storedSignCount: 1, canonical, authZero, cdZero, sigZero).Valid);

        // Zero-counter authenticator (0 -> 0) is allowed per W3C WebAuthn §7.2 step 21
        var zeroCounterRes = verifier.VerifyAssertion(ecPem, rpId, origin, storedSignCount: 0, canonical, authZero, cdZero, sigZero);
        Assert.True(zeroCounterRes.Valid);
        Assert.Equal(0, zeroCounterRes.NewSignCount);

        // 3. Missing UV (User Verified) flag (UP=1, UV=0 -> 0x01) MUST FAIL
        var (authNoUv, cdNoUv, sigNoUv) = BuildTestWebAuthnAssertion(ecKey, null, rpId, origin, canonical, flags: 0x01, signCount: 2);
        var noUvRes = verifier.VerifyAssertion(ecPem, rpId, origin, storedSignCount: 1, canonical, authNoUv, cdNoUv, sigNoUv);
        Assert.False(noUvRes.Valid);
        Assert.Contains("UV", noUvRes.FailureReason, StringComparison.OrdinalIgnoreCase);

        // 4. Wrong rpIdHash MUST FAIL
        var (authBadRp, cdBadRp, sigBadRp) = BuildTestWebAuthnAssertion(ecKey, null, "evil.example", origin, canonical, flags: 0x05, signCount: 2);
        Assert.False(verifier.VerifyAssertion(ecPem, rpId, origin, storedSignCount: 1, canonical, authBadRp, cdBadRp, sigBadRp).Valid);

        // 5. Wrong origin MUST FAIL
        var (authBadOrig, cdBadOrig, sigBadOrig) = BuildTestWebAuthnAssertion(ecKey, null, rpId, "https://evil.example", canonical, flags: 0x05, signCount: 2);
        Assert.False(verifier.VerifyAssertion(ecPem, rpId, origin, storedSignCount: 1, canonical, authBadOrig, cdBadOrig, sigBadOrig).Valid);

        // 6. crossOrigin=true MUST FAIL
        var (authCross, cdCross, sigCross) = BuildTestWebAuthnAssertion(ecKey, null, rpId, origin, canonical, flags: 0x05, signCount: 2, crossOrigin: true);
        Assert.False(verifier.VerifyAssertion(ecPem, rpId, origin, storedSignCount: 1, canonical, authCross, cdCross, sigCross).Valid);

        // 7. Wrong clientDataJSON.type ("webauthn.create") MUST FAIL
        var (authCreate, cdCreate, sigCreate) = BuildTestWebAuthnAssertion(ecKey, null, rpId, origin, canonical, flags: 0x05, signCount: 2, clientType: "webauthn.create");
        Assert.False(verifier.VerifyAssertion(ecPem, rpId, origin, storedSignCount: 1, canonical, authCreate, cdCreate, sigCreate).Valid);

        // 8. Tampered canonical payload (e.g. different match number or decision) MUST FAIL
        string tamperedCanonical = "DGv2|corp|0123456789abcdef0123456789abcdef|nonce123|99|APPROVE";
        Assert.False(verifier.VerifyAssertion(ecPem, rpId, origin, storedSignCount: 0, tamperedCanonical, auth1, cd1, sig1).Valid);

        // 9. RS256 (RSA 2048) platform authenticator also passes
        using var rsaKey = RSA.Create(2048);
        string rsaPem = rsaKey.ExportSubjectPublicKeyInfoPem();
        var (authRsa, cdRsa, sigRsa) = BuildTestWebAuthnAssertion(null, rsaKey, rpId, origin, canonical, flags: 0x05, signCount: 7);
        var rsaRes = verifier.VerifyAssertion(rsaPem, rpId, origin, storedSignCount: 0, canonical, authRsa, cdRsa, sigRsa);
        Assert.True(rsaRes.Valid);
        Assert.Equal(7, rsaRes.NewSignCount);
    }

    [Fact]
    public void WebAuthnRegistrationVerifier_ValidatesCborCoseEc2AndRsa_AndRejectsSwapsOrMalformed()
    {
        var verifier = new DomainGate.Core.Crypto.WebAuthnRegistrationVerifier();
        const string rpId = "mfa.corp.example";
        const string origin = "https://mfa.corp.example";
        const string pairPayload = "DGv2|PAIR|corp-prod|ABCDE12345";
        byte[] credIdBytes = RandomNumberGenerator.GetBytes(32);
        string credIdB64Url = RelayCrypto.Base64UrlEncode(credIdBytes);

        // 1. Valid EC2 P-256 registration (both with matching reported PEM and with empty reported PEM)
        using var ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string ecPem = ecKey.ExportSubjectPublicKeyInfoPem();
        var (attEc, cdEc) = BuildTestWebAuthnRegistration(ecKey, null, rpId, origin, pairPayload, credIdBytes, flags: 0x45, signCount: 3);

        var okEc = verifier.VerifyRegistration(rpId, origin, pairPayload, attEc, cdEc, credIdB64Url, ecPem);
        Assert.True(okEc.Valid, okEc.FailureReason);
        Assert.Equal(credIdB64Url, okEc.CredentialIdBase64Url);
        Assert.Equal(3, okEc.InitialSignCount);
        Assert.StartsWith("-----BEGIN PUBLIC KEY-----", okEc.PublicKeySpkiPem);

        // Authoritative extraction works even without client-reported SPKI PEM
        var okNoReportedPem = verifier.VerifyRegistration(rpId, origin, pairPayload, attEc, cdEc);
        Assert.True(okNoReportedPem.Valid, okNoReportedPem.FailureReason);

        // 2. Simple key swap (client reports different PEM than COSE key inside attestationObject) MUST FAIL
        using var otherEcKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var swapRes = verifier.VerifyRegistration(rpId, origin, pairPayload, attEc, cdEc, credIdB64Url, otherEcKey.ExportSubjectPublicKeyInfoPem());
        Assert.False(swapRes.Valid);
        Assert.Contains("match", swapRes.FailureReason, StringComparison.OrdinalIgnoreCase);

        // 3. CredentialId mismatch MUST FAIL
        Assert.False(verifier.VerifyRegistration(rpId, origin, pairPayload, attEc, cdEc, "wrong-cred-id", ecPem).Valid);

        // 4. Wrong pairing code / challenge MUST FAIL
        Assert.False(verifier.VerifyRegistration(rpId, origin, "DGv2|PAIR|corp-prod|OTHER99999", attEc, cdEc, credIdB64Url, ecPem).Valid);

        // 5. Wrong clientDataJSON.type ("webauthn.get") MUST FAIL
        var (attWrongType, cdWrongType) = BuildTestWebAuthnRegistration(ecKey, null, rpId, origin, pairPayload, credIdBytes, clientType: "webauthn.get");
        Assert.False(verifier.VerifyRegistration(rpId, origin, pairPayload, attWrongType, cdWrongType).Valid);

        // 6. Missing UV flag (0x41 = UP|AT, no UV) MUST FAIL
        var (attNoUv, cdNoUv) = BuildTestWebAuthnRegistration(ecKey, null, rpId, origin, pairPayload, credIdBytes, flags: 0x41);
        Assert.False(verifier.VerifyRegistration(rpId, origin, pairPayload, attNoUv, cdNoUv).Valid);

        // 7. Wrong rpIdHash or origin or crossOrigin MUST FAIL
        var (attBadRp, cdBadRp) = BuildTestWebAuthnRegistration(ecKey, null, "evil.example", origin, pairPayload, credIdBytes);
        Assert.False(verifier.VerifyRegistration(rpId, origin, pairPayload, attBadRp, cdBadRp).Valid);

        var (attCross, cdCross) = BuildTestWebAuthnRegistration(ecKey, null, rpId, origin, pairPayload, credIdBytes, crossOrigin: true);
        Assert.False(verifier.VerifyRegistration(rpId, origin, pairPayload, attCross, cdCross).Valid);

        // 8. Truncated / malformed CBOR MUST FAIL cleanly
        Assert.False(verifier.VerifyRegistration(rpId, origin, pairPayload, Convert.ToBase64String(new byte[80]), cdEc).Valid);

        // 9. Valid RSA 2048 registration extracts usable SPKI PEM that verifies real WebAuthn assertions
        using var rsaKey = RSA.Create(2048);
        string rsaPem = rsaKey.ExportSubjectPublicKeyInfoPem();
        var (attRsa, cdRsa) = BuildTestWebAuthnRegistration(null, rsaKey, rpId, origin, pairPayload, credIdBytes, flags: 0x45, signCount: 0);
        var okRsa = verifier.VerifyRegistration(rpId, origin, pairPayload, attRsa, cdRsa, credIdB64Url, rsaPem);
        Assert.True(okRsa.Valid, okRsa.FailureReason);

        var assertVerifier = new DomainGate.Core.Crypto.WebAuthnAssertionVerifier();
        const string decisionCanon = "DGv2|corp-prod|0123456789abcdef0123456789abcdef|n1|42|APPROVE";
        var (adRsa, cdaRsa, sigRsa) = BuildTestWebAuthnAssertion(null, rsaKey, rpId, origin, decisionCanon, flags: 0x05, signCount: 1);
        Assert.True(assertVerifier.VerifyAssertion(okRsa.PublicKeySpkiPem, rpId, origin, okRsa.InitialSignCount, decisionCanon, adRsa, cdaRsa, sigRsa).Valid);

        // 10. Real Chromium CTAP2 WebAuthn create() + get() round-trip vector (verifies real browser CBOR, COSE key extraction,
        // initial signCount=1 -> assertion signCount=2, and Chromium extra clientDataJSON fields!)
        const string chromeOrigin = "http://localhost:51090";
        const string chromeRpId = "localhost";
        const string chromeSpkiPem = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEDlrZphPBnlLyG2VIirhPrEwuMw2H\nwRNVr1dn8eFrMkhYHiDxpSQK3Pd2sO4CAC7q+bKJvD94G2UaM6uZYnZo2A==\n-----END PUBLIC KEY-----";
        const string chromeCredId = "sNzfOGzwW6TQDAMl0NA4RToX46egGO8r7sCgDEGMyk4";
        const string chromeAttB64 = "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVikSZYN5YgOjGh0NBcPZHZgW4/krrmihjLHmVzzuoMdl2NFAAAAAQECAwQFBgcIAQIDBAUGBwgAILDc3zhs8Fuk0AwDJdDQOEU6F+OnoBjvK+7AoAxBjMpOpQECAyYgASFYIA5a2aYTwZ5S8htlSIq4T6xMLjMNh8ETVa9XZ/HhazJIIlggWB4g8aUkCtz3drDuAgAu6vmyibw/eBtlGjOrmWJ2aNg=";
        const string chromeRegCdB64 = "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoicUdrSy1rOE9sUW1MSzJlcThhQUlFMDk5S2ZTcGpvdlZPQ1dkeXdfY0p5VSIsIm9yaWdpbiI6Imh0dHA6Ly9sb2NhbGhvc3Q6NTEwOTAiLCJjcm9zc09yaWdpbiI6ZmFsc2V9";
        const string chromeAuthDataB64 = "SZYN5YgOjGh0NBcPZHZgW4/krrmihjLHmVzzuoMdl2MFAAAAAg==";
        const string chromeAssertCdB64 = "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiOGlfZC14bWJ1cTRQNVU1ZmdoUFNxNUdDWXNSMzI1a2h1VVhBcEk3Q3dYRSIsIm9yaWdpbiI6Imh0dHA6Ly9sb2NhbGhvc3Q6NTEwOTAiLCJjcm9zc09yaWdpbiI6ZmFsc2UsIm90aGVyX2tleXNfY2FuX2JlX2FkZGVkX2hlcmUiOiJkbyBub3QgY29tcGFyZSBjbGllbnREYXRhSlNPTiBhZ2FpbnN0IGEgdGVtcGxhdGUuIFNlZSBodHRwczovL2dvby5nbC95YWJQZXgifQ==";
        const string chromeSigB64 = "MEUCIHJwEf62qjzpzfoIO259zQooc76dvaF6KwnbVU+38e29AiEAj40B0Krn7Cxh7ock9SMwDeMWL+Six4tclM3/5zYcC/Y=";

        var chromeReg = verifier.VerifyRegistration(
            chromeRpId, chromeOrigin, "DGv2|PAIR|corp-prod|ABCDE12345",
            chromeAttB64, chromeRegCdB64, chromeCredId, chromeSpkiPem);
        Assert.True(chromeReg.Valid, chromeReg.FailureReason);
        Assert.Equal(chromeCredId, chromeReg.CredentialIdBase64Url);
        Assert.Equal(1, chromeReg.InitialSignCount);

        var chromeAssert = assertVerifier.VerifyAssertion(
            chromeReg.PublicKeySpkiPem, chromeRpId, chromeOrigin, chromeReg.InitialSignCount,
            "DGv2|corp-prod|0123456789abcdef0123456789abcdef|nonce-xyz-999|42|APPROVE",
            chromeAuthDataB64, chromeAssertCdB64, chromeSigB64);
        Assert.True(chromeAssert.Valid, chromeAssert.FailureReason);
        Assert.Equal(2, chromeAssert.NewSignCount);
    }

    [Fact]
    public async Task PwaSecurityModel_DefaultOff_PolicyAndPrivilegedBlocking_DcWebAuthnVerification_AndFcmEnabledFlag()
    {
        // 0. EnablePwa MUST default to false
        Assert.False(new RelayOptions().EnablePwa);

        string tempDir = Path.Combine(Path.GetTempPath(), "dg-pwa-sec-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "dc.db");
        string tenantId = "corp-pwa-sec";
        string pwaOrigin = "https://mfa.corp.example";
        string pwaRpId = "mfa.corp.example";

        var masterKey = RandomNumberGenerator.GetBytes(32);
        var relayKeys = new RelayKeyStore(tempDir);

        // 2. Build DC services with both a regular user ("alice") and a Domain Admin ("domadmin", AdminCount=1)
        var adUsers = new Dictionary<string, AdUserInfo>(StringComparer.OrdinalIgnoreCase)
        {
            ["alice"] = new AdUserInfo("CORP", "alice", "alice@corp.local", "CN=Alice,OU=Staff,DC=corp,DC=local", "Alice Standard",
                ["CN=Domain Users,CN=Users,DC=corp,DC=local"], IsEnabled: true, TokenGroupsResolved: true, AdminCount: 0),
            ["domadmin"] = new AdUserInfo("CORP", "domadmin", "domadmin@corp.local", "CN=Domain Admin,CN=Users,DC=corp,DC=local", "Domain Admin",
                ["CN=Domain Admins,CN=Users,DC=corp,DC=local", "S-1-5-21-100-200-300-512"], IsEnabled: true, TokenGroupsResolved: true, AdminCount: 1)
        };

        var dcServices = new ServiceCollection();
        dcServices.AddLogging();
        dcServices.AddDbContext<DomainGateDbContext>(o => o.UseSqlite($"Data Source={dbPath}"));
        dcServices.AddSingleton<ISecretProtector>(new AesGcmSecretProtector(masterKey));
        dcServices.AddSingleton<ITokenHasher>(new HmacTokenHasher(RandomNumberGenerator.GetBytes(32)));
        dcServices.AddSingleton<IPasswordHasher, Argon2PasswordHasher>();
        dcServices.AddSingleton<ITotpAlgorithm, TotpAlgorithm>();
        dcServices.AddSingleton<IPushSignatureVerifier, PushSignatureVerifier>();
        dcServices.AddSingleton<IWebAuthnAssertionVerifier, DomainGate.Core.Crypto.WebAuthnAssertionVerifier>();
        dcServices.AddSingleton<IRateLimiter, SlidingWindowRateLimiter>();
        dcServices.AddSingleton<IDomainCanonicalizer>(IdentityDomainCanonicalizer.Instance);
        dcServices.AddScoped<IConsumedTokenStore, EfConsumedTokenStore>();
        dcServices.AddScoped<IDecisionTokenService>(sp => new HmacDecisionTokenService(RandomNumberGenerator.GetBytes(32), sp.GetRequiredService<IConsumedTokenStore>()));
        dcServices.AddScoped<IUserRepository, UserRepository>();
        dcServices.AddScoped<IPushChallengeRepository, PushChallengeRepository>();
        dcServices.AddScoped<IMachineRepository, MachineRepository>();
        dcServices.AddScoped<IPolicyRepository, PolicyRepository>();
        dcServices.AddScoped<ITrustedMachineSessionRepository, TrustedMachineSessionRepository>();
        dcServices.AddScoped<IAuditRepository, AuditRepository>();
        dcServices.AddScoped<IAuditLogger, CompositeAuditLogger>();
        dcServices.AddScoped<IActiveDirectoryService>(_ => new MapAdService(adUsers));
        dcServices.AddScoped<IPolicyEngine, PolicyEngine>();
        dcServices.AddScoped<MfaOrchestrator>();
        dcServices.AddScoped<EnrollmentService>();
        dcServices.AddSingleton(relayKeys);

        var relayClientOpts = new RelayClientOptions
        {
            Url = "https://relay.corp.example",
            TenantId = tenantId,
            PwaOrigin = pwaOrigin
        };
        dcServices.AddSingleton(relayClientOpts);
        dcServices.AddSingleton<RelayRpcDispatcher>();

        await using var dcSp = dcServices.BuildServiceProvider();
        string alicePairCode;
        string adminPairCode;
        Guid policyId;

        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            await db.Database.EnsureCreatedAsync();
            await relayKeys.InitializeFromDatabaseAsync(db, scope.ServiceProvider.GetRequiredService<ISecretProtector>());

            var rule = new DomainPolicyRule
            {
                Name = "Default",
                Priority = 10,
                TargetAdGroup = "*",
                RequireForLogon = true,
                RequireForUnlock = true,
                RequireForRdp = true,
                RequireForUac = true,
                RequirePushNumberMatching = true,
                AllowWebAppAuthenticators = false, // Default OFF!
                IsEnabled = true
            };
            db.PolicyRules.Add(rule);
            policyId = rule.Id;

            var alice = new UserAccount { Domain = "CORP", SamAccountName = "alice", DisplayName = "Alice" };
            var domAdmin = new UserAccount { Domain = "CORP", SamAccountName = "domadmin", DisplayName = "Domain Admin" };
            db.Users.AddRange(alice, domAdmin);
            await db.SaveChangesAsync();

            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
            alicePairCode = (await enroll.IssuePushPairingCodeAsync(alice.Id, 15, "superadmin")).PairingCode;
            adminPairCode = (await enroll.IssuePushPairingCodeAsync(domAdmin.Id, 15, "superadmin")).PairingCode;
        }

        var dispatcher = dcSp.GetRequiredService<RelayRpcDispatcher>();

        // 1. Test Relay push-token fcmEnabled flag (false when WebPush-only, true when FCM is active)
        var relayOptsNoFcm = new RelayOptions
        {
            TenantId = tenantId,
            AllowedServerPublicKeyPem = relayKeys.RelayClientPublicKeyPem,
            VapidKeyPath = Path.Combine(tempDir, "vapid.json")
        };
        using var vapid = new VapidKeyStore(relayOptsNoFcm);
        using var webPushOnly = new WebPushNotificationSender(vapid, relayOptsNoFcm, NullLogger<WebPushNotificationSender>.Instance);
        var compositeNoFcm = new CompositePushNotificationSender(webPushOnly, fcmSender: null);
        Assert.False(compositeNoFcm.IsFcmConfigured);

        var fakeFcm = new FakeFcmPushSender();
        var compositeWithFcm = new CompositePushNotificationSender(webPushOnly, fcmSender: fakeFcm);
        Assert.True(compositeWithFcm.IsFcmConfigured);
        using var pwaWebAuthnKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var pwaEncKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        string pwaSignPem = pwaWebAuthnKey.ExportSubjectPublicKeyInfoPem();
        string pwaEncB64 = Convert.ToBase64String(pwaEncKey.ExportSubjectPublicKeyInfo());
        byte[] credIdBytes = RandomNumberGenerator.GetBytes(32);
        string credId = RelayCrypto.Base64UrlEncode(credIdBytes);
        string normAlicePairCode = new string(alicePairCode.Where(char.IsLetterOrDigit).ToArray()).ToUpperInvariant();
        string normAdminPairCode = new string(adminPairCode.Where(char.IsLetterOrDigit).ToArray()).ToUpperInvariant();
        var (aliceAttB64, aliceRegCdB64) = BuildTestWebAuthnRegistration(
            pwaWebAuthnKey, null, pwaRpId, pwaOrigin, $"DGv2|PAIR|{tenantId}|{normAlicePairCode}", credIdBytes);
        var (adminAttB64, adminRegCdB64) = BuildTestWebAuthnRegistration(
            pwaWebAuthnKey, null, pwaRpId, pwaOrigin, $"DGv2|PAIR|{tenantId}|{normAdminPairCode}", credIdBytes);

        static RelayRpcRequest EncryptPairRpc(RelayKeyStore keys, string tid, RelayPairRequest p, string nonce)
        {
            var env = RelayCrypto.EciesEncrypt(
                keys.ServerPairingEncryptionPublicKeySpkiDer,
                Encoding.UTF8.GetBytes(JsonSerializer.Serialize(p, RelayJson.Options)),
                RelayCrypto.BuildPairingRequestAad(tid, nonce));
            return new RelayRpcRequest("pair", null, null, "198.51.100.10",
                JsonSerializer.Serialize(new RelayEncryptedPairRequest(env), RelayJson.Options), nonce);
        }

        // 3. PWA pairing MUST be rejected (403) when AllowWebAppAuthenticators == false
        var blockedPairBody = new RelayPairRequest(
            "CORP", "alice", alicePairCode, "iPhone (PWA)", pwaSignPem, pwaEncB64,
            DevicePlatform: "pwa", WebAuthnCredentialId: credId, WebAuthnOrigin: pwaOrigin,
            WebAuthnAttestationObjectBase64: aliceAttB64, WebAuthnClientDataJsonBase64: aliceRegCdB64);
        var blockedResp = await dispatcher.DispatchAsync("req-1",
            EncryptPairRpc(relayKeys, tenantId, blockedPairBody, NewNonce()),
            CancellationToken.None);
        Assert.Equal(403, blockedResp.StatusCode);

        // 4. Enable AllowWebAppAuthenticators on wildcard '*' rule
        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var rule = await db.PolicyRules.FirstAsync(r => r.Id == policyId);
            rule.AllowWebAppAuthenticators = true;
            await db.SaveChangesAsync();
        }

        // 5. Privileged AD account (Domain Admin / AdminCount=1) MUST STILL BE REJECTED (403) even with wildcard AllowWebAppAuthenticators=true!
        var adminPairBody = new RelayPairRequest(
            "CORP", "domadmin", adminPairCode, "iPhone (PWA)", pwaSignPem, pwaEncB64,
            DevicePlatform: "pwa", WebAuthnCredentialId: credId, WebAuthnOrigin: pwaOrigin,
            WebAuthnAttestationObjectBase64: adminAttB64, WebAuthnClientDataJsonBase64: adminRegCdB64);
        var adminResp = await dispatcher.DispatchAsync("req-2",
            EncryptPairRpc(relayKeys, tenantId, adminPairBody, NewNonce()),
            CancellationToken.None);
        Assert.Equal(403, adminResp.StatusCode);

        // 6. Standard user with wrong webAuthnOrigin OR missing attestationObject MUST be rejected (400)
        var wrongOrigBody = blockedPairBody with { WebAuthnOrigin = "https://evil-relay.example" };
        var wrongOrigResp = await dispatcher.DispatchAsync("req-3",
            EncryptPairRpc(relayKeys, tenantId, wrongOrigBody, NewNonce()),
            CancellationToken.None);
        Assert.Equal(400, wrongOrigResp.StatusCode);

        var missingAttBody = blockedPairBody with { WebAuthnAttestationObjectBase64 = null, WebAuthnClientDataJsonBase64 = null };
        var missingAttResp = await dispatcher.DispatchAsync("req-3b",
            EncryptPairRpc(relayKeys, tenantId, missingAttBody, NewNonce()),
            CancellationToken.None);
        Assert.Equal(400, missingAttResp.StatusCode);

        // 7. Standard user with valid encryptedPairEnvelope + attestationObject + clientDataJSON succeeds
        string okNonce = NewNonce();
        var okPairResp = await dispatcher.DispatchAsync("req-4",
            EncryptPairRpc(relayKeys, tenantId, blockedPairBody, okNonce),
            CancellationToken.None);
        Assert.Equal(200, okPairResp.StatusCode);
        var rawPaired = JsonSerializer.Deserialize<RelayPairResponse>(okPairResp.BodyJson, RelayJson.Options)!;
        Assert.Equal(string.Empty, rawPaired.DeviceBearerToken);
        Assert.NotNull(rawPaired.EncryptedDeviceBearerToken);
        Assert.True(RelayCrypto.VerifyRegisteredPairKeyFingerprints(
            rawPaired.RegisteredSigningKeyFingerprint,
            rawPaired.RegisteredEncryptionKeyFingerprint,
            RelayCrypto.ComputePublicKeyFingerprint(pwaWebAuthnKey.ExportSubjectPublicKeyInfo()),
            RelayCrypto.ComputePublicKeyFingerprint(pwaEncKey.ExportSubjectPublicKeyInfo())));
        string pwaBearer = Encoding.UTF8.GetString(RelayCrypto.EciesDecrypt(
            pwaEncKey,
            rawPaired.EncryptedDeviceBearerToken!,
            RelayCrypto.BuildPairingResponseBearerAad(tenantId, rawPaired.DeviceId, okNonce)));
        var paired = rawPaired with { DeviceBearerToken = pwaBearer };

        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var dev = await db.PushDevices.AsNoTracking().FirstAsync(d => d.Id == paired.DeviceId);
            Assert.Equal("pwa", dev.Platform);
            Assert.Equal(credId, dev.WebAuthnCredentialId);
            Assert.Equal(pwaRpId, dev.WebAuthnRpId);
            Assert.Equal(pwaOrigin, dev.WebAuthnOrigin);
            Assert.Equal(0, dev.WebAuthnSignCount);
        }

        // 8. Initiate a push challenge for alice
        PushInitiationResult pushInit;
        string challengeNonce;
        using (var scope = dcSp.CreateScope())
        {
            var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
            pushInit = await orch.InitiatePushAsync(new PushInitiationRequest(
                "CORP", "alice", "WKSTN-07", "10.0.1.50", LogonScenario.RemoteDesktop, "corr-pwa-1"));
            Assert.True(pushInit.Succeeded);
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            challengeNonce = (await db.PushChallenges.AsNoTracking().FirstAsync(c => c.Id == pushInit.ChallengeId)).ChallengeNonce;
        }

        // 9. COMPROMISED RELAY ATTACK: plain ECDSA signature WITHOUT WebAuthn assertion MUST BE REJECTED!
        string canonical = RelayCrypto.BuildApprovalPayloadV2(tenantId, pushInit.ChallengeId, challengeNonce, pushInit.MatchNumber, approved: true);
        string plainSig = RelayCrypto.SignUtf8DerBase64(pwaWebAuthnKey, canonical);
        var rogueRespond = new RelayRespondRequest(pushInit.ChallengeId, true, pushInit.MatchNumber, plainSig, FraudReported: false);
        var rogueResp = await dispatcher.DispatchAsync("req-5",
            new RelayRpcRequest("respond", paired.DeviceId.ToString(), paired.DeviceBearerToken, "198.51.100.99",
                JsonSerializer.Serialize(rogueRespond, RelayJson.Options), NewNonce()),
            CancellationToken.None);
        Assert.Equal(400, rogueResp.StatusCode);

        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var ch = await db.PushChallenges.AsNoTracking().FirstAsync(c => c.Id == pushInit.ChallengeId);
            Assert.Equal(PushChallengeStatus.Pending, ch.Status);
            Assert.True(await db.AuditEvents.AnyAsync(a => a.Outcome == "InvalidWebAuthnAssertion"));
        }

        // 10. GENUINE HARDWARE WEBAUTHN ASSERTION (UV=1, signCount=1) MUST APPROVE & ADVANCE WebAuthnSignCount!
        var (authB64, cdB64, webAuthnSig) = BuildTestWebAuthnAssertion(pwaWebAuthnKey, null, pwaRpId, pwaOrigin, canonical, flags: 0x05, signCount: 1);
        var validRespond = new RelayRespondRequest(
            pushInit.ChallengeId, true, pushInit.MatchNumber, webAuthnSig, FraudReported: false,
            WebAuthnAuthenticatorDataBase64: authB64, WebAuthnClientDataJsonBase64: cdB64);
        var validResp = await dispatcher.DispatchAsync("req-6",
            new RelayRpcRequest("respond", paired.DeviceId.ToString(), paired.DeviceBearerToken, "198.51.100.10",
                JsonSerializer.Serialize(validRespond, RelayJson.Options), NewNonce()),
            CancellationToken.None);
        Assert.Equal(200, validResp.StatusCode);

        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var ch = await db.PushChallenges.AsNoTracking().FirstAsync(c => c.Id == pushInit.ChallengeId);
            Assert.Equal(PushChallengeStatus.Approved, ch.Status);
            var dev = await db.PushDevices.AsNoTracking().FirstAsync(d => d.Id == paired.DeviceId);
            Assert.Equal(1, dev.WebAuthnSignCount);
        }

        // 11. Replaying signCount=1 on a NEW challenge MUST BE REJECTED!
        PushInitiationResult pushInit2;
        string challengeNonce2;
        using (var scope = dcSp.CreateScope())
        {
            var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
            pushInit2 = await orch.InitiatePushAsync(new PushInitiationRequest(
                "CORP", "alice", "WKSTN-07", "10.0.1.50", LogonScenario.RemoteDesktop, "corr-pwa-2"));
            Assert.True(pushInit2.Succeeded);
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            challengeNonce2 = (await db.PushChallenges.AsNoTracking().FirstAsync(c => c.Id == pushInit2.ChallengeId)).ChallengeNonce;
        }
        string canonical2 = RelayCrypto.BuildApprovalPayloadV2(tenantId, pushInit2.ChallengeId, challengeNonce2, pushInit2.MatchNumber, approved: true);
        var (authReplay, cdReplay, sigReplay) = BuildTestWebAuthnAssertion(pwaWebAuthnKey, null, pwaRpId, pwaOrigin, canonical2, flags: 0x05, signCount: 1);
        var replayResp = await dispatcher.DispatchAsync("req-7",
            new RelayRpcRequest("respond", paired.DeviceId.ToString(), paired.DeviceBearerToken, "198.51.100.10",
                JsonSerializer.Serialize(new RelayRespondRequest(pushInit2.ChallengeId, true, pushInit2.MatchNumber, sigReplay, false, authReplay, cdReplay), RelayJson.Options),
                NewNonce()),
            CancellationToken.None);
        Assert.Equal(400, replayResp.StatusCode);

        // 12. Post-pairing privilege escalation: promoting alice to AdminCount=1 immediately blocks /pending (403)
        adUsers["alice"] = adUsers["alice"] with { AdminCount = 1 };
        var escalatedPending = await dispatcher.DispatchAsync("req-8",
            new RelayRpcRequest("pending", paired.DeviceId.ToString(), paired.DeviceBearerToken, "198.51.100.10", "{}", NewNonce()),
            CancellationToken.None);
        Assert.Equal(403, escalatedPending.StatusCode);

        SqliteConnection.ClearAllPools();
        try { Directory.Delete(tempDir, recursive: true); } catch { }
    }

    [Fact]
    public async Task PrivilegedWebAppAuthenticators_RequiresBothSwitchesAndSeparateHost_PendingApproval_SiemAudit_AndImmediate403OnDisable()
    {
        // Separate-host check unit assertions
        Assert.False(DomainGate.Infrastructure.InfrastructureServiceCollectionExtensions.IsSeparatePwaOrigin("https://relay.corp.example", null));
        Assert.False(DomainGate.Infrastructure.InfrastructureServiceCollectionExtensions.IsSeparatePwaOrigin("https://relay.corp.example", "https://relay.corp.example"));
        Assert.False(DomainGate.Infrastructure.InfrastructureServiceCollectionExtensions.IsSeparatePwaOrigin("https://relay.corp.example:8443", "https://RELAY.CORP.EXAMPLE:9443"));
        Assert.True(DomainGate.Infrastructure.InfrastructureServiceCollectionExtensions.IsSeparatePwaOrigin("https://relay.corp.example", "https://mfa.corp.example"));

        string tempDir = Path.Combine(Path.GetTempPath(), "dg-priv-pwa-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "dc.db");
        string tenantId = "corp-priv-pwa";
        string pwaOrigin = "https://mfa.corp.example";
        string pwaRpId = "mfa.corp.example";
        byte[] masterKey = RandomNumberGenerator.GetBytes(32);

        var securityOptions = new DomainGateSecurityOptions
        {
            AllowPrivilegedWebAppAuthenticators = false, // Start OFF
            PwaHostedSeparately = false                  // Start hosted on relay
        };

        var relayKeys = new RelayKeyStore(tempDir);
        var adUsers = new Dictionary<string, AdUserInfo>(StringComparer.OrdinalIgnoreCase)
        {
            ["domadmin"] = new AdUserInfo("CORP", "domadmin", "domadmin@corp.local", "CN=Domain Admin,CN=Users,DC=corp,DC=local", "Domain Admin",
                ["CN=Domain Admins,CN=Users,DC=corp,DC=local", "S-1-5-21-100-200-300-512"], IsEnabled: true, TokenGroupsResolved: true, AdminCount: 1)
        };

        var dcServices = new ServiceCollection();
        dcServices.AddLogging();
        dcServices.AddDbContext<DomainGateDbContext>(o => o.UseSqlite($"Data Source={dbPath}"));
        dcServices.AddSingleton<ISecretProtector>(new AesGcmSecretProtector(masterKey));
        dcServices.AddSingleton<ITokenHasher>(new HmacTokenHasher(RandomNumberGenerator.GetBytes(32)));
        dcServices.AddSingleton<IPasswordHasher, Argon2PasswordHasher>();
        dcServices.AddSingleton<ITotpAlgorithm, TotpAlgorithm>();
        dcServices.AddSingleton<IPushSignatureVerifier, PushSignatureVerifier>();
        dcServices.AddSingleton<IWebAuthnAssertionVerifier, DomainGate.Core.Crypto.WebAuthnAssertionVerifier>();
        dcServices.AddSingleton<IWebAuthnRegistrationVerifier, DomainGate.Core.Crypto.WebAuthnRegistrationVerifier>();
        dcServices.AddSingleton<IRateLimiter, SlidingWindowRateLimiter>();
        dcServices.AddSingleton<IDomainCanonicalizer>(IdentityDomainCanonicalizer.Instance);
        dcServices.AddSingleton(securityOptions);
        dcServices.AddScoped<IConsumedTokenStore, EfConsumedTokenStore>();
        dcServices.AddScoped<IDecisionTokenService>(sp => new HmacDecisionTokenService(RandomNumberGenerator.GetBytes(32), sp.GetRequiredService<IConsumedTokenStore>()));
        dcServices.AddScoped<IUserRepository, UserRepository>();
        dcServices.AddScoped<IPushChallengeRepository, PushChallengeRepository>();
        dcServices.AddScoped<IMachineRepository, MachineRepository>();
        dcServices.AddScoped<IPolicyRepository, PolicyRepository>();
        dcServices.AddScoped<ITrustedMachineSessionRepository, TrustedMachineSessionRepository>();
        dcServices.AddScoped<IAuditRepository, AuditRepository>();
        dcServices.AddScoped<IAuditLogger, CompositeAuditLogger>();
        dcServices.AddScoped<IActiveDirectoryService>(_ => new MapAdService(adUsers));
        dcServices.AddScoped<IPolicyEngine>(sp => new PolicyEngine(
            sp.GetRequiredService<IUserRepository>(),
            sp.GetRequiredService<IPolicyRepository>(),
            sp.GetRequiredService<IActiveDirectoryService>(),
            sp.GetRequiredService<IAuditLogger>(),
            sp.GetRequiredService<IDomainCanonicalizer>(),
            sp.GetRequiredService<ITrustedMachineSessionRepository>(),
            null,
            sp.GetRequiredService<DomainGateSecurityOptions>()));
        dcServices.AddScoped<MfaOrchestrator>();
        dcServices.AddScoped<EnrollmentService>();
        dcServices.AddSingleton(relayKeys);
        dcServices.AddSingleton(new RelayClientOptions { Url = "https://relay.corp.example", TenantId = tenantId, PwaOrigin = pwaOrigin });
        dcServices.AddSingleton<RelayRpcDispatcher>();

        await using var dcSp = dcServices.BuildServiceProvider();
        string pairCode;
        Guid policyId;
        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            await db.Database.EnsureCreatedAsync();
            await relayKeys.InitializeFromDatabaseAsync(db, scope.ServiceProvider.GetRequiredService<ISecretProtector>());

            var rule = new DomainPolicyRule
            {
                Name = "Admins",
                Priority = 10,
                TargetAdGroup = "*",
                RequireForLogon = true,
                RequireForUnlock = true,
                RequireForRdp = true,
                RequirePushNumberMatching = false, // Even if rule opts out, privileged accounts MUST require number matching!
                AllowWebAppAuthenticators = true,
                AllowPrivilegedWebAppAuthenticators = false, // Start OFF
                IsEnabled = true
            };
            db.PolicyRules.Add(rule);
            policyId = rule.Id;

            var domAdmin = new UserAccount { Domain = "CORP", SamAccountName = "domadmin", DisplayName = "Domain Admin" };
            db.Users.Add(domAdmin);
            await db.SaveChangesAsync();

            pairCode = (await scope.ServiceProvider.GetRequiredService<EnrollmentService>()
                .IssuePushPairingCodeAsync(domAdmin.Id, 15, "superadmin")).PairingCode;
        }

        var dispatcher = dcSp.GetRequiredService<RelayRpcDispatcher>();
        using var pwaSignKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var pwaEncKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        string pwaSignPem = pwaSignKey.ExportSubjectPublicKeyInfoPem();
        string pwaEncB64 = Convert.ToBase64String(pwaEncKey.ExportSubjectPublicKeyInfo());
        byte[] credIdBytes = RandomNumberGenerator.GetBytes(32);
        string credId = RelayCrypto.Base64UrlEncode(credIdBytes);
        string normCode = RelayCrypto.NormalizePairingCodeAscii(pairCode);
        var (attB64, regCdB64) = BuildTestWebAuthnRegistration(
            pwaSignKey, null, pwaRpId, pwaOrigin, $"DGv2|PAIR|{tenantId}|{normCode}", credIdBytes);

        RelayRpcRequest BuildEncryptedPair(string nonce)
        {
            var p = new RelayPairRequest(
                "CORP", "domadmin", pairCode, "Admin iPhone PWA", pwaSignPem, pwaEncB64,
                DevicePlatform: "pwa", WebAuthnCredentialId: credId, WebAuthnOrigin: pwaOrigin,
                WebAuthnAttestationObjectBase64: attB64, WebAuthnClientDataJsonBase64: regCdB64);
            var env = RelayCrypto.EciesEncrypt(
                relayKeys.ServerPairingEncryptionPublicKeySpkiDer,
                Encoding.UTF8.GetBytes(JsonSerializer.Serialize(p, RelayJson.Options)),
                RelayCrypto.BuildPairingRequestAad(tenantId, nonce));
            return new RelayRpcRequest("pair", null, null, "198.51.100.10",
                JsonSerializer.Serialize(new RelayEncryptedPairRequest(env), RelayJson.Options), nonce);
        }

        // TEST 1a: Blocked when config switch is OFF (even if rule + separate host are ON)
        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            (await db.PolicyRules.FirstAsync(r => r.Id == policyId)).AllowPrivilegedWebAppAuthenticators = true;
            await db.SaveChangesAsync();
        }
        securityOptions.PwaHostedSeparately = true;
        securityOptions.AllowPrivilegedWebAppAuthenticators = false;
        Assert.Equal(403, (await dispatcher.DispatchAsync("p1", BuildEncryptedPair(NewNonce()), CancellationToken.None)).StatusCode);

        // TEST 1b: Blocked when hosted on Relay (PwaHostedSeparately == false), even if both switches are ON
        securityOptions.AllowPrivilegedWebAppAuthenticators = true;
        securityOptions.PwaHostedSeparately = false;
        Assert.Equal(403, (await dispatcher.DispatchAsync("p2", BuildEncryptedPair(NewNonce()), CancellationToken.None)).StatusCode);

        // TEST 1c: Blocked when per-rule flag is OFF, even if config switch + separate host are ON
        securityOptions.PwaHostedSeparately = true;
        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            (await db.PolicyRules.FirstAsync(r => r.Id == policyId)).AllowPrivilegedWebAppAuthenticators = false;
            await db.SaveChangesAsync();
        }
        Assert.Equal(403, (await dispatcher.DispatchAsync("p3", BuildEncryptedPair(NewNonce()), CancellationToken.None)).StatusCode);

        // TEST 2: All 3 conditions ON -> pairing succeeds with Pending + IsActive=false (cannot approve until second admin approves!)
        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            (await db.PolicyRules.FirstAsync(r => r.Id == policyId)).AllowPrivilegedWebAppAuthenticators = true;
            await db.SaveChangesAsync();
        }

        string pairNonce = NewNonce();
        var pairResp = await dispatcher.DispatchAsync("p4", BuildEncryptedPair(pairNonce), CancellationToken.None);
        Assert.Equal(200, pairResp.StatusCode);
        var pairData = JsonSerializer.Deserialize<RelayPairResponse>(pairResp.BodyJson, RelayJson.Options)!;
        Assert.Equal("Pending", pairData.ApprovalStatus);
        string expectedSignFp = RelayCrypto.ComputePublicKeyFingerprint(pwaSignKey.ExportSubjectPublicKeyInfo());
        Assert.Equal(expectedSignFp, pairData.RegisteredSigningKeyFingerprint);

        string deviceBearer = Encoding.UTF8.GetString(RelayCrypto.EciesDecrypt(
            pwaEncKey,
            pairData.EncryptedDeviceBearerToken!,
            RelayCrypto.BuildPairingResponseBearerAad(tenantId, pairData.DeviceId, pairNonce)));

        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var dev = await db.PushDevices.AsNoTracking().FirstAsync(d => d.Id == pairData.DeviceId);
            Assert.False(dev.IsActive);
            Assert.Equal("Pending", dev.ApprovalStatus);
            Assert.Equal(expectedSignFp, dev.SigningKeyFingerprint);
            Assert.True(await db.AuditEvents.AnyAsync(a => a.EventType == "SecurityAlert_PrivilegedWebAppPendingApproval"));

            // Cannot initiate push while only pending inactive device exists
            var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
            var pendingInit = await orch.InitiatePushAsync(new PushInitiationRequest(
                "CORP", "domadmin", "DC-01", "", LogonScenario.WorkstationUnlock, "corr-pend"));
            Assert.False(pendingInit.Succeeded);
        }

        // Pending inactive device cannot fetch pending challenges (401)
        var pendingFetch = await dispatcher.DispatchAsync("p5",
            new RelayRpcRequest("pending", pairData.DeviceId.ToString(), deviceBearer, "198.51.100.10", "{}", NewNonce()),
            CancellationToken.None);
        Assert.Equal(401, pendingFetch.StatusCode);

        // TEST 4: After second admin activates the device -> number matching is FORCED even on local unlock,
        // approval succeeds with WebAuthn UV=1, and writes SecurityAlert_PrivilegedWebAppApproval!
        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var dev = await db.PushDevices.FirstAsync(d => d.Id == pairData.DeviceId);
            dev.IsActive = true;
            dev.ApprovalStatus = "Approved";
            dev.ApprovedByAdmin = "secondadmin";
            dev.ApprovedAtUtc = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync();
        }

        PushInitiationResult privInit;
        string privChallengeNonce;
        using (var scope = dcSp.CreateScope())
        {
            var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
            privInit = await orch.InitiatePushAsync(new PushInitiationRequest(
                "CORP", "domadmin", "DC-01", "", LogonScenario.WorkstationUnlock, "corr-priv-ok"));
            Assert.True(privInit.Succeeded);
            Assert.True(privInit.RequireNumberMatch); // Forced for privileged accounts!
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            privChallengeNonce = (await db.PushChallenges.AsNoTracking().FirstAsync(c => c.Id == privInit.ChallengeId)).ChallengeNonce;
        }

        string canon1 = RelayCrypto.BuildApprovalPayloadV2(tenantId, privInit.ChallengeId, privChallengeNonce, privInit.MatchNumber, approved: true);
        var (ad1, cd1, sig1) = BuildTestWebAuthnAssertion(pwaSignKey, null, pwaRpId, pwaOrigin, canon1, flags: 0x05, signCount: 1);
        var approveResp = await dispatcher.DispatchAsync("p6",
            new RelayRpcRequest("respond", pairData.DeviceId.ToString(), deviceBearer, "198.51.100.10",
                JsonSerializer.Serialize(new RelayRespondRequest(privInit.ChallengeId, true, privInit.MatchNumber, sig1, false, ad1, cd1), RelayJson.Options),
                NewNonce()),
            CancellationToken.None);
        Assert.Equal(200, approveResp.StatusCode);

        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            Assert.True(await db.AuditEvents.AnyAsync(a => a.EventType == "SecurityAlert_PrivilegedWebAppApproval"));
        }

        // TEST 5: Turning off the server config switch makes the VERY NEXT decision fail with HTTP 403!
        PushInitiationResult privInit2;
        string privChallengeNonce2;
        using (var scope = dcSp.CreateScope())
        {
            var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
            privInit2 = await orch.InitiatePushAsync(new PushInitiationRequest(
                "CORP", "domadmin", "DC-01", "10.0.0.5", LogonScenario.RemoteDesktop, "corr-priv-403"));
            Assert.True(privInit2.Succeeded);
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            privChallengeNonce2 = (await db.PushChallenges.AsNoTracking().FirstAsync(c => c.Id == privInit2.ChallengeId)).ChallengeNonce;
        }

        // Now turn OFF the server config switch -> next decision MUST fail with 403!
        securityOptions.AllowPrivilegedWebAppAuthenticators = false;
        string canon2 = RelayCrypto.BuildApprovalPayloadV2(tenantId, privInit2.ChallengeId, privChallengeNonce2, privInit2.MatchNumber, approved: true);
        var (ad2, cd2, sig2) = BuildTestWebAuthnAssertion(pwaSignKey, null, pwaRpId, pwaOrigin, canon2, flags: 0x05, signCount: 2);
        var blockedDecision = await dispatcher.DispatchAsync("p7",
            new RelayRpcRequest("respond", pairData.DeviceId.ToString(), deviceBearer, "198.51.100.10",
                JsonSerializer.Serialize(new RelayRespondRequest(privInit2.ChallengeId, true, privInit2.MatchNumber, sig2, false, ad2, cd2), RelayJson.Options),
                NewNonce()),
            CancellationToken.None);
        Assert.Equal(403, blockedDecision.StatusCode);

        SqliteConnection.ClearAllPools();
        try { Directory.Delete(tempDir, recursive: true); } catch { }
    }

    [Fact]
    public async Task PrivilegedWebApp_UserPromotedAfterPairing_Gets403_MovesToPending_AndWorksAfterSecondAdminApproval()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "dg-promo-pwa-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "dc.db");
        string tenantId = "corp-promo-pwa";
        string pwaOrigin = "https://mfa.corp.example";
        string pwaRpId = "mfa.corp.example";
        byte[] masterKey = RandomNumberGenerator.GetBytes(32);

        var securityOptions = new DomainGateSecurityOptions
        {
            AllowPrivilegedWebAppAuthenticators = true,
            PwaHostedSeparately = true
        };

        var relayKeys = new RelayKeyStore(tempDir);
        // Start alice as a NORMAL (unprivileged) user
        var adUsers = new Dictionary<string, AdUserInfo>(StringComparer.OrdinalIgnoreCase)
        {
            ["alice"] = new AdUserInfo("CORP", "alice", "alice@corp.local", "Alice Normal", "CN=Alice,OU=Users,DC=corp,DC=local",
                ["CN=Domain Users,CN=Users,DC=corp,DC=local", "S-1-5-21-100-200-300-513"],
                IsEnabled: true, TokenGroupsResolved: true, AdminCount: 0, ObjectSid: "S-1-5-21-100-200-300-1105")
        };

        var dcServices = new ServiceCollection();
        dcServices.AddLogging();
        dcServices.AddDbContext<DomainGateDbContext>(o => o.UseSqlite($"Data Source={dbPath}"));
        dcServices.AddSingleton<ISecretProtector>(new AesGcmSecretProtector(masterKey));
        dcServices.AddSingleton<ITokenHasher>(new HmacTokenHasher(RandomNumberGenerator.GetBytes(32)));
        dcServices.AddSingleton<IPasswordHasher, Argon2PasswordHasher>();
        dcServices.AddSingleton<ITotpAlgorithm, TotpAlgorithm>();
        dcServices.AddSingleton<IPushSignatureVerifier, PushSignatureVerifier>();
        dcServices.AddSingleton<IWebAuthnAssertionVerifier, DomainGate.Core.Crypto.WebAuthnAssertionVerifier>();
        dcServices.AddSingleton<IWebAuthnRegistrationVerifier, DomainGate.Core.Crypto.WebAuthnRegistrationVerifier>();
        dcServices.AddSingleton<IRateLimiter, SlidingWindowRateLimiter>();
        dcServices.AddSingleton<IDomainCanonicalizer>(IdentityDomainCanonicalizer.Instance);
        dcServices.AddSingleton(securityOptions);
        dcServices.AddScoped<IConsumedTokenStore, EfConsumedTokenStore>();
        dcServices.AddScoped<IDecisionTokenService>(sp => new HmacDecisionTokenService(RandomNumberGenerator.GetBytes(32), sp.GetRequiredService<IConsumedTokenStore>()));
        dcServices.AddScoped<IUserRepository, UserRepository>();
        dcServices.AddScoped<IPushChallengeRepository, PushChallengeRepository>();
        dcServices.AddScoped<IMachineRepository, MachineRepository>();
        dcServices.AddScoped<IPolicyRepository, PolicyRepository>();
        dcServices.AddScoped<ITrustedMachineSessionRepository, TrustedMachineSessionRepository>();
        dcServices.AddScoped<IAuditRepository, AuditRepository>();
        dcServices.AddScoped<IAuditLogger, CompositeAuditLogger>();
        dcServices.AddScoped<IActiveDirectoryService>(_ => new MapAdService(adUsers));
        dcServices.AddScoped<IPolicyEngine>(sp => new PolicyEngine(
            sp.GetRequiredService<IUserRepository>(),
            sp.GetRequiredService<IPolicyRepository>(),
            sp.GetRequiredService<IActiveDirectoryService>(),
            sp.GetRequiredService<IAuditLogger>(),
            sp.GetRequiredService<IDomainCanonicalizer>(),
            sp.GetRequiredService<ITrustedMachineSessionRepository>(),
            null,
            sp.GetRequiredService<DomainGateSecurityOptions>()));
        dcServices.AddScoped<MfaOrchestrator>();
        dcServices.AddScoped<EnrollmentService>();
        dcServices.AddSingleton(relayKeys);
        dcServices.AddSingleton(new RelayClientOptions { Url = "https://relay.corp.example", TenantId = tenantId, PwaOrigin = pwaOrigin });
        dcServices.AddSingleton<RelayRpcDispatcher>();

        await using var dcSp = dcServices.BuildServiceProvider();
        string pairCode;
        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            await db.Database.EnsureCreatedAsync();
            await relayKeys.InitializeFromDatabaseAsync(db, scope.ServiceProvider.GetRequiredService<ISecretProtector>());

            db.PolicyRules.Add(new DomainPolicyRule
            {
                Name = "AllWithPrivPwa",
                Priority = 10,
                TargetAdGroup = "*",
                RequireForLogon = true,
                RequireForUnlock = true,
                RequireForRdp = true,
                RequirePushNumberMatching = false,
                AllowWebAppAuthenticators = true,
                AllowPrivilegedWebAppAuthenticators = true,
                IsEnabled = true
            });

            var alice = new UserAccount { Domain = "CORP", SamAccountName = "alice", DisplayName = "Alice Normal" };
            db.Users.Add(alice);
            await db.SaveChangesAsync();

            pairCode = (await scope.ServiceProvider.GetRequiredService<EnrollmentService>()
                .IssuePushPairingCodeAsync(alice.Id, 15, "superadmin")).PairingCode;
        }

        // 1. Pair web-app device while alice is a NORMAL user -> auto-Approved, ApprovedByAdmin is null
        var dispatcher = dcSp.GetRequiredService<RelayRpcDispatcher>();
        using var pwaSignKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var pwaEncKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        string pwaSignPem = pwaSignKey.ExportSubjectPublicKeyInfoPem();
        string pwaEncB64 = Convert.ToBase64String(pwaEncKey.ExportSubjectPublicKeyInfo());
        byte[] credIdBytes = RandomNumberGenerator.GetBytes(32);
        string credId = RelayCrypto.Base64UrlEncode(credIdBytes);
        string normCode = RelayCrypto.NormalizePairingCodeAscii(pairCode);
        var (attB64, regCdB64) = BuildTestWebAuthnRegistration(
            pwaSignKey, null, pwaRpId, pwaOrigin, $"DGv2|PAIR|{tenantId}|{normCode}", credIdBytes);

        string pairNonce = NewNonce();
        var pairPayload = new RelayPairRequest(
            "CORP", "alice", pairCode, "Alice iPhone PWA", pwaSignPem, pwaEncB64,
            DevicePlatform: "pwa", WebAuthnCredentialId: credId, WebAuthnOrigin: pwaOrigin,
            WebAuthnAttestationObjectBase64: attB64, WebAuthnClientDataJsonBase64: regCdB64);
        var env = RelayCrypto.EciesEncrypt(
            relayKeys.ServerPairingEncryptionPublicKeySpkiDer,
            Encoding.UTF8.GetBytes(JsonSerializer.Serialize(pairPayload, RelayJson.Options)),
            RelayCrypto.BuildPairingRequestAad(tenantId, pairNonce));

        var pairResp = await dispatcher.DispatchAsync("promo-pair",
            new RelayRpcRequest("pair", null, null, "198.51.100.10",
                JsonSerializer.Serialize(new RelayEncryptedPairRequest(env), RelayJson.Options), pairNonce),
            CancellationToken.None);
        Assert.Equal(200, pairResp.StatusCode);
        var pairData = JsonSerializer.Deserialize<RelayPairResponse>(pairResp.BodyJson, RelayJson.Options)!;
        Assert.Equal("Approved", pairData.ApprovalStatus);

        string deviceBearer = Encoding.UTF8.GetString(RelayCrypto.EciesDecrypt(
            pwaEncKey,
            pairData.EncryptedDeviceBearerToken!,
            RelayCrypto.BuildPairingResponseBearerAad(tenantId, pairData.DeviceId, pairNonce)));

        // Initiate a challenge BEFORE promotion so we can test the respond path right after promotion
        PushInitiationResult prePromoInit;
        string prePromoNonce;
        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var dev = await db.PushDevices.AsNoTracking().FirstAsync(d => d.Id == pairData.DeviceId);
            Assert.True(dev.IsActive);
            Assert.Null(dev.ApprovedByAdmin);

            var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
            prePromoInit = await orch.InitiatePushAsync(new PushInitiationRequest(
                "CORP", "alice", "WS-01", "10.0.0.20", LogonScenario.RemoteDesktop, "corr-pre-promo"));
            Assert.True(prePromoInit.Succeeded);
            prePromoNonce = (await db.PushChallenges.AsNoTracking().FirstAsync(c => c.Id == prePromoInit.ChallengeId)).ChallengeNonce;
        }

        // 2. Promote alice to Domain Admins (with both switches ON and PwaHostedSeparately = true)
        adUsers["alice"] = new AdUserInfo("CORP", "alice", "alice@corp.local", "Alice Promoted", "CN=Alice,OU=Users,DC=corp,DC=local",
            ["CN=Domain Users,CN=Users,DC=corp,DC=local", "CN=Domain Admins,CN=Users,DC=corp,DC=local", "S-1-5-21-100-200-300-512"],
            IsEnabled: true, TokenGroupsResolved: true, AdminCount: 1, ObjectSid: "S-1-5-21-100-200-300-1105");

        // 2a. Starting a new push drops the unapproved web-app device (does NOT create a challenge)
        using (var scope = dcSp.CreateScope())
        {
            var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
            var blockedInit = await orch.InitiatePushAsync(new PushInitiationRequest(
                "CORP", "alice", "DC-01", "10.0.0.20", LogonScenario.RemoteDesktop, "corr-post-promo-init"));
            Assert.False(blockedInit.Succeeded);
            Assert.Contains("administrator approval", blockedInit.Message, StringComparison.OrdinalIgnoreCase);
        }

        // 2b. Approving via the unapproved web-app device MUST return 403, set device to inactive Pending,
        // and write SecurityAlert_PrivilegedWebAppRequiresApproval!
        string canonBlocked = RelayCrypto.BuildApprovalPayloadV2(tenantId, prePromoInit.ChallengeId, prePromoNonce, prePromoInit.MatchNumber, approved: true);
        var (adB, cdB, sigB) = BuildTestWebAuthnAssertion(pwaSignKey, null, pwaRpId, pwaOrigin, canonBlocked, flags: 0x05, signCount: 1);
        var blockedResp = await dispatcher.DispatchAsync("promo-respond-blocked",
            new RelayRpcRequest("respond", pairData.DeviceId.ToString(), deviceBearer, "198.51.100.10",
                JsonSerializer.Serialize(new RelayRespondRequest(prePromoInit.ChallengeId, true, prePromoInit.MatchNumber, sigB, false, adB, cdB), RelayJson.Options),
                NewNonce()),
            CancellationToken.None);
        Assert.Equal(403, blockedResp.StatusCode);
        var blockedBody = JsonSerializer.Deserialize<RelayRespondResponse>(blockedResp.BodyJson, RelayJson.Options)!;
        Assert.False(blockedBody.Accepted);
        Assert.Equal("This device needs administrator approval.", blockedBody.Message);

        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var dev = await db.PushDevices.AsNoTracking().FirstAsync(d => d.Id == pairData.DeviceId);
            Assert.False(dev.IsActive);
            Assert.Equal("Pending", dev.ApprovalStatus);
            Assert.False(string.IsNullOrWhiteSpace(dev.SigningKeyFingerprint));
            Assert.True(await db.AuditEvents.AnyAsync(a => a.EventType == "SecurityAlert_PrivilegedWebAppRequiresApproval"));
        }

        // 3. After a DIFFERENT SuperAdmin approves the Pending device, push initiation & approval work again!
        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var dev = await db.PushDevices.FirstAsync(d => d.Id == pairData.DeviceId);
            dev.IsActive = true;
            dev.ApprovalStatus = "Approved";
            dev.ApprovedByAdmin = "CORP\\secadmin2";
            dev.ApprovedAtUtc = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync();
        }

        PushInitiationResult postApproveInit;
        string postApproveNonce;
        using (var scope = dcSp.CreateScope())
        {
            var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
            postApproveInit = await orch.InitiatePushAsync(new PushInitiationRequest(
                "CORP", "alice", "DC-01", "", LogonScenario.WorkstationUnlock, "corr-post-approve"));
            Assert.True(postApproveInit.Succeeded);
            Assert.True(postApproveInit.RequireNumberMatch); // Forced for privileged account
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            postApproveNonce = (await db.PushChallenges.AsNoTracking().FirstAsync(c => c.Id == postApproveInit.ChallengeId)).ChallengeNonce;
        }

        string canonOk = RelayCrypto.BuildApprovalPayloadV2(tenantId, postApproveInit.ChallengeId, postApproveNonce, postApproveInit.MatchNumber, approved: true);
        var (adOk, cdOk, sigOk) = BuildTestWebAuthnAssertion(pwaSignKey, null, pwaRpId, pwaOrigin, canonOk, flags: 0x05, signCount: 2);
        var okResp = await dispatcher.DispatchAsync("promo-respond-ok",
            new RelayRpcRequest("respond", pairData.DeviceId.ToString(), deviceBearer, "198.51.100.10",
                JsonSerializer.Serialize(new RelayRespondRequest(postApproveInit.ChallengeId, true, postApproveInit.MatchNumber, sigOk, false, adOk, cdOk), RelayJson.Options),
                NewNonce()),
            CancellationToken.None);
        Assert.Equal(200, okResp.StatusCode);

        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            Assert.True(await db.AuditEvents.AnyAsync(a => a.EventType == "SecurityAlert_PrivilegedWebAppApproval"));
        }

        SqliteConnection.ClearAllPools();
        try { Directory.Delete(tempDir, recursive: true); } catch { }
    }

    [Fact]
    public async Task WebAppAuthenticator_TransientAdOutage_Returns503WithoutDemotingNormalUserDevice_AndRecoversImmediately()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "dg-ad-hiccup-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "dc.db");
        string tenantId = "corp-hiccup";
        string pwaOrigin = "https://mfa.corp.example";
        string pwaRpId = "mfa.corp.example";
        byte[] masterKey = RandomNumberGenerator.GetBytes(32);

        var securityOptions = new DomainGateSecurityOptions
        {
            AllowPrivilegedWebAppAuthenticators = true,
            PwaHostedSeparately = true
        };

        var relayKeys = new RelayKeyStore(tempDir);
        var normalAlice = new AdUserInfo("CORP", "alice", "alice@corp.local", "Alice Normal", "CN=Alice,OU=Users,DC=corp,DC=local",
            ["CN=Domain Users,CN=Users,DC=corp,DC=local", "S-1-5-21-100-200-300-513"],
            IsEnabled: true, TokenGroupsResolved: true, AdminCount: 0, ObjectSid: "S-1-5-21-100-200-300-1105");
        var toggleAd = new ToggleableAdService(normalAlice);

        var dcServices = new ServiceCollection();
        dcServices.AddLogging();
        dcServices.AddDbContext<DomainGateDbContext>(o => o.UseSqlite($"Data Source={dbPath}"));
        dcServices.AddSingleton<ISecretProtector>(new AesGcmSecretProtector(masterKey));
        dcServices.AddSingleton<ITokenHasher>(new HmacTokenHasher(RandomNumberGenerator.GetBytes(32)));
        dcServices.AddSingleton<IPasswordHasher, Argon2PasswordHasher>();
        dcServices.AddSingleton<ITotpAlgorithm, TotpAlgorithm>();
        dcServices.AddSingleton<IPushSignatureVerifier, PushSignatureVerifier>();
        dcServices.AddSingleton<IWebAuthnAssertionVerifier, DomainGate.Core.Crypto.WebAuthnAssertionVerifier>();
        dcServices.AddSingleton<IWebAuthnRegistrationVerifier, DomainGate.Core.Crypto.WebAuthnRegistrationVerifier>();
        dcServices.AddSingleton<IRateLimiter, SlidingWindowRateLimiter>();
        dcServices.AddSingleton<IDomainCanonicalizer>(IdentityDomainCanonicalizer.Instance);
        dcServices.AddSingleton(securityOptions);
        dcServices.AddScoped<IConsumedTokenStore, EfConsumedTokenStore>();
        dcServices.AddScoped<IDecisionTokenService>(sp => new HmacDecisionTokenService(RandomNumberGenerator.GetBytes(32), sp.GetRequiredService<IConsumedTokenStore>()));
        dcServices.AddScoped<IUserRepository, UserRepository>();
        dcServices.AddScoped<IPushChallengeRepository, PushChallengeRepository>();
        dcServices.AddScoped<IMachineRepository, MachineRepository>();
        dcServices.AddScoped<IPolicyRepository, PolicyRepository>();
        dcServices.AddScoped<ITrustedMachineSessionRepository, TrustedMachineSessionRepository>();
        dcServices.AddScoped<IAuditRepository, AuditRepository>();
        dcServices.AddScoped<IAuditLogger, CompositeAuditLogger>();
        dcServices.AddSingleton<IActiveDirectoryService>(toggleAd);
        dcServices.AddScoped<IPolicyEngine>(sp => new PolicyEngine(
            sp.GetRequiredService<IUserRepository>(),
            sp.GetRequiredService<IPolicyRepository>(),
            sp.GetRequiredService<IActiveDirectoryService>(),
            sp.GetRequiredService<IAuditLogger>(),
            sp.GetRequiredService<IDomainCanonicalizer>(),
            sp.GetRequiredService<ITrustedMachineSessionRepository>(),
            null,
            sp.GetRequiredService<DomainGateSecurityOptions>()));
        dcServices.AddScoped<MfaOrchestrator>();
        dcServices.AddScoped<EnrollmentService>();
        dcServices.AddSingleton(relayKeys);
        dcServices.AddSingleton(new RelayClientOptions { Url = "https://relay.corp.example", TenantId = tenantId, PwaOrigin = pwaOrigin });
        dcServices.AddSingleton<RelayRpcDispatcher>();

        await using var dcSp = dcServices.BuildServiceProvider();
        string pairCode;
        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            await db.Database.EnsureCreatedAsync();
            await relayKeys.InitializeFromDatabaseAsync(db, scope.ServiceProvider.GetRequiredService<ISecretProtector>());
            db.PolicyRules.Add(new DomainPolicyRule
            {
                Name = "AllUsers", Priority = 10, TargetAdGroup = "*",
                RequireForLogon = true, RequireForUnlock = true, RequireForRdp = true,
                AllowWebAppAuthenticators = true, AllowPrivilegedWebAppAuthenticators = true, IsEnabled = true
            });
            var alice = new UserAccount { Domain = "CORP", SamAccountName = "alice", DisplayName = "Alice Normal" };
            db.Users.Add(alice);
            await db.SaveChangesAsync();
            pairCode = (await scope.ServiceProvider.GetRequiredService<EnrollmentService>()
                .IssuePushPairingCodeAsync(alice.Id, 15, "superadmin")).PairingCode;
        }

        var dispatcher = dcSp.GetRequiredService<RelayRpcDispatcher>();
        using var pwaSignKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var pwaEncKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        byte[] credIdBytes = RandomNumberGenerator.GetBytes(32);
        string credId = RelayCrypto.Base64UrlEncode(credIdBytes);
        string normCode = RelayCrypto.NormalizePairingCodeAscii(pairCode);
        var (attB64, regCdB64) = BuildTestWebAuthnRegistration(
            pwaSignKey, null, pwaRpId, pwaOrigin, $"DGv2|PAIR|{tenantId}|{normCode}", credIdBytes);

        string pairNonce = NewNonce();
        var pairPayload = new RelayPairRequest(
            "CORP", "alice", pairCode, "Alice PWA", pwaSignKey.ExportSubjectPublicKeyInfoPem(),
            Convert.ToBase64String(pwaEncKey.ExportSubjectPublicKeyInfo()),
            DevicePlatform: "pwa", WebAuthnCredentialId: credId, WebAuthnOrigin: pwaOrigin,
            WebAuthnAttestationObjectBase64: attB64, WebAuthnClientDataJsonBase64: regCdB64);
        var env = RelayCrypto.EciesEncrypt(
            relayKeys.ServerPairingEncryptionPublicKeySpkiDer,
            Encoding.UTF8.GetBytes(JsonSerializer.Serialize(pairPayload, RelayJson.Options)),
            RelayCrypto.BuildPairingRequestAad(tenantId, pairNonce));

        var pairResp = await dispatcher.DispatchAsync("h-pair",
            new RelayRpcRequest("pair", null, null, "198.51.100.10",
                JsonSerializer.Serialize(new RelayEncryptedPairRequest(env), RelayJson.Options), pairNonce),
            CancellationToken.None);
        Assert.Equal(200, pairResp.StatusCode);
        var pairData = JsonSerializer.Deserialize<RelayPairResponse>(pairResp.BodyJson, RelayJson.Options)!;
        string deviceBearer = Encoding.UTF8.GetString(RelayCrypto.EciesDecrypt(
            pwaEncKey, pairData.EncryptedDeviceBearerToken!,
            RelayCrypto.BuildPairingResponseBearerAad(tenantId, pairData.DeviceId, pairNonce)));

        PushInitiationResult init;
        string challengeNonce;
        using (var scope = dcSp.CreateScope())
        {
            var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
            init = await orch.InitiatePushAsync(new PushInitiationRequest(
                "CORP", "alice", "WS-01", "10.0.0.20", LogonScenario.RemoteDesktop, "corr-hiccup-init"));
            Assert.True(init.Succeeded);
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            challengeNonce = (await db.PushChallenges.AsNoTracking().FirstAsync(c => c.Id == init.ChallengeId)).ChallengeNonce;
        }

        // 1. Simulate transient AD outage -> pending & respond MUST return 503 ("Directory unavailable, try again."),
        // single AD lookup per request, and MUST NOT demote alice's normal web-app device to Pending!
        toggleAd.ThrowOutage = true;
        toggleAd.CallCount = 0;

        var pendingDuringOutage = await dispatcher.DispatchAsync("h-pend-outage",
            new RelayRpcRequest("pending", pairData.DeviceId.ToString(), deviceBearer, "198.51.100.10", "{}", NewNonce()),
            CancellationToken.None);
        Assert.Equal(503, pendingDuringOutage.StatusCode);
        Assert.Equal(1, toggleAd.CallCount); // Single AD lookup (no double lookup!)

        string canon = RelayCrypto.BuildApprovalPayloadV2(tenantId, init.ChallengeId, challengeNonce, init.MatchNumber, approved: true);
        var (ad1, cd1, sig1) = BuildTestWebAuthnAssertion(pwaSignKey, null, pwaRpId, pwaOrigin, canon, flags: 0x05, signCount: 1);
        toggleAd.CallCount = 0;
        var respondDuringOutage = await dispatcher.DispatchAsync("h-resp-outage",
            new RelayRpcRequest("respond", pairData.DeviceId.ToString(), deviceBearer, "198.51.100.10",
                JsonSerializer.Serialize(new RelayRespondRequest(init.ChallengeId, true, init.MatchNumber, sig1, false, ad1, cd1), RelayJson.Options),
                NewNonce()),
            CancellationToken.None);
        Assert.Equal(503, respondDuringOutage.StatusCode);
        Assert.Contains("Directory unavailable", respondDuringOutage.BodyJson, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, toggleAd.CallCount);

        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var dev = await db.PushDevices.AsNoTracking().FirstAsync(d => d.Id == pairData.DeviceId);
            Assert.True(dev.IsActive);
            Assert.Equal("Approved", dev.ApprovalStatus);
            Assert.False(await db.AuditEvents.AnyAsync(a => a.EventType == "SecurityAlert_PrivilegedWebAppRequiresApproval"));

            var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
            var initOutage = await orch.InitiatePushAsync(new PushInitiationRequest(
                "CORP", "alice", "WS-01", "10.0.0.20", LogonScenario.RemoteDesktop, "corr-outage-init"));
            Assert.False(initOutage.Succeeded);
            Assert.Equal("Directory unavailable, try again.", initOutage.Message);

            // Also verify incomplete tokenGroups resolves to AccountPrivilegeStatus.Unknown (not demoted!)
            toggleAd.ThrowOutage = false;
            toggleAd.CurrentUser = normalAlice with { TokenGroupsResolved = false };
            var policyEngine = scope.ServiceProvider.GetRequiredService<IPolicyEngine>();
            Assert.Equal(AccountPrivilegeStatus.Unknown, await policyEngine.GetAccountPrivilegeStatusAsync("CORP", "alice"));
        }

        var respondIncompleteGroups = await dispatcher.DispatchAsync("h-resp-tokengroups",
            new RelayRpcRequest("respond", pairData.DeviceId.ToString(), deviceBearer, "198.51.100.10",
                JsonSerializer.Serialize(new RelayRespondRequest(init.ChallengeId, true, init.MatchNumber, sig1, false, ad1, cd1), RelayJson.Options),
                NewNonce()),
            CancellationToken.None);
        Assert.Equal(503, respondIncompleteGroups.StatusCode);

        // 2. AD recovers -> alice's device works immediately with HTTP 200 and zero admin intervention!
        toggleAd.CurrentUser = normalAlice;
        var recoverResp = await dispatcher.DispatchAsync("h-resp-recover",
            new RelayRpcRequest("respond", pairData.DeviceId.ToString(), deviceBearer, "198.51.100.10",
                JsonSerializer.Serialize(new RelayRespondRequest(init.ChallengeId, true, init.MatchNumber, sig1, false, ad1, cd1), RelayJson.Options),
                NewNonce()),
            CancellationToken.None);
        Assert.Equal(200, recoverResp.StatusCode);

        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var dev = await db.PushDevices.AsNoTracking().FirstAsync(d => d.Id == pairData.DeviceId);
            Assert.True(dev.IsActive);
            Assert.Equal("Approved", dev.ApprovalStatus);
            Assert.False(await db.AuditEvents.AnyAsync(a => a.EventType == "SecurityAlert_PrivilegedWebAppRequiresApproval"));
        }

        SqliteConnection.ClearAllPools();
        try { Directory.Delete(tempDir, recursive: true); } catch { }
    }

    private static (string AttestationObjectB64, string ClientDataB64) BuildTestWebAuthnRegistration(
        ECDsa? ecKey,
        RSA? rsaKey,
        string rpId,
        string origin,
        string expectedChallengePayload,
        byte[] credIdBytes,
        byte flags = 0x45,
        uint signCount = 0,
        bool crossOrigin = false,
        string clientType = "webauthn.create")
    {
        byte[] coseKey;
        using (var ms = new MemoryStream())
        {
            if (ecKey is not null)
            {
                var p = ecKey.ExportParameters(false);
                WriteCborHeader(ms, 5, 5); // map(5)
                WriteCborInt(ms, 1); WriteCborInt(ms, 2);   // kty: EC2
                WriteCborInt(ms, 3); WriteCborInt(ms, -7);  // alg: ES256
                WriteCborInt(ms, -1); WriteCborInt(ms, 1);  // crv: P-256
                WriteCborInt(ms, -2); WriteCborBytes(ms, p.Q.X!);
                WriteCborInt(ms, -3); WriteCborBytes(ms, p.Q.Y!);
            }
            else
            {
                var p = rsaKey!.ExportParameters(false);
                WriteCborHeader(ms, 5, 4); // map(4)
                WriteCborInt(ms, 1); WriteCborInt(ms, 3);    // kty: RSA
                WriteCborInt(ms, 3); WriteCborInt(ms, -257); // alg: RS256
                WriteCborInt(ms, -1); WriteCborBytes(ms, p.Modulus!);
                WriteCborInt(ms, -2); WriteCborBytes(ms, p.Exponent!);
            }
            coseKey = ms.ToArray();
        }

        byte[] authData = new byte[55 + credIdBytes.Length + coseKey.Length];
        Buffer.BlockCopy(SHA256.HashData(Encoding.UTF8.GetBytes(rpId.ToLowerInvariant())), 0, authData, 0, 32);
        authData[32] = flags;
        BinaryPrimitives.WriteUInt32BigEndian(authData.AsSpan(33, 4), signCount);
        // [37..53) aaguid = 16 zero bytes
        BinaryPrimitives.WriteUInt16BigEndian(authData.AsSpan(53, 2), (ushort)credIdBytes.Length);
        Buffer.BlockCopy(credIdBytes, 0, authData, 55, credIdBytes.Length);
        Buffer.BlockCopy(coseKey, 0, authData, 55 + credIdBytes.Length, coseKey.Length);

        byte[] attObj;
        using (var ms = new MemoryStream())
        {
            WriteCborHeader(ms, 5, 3); // map(3): fmt, attStmt, authData
            WriteCborText(ms, "fmt"); WriteCborText(ms, "none");
            WriteCborText(ms, "attStmt"); WriteCborHeader(ms, 5, 0);
            WriteCborText(ms, "authData"); WriteCborBytes(ms, authData);
            attObj = ms.ToArray();
        }

        string challengeB64Url = RelayCrypto.Base64UrlEncode(SHA256.HashData(Encoding.UTF8.GetBytes(expectedChallengePayload)));
        string clientDataJson = JsonSerializer.Serialize(new
        {
            type = clientType,
            challenge = challengeB64Url,
            origin,
            crossOrigin
        });
        return (Convert.ToBase64String(attObj), Convert.ToBase64String(Encoding.UTF8.GetBytes(clientDataJson)));
    }

    private static void WriteCborHeader(MemoryStream ms, int major, ulong val)
    {
        byte m = (byte)(major << 5);
        if (val < 24) ms.WriteByte((byte)(m | val));
        else if (val <= 0xFF) { ms.WriteByte((byte)(m | 24)); ms.WriteByte((byte)val); }
        else if (val <= 0xFFFF)
        {
            ms.WriteByte((byte)(m | 25));
            Span<byte> b = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(b, (ushort)val);
            ms.Write(b);
        }
        else
        {
            ms.WriteByte((byte)(m | 26));
            Span<byte> b = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(b, (uint)val);
            ms.Write(b);
        }
    }

    private static void WriteCborInt(MemoryStream ms, long v)
    {
        if (v >= 0) WriteCborHeader(ms, 0, (ulong)v);
        else WriteCborHeader(ms, 1, (ulong)(-1L - v));
    }

    private static void WriteCborBytes(MemoryStream ms, byte[] data)
    {
        WriteCborHeader(ms, 2, (ulong)data.Length);
        ms.Write(data);
    }

    private static void WriteCborText(MemoryStream ms, string text)
    {
        byte[] utf8 = Encoding.UTF8.GetBytes(text);
        WriteCborHeader(ms, 3, (ulong)utf8.Length);
        ms.Write(utf8);
    }

    private static (string AuthDataB64, string ClientDataB64, string SigB64) BuildTestWebAuthnAssertion(
        ECDsa? ecKey,
        RSA? rsaKey,
        string rpId,
        string origin,
        string canonicalPayload,
        byte flags,
        uint signCount,
        bool crossOrigin = false,
        string clientType = "webauthn.get")
    {
        byte[] authData = new byte[37];
        byte[] rpIdHash = SHA256.HashData(Encoding.UTF8.GetBytes(rpId.ToLowerInvariant()));
        Buffer.BlockCopy(rpIdHash, 0, authData, 0, 32);
        authData[32] = flags;
        BinaryPrimitives.WriteUInt32BigEndian(authData.AsSpan(33, 4), signCount);

        string challengeB64Url = RelayCrypto.Base64UrlEncode(SHA256.HashData(Encoding.UTF8.GetBytes(canonicalPayload)));
        string clientDataJson = JsonSerializer.Serialize(new
        {
            type = clientType,
            challenge = challengeB64Url,
            origin,
            crossOrigin
        });
        byte[] clientDataBytes = Encoding.UTF8.GetBytes(clientDataJson);
        byte[] clientDataHash = SHA256.HashData(clientDataBytes);

        byte[] signedData = new byte[authData.Length + clientDataHash.Length];
        Buffer.BlockCopy(authData, 0, signedData, 0, authData.Length);
        Buffer.BlockCopy(clientDataHash, 0, signedData, authData.Length, clientDataHash.Length);

        byte[] sig = ecKey is not null
            ? ecKey.SignData(signedData, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)
            : rsaKey!.SignData(signedData, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        return (Convert.ToBase64String(authData), Convert.ToBase64String(clientDataBytes), Convert.ToBase64String(sig));
    }

    private sealed class MapAdService(Dictionary<string, AdUserInfo> users) : IActiveDirectoryService
    {
        public Task<AdUserInfo?> ResolveUserAsync(string domain, string username, CancellationToken ct = default) =>
            Task.FromResult(users.TryGetValue(username, out var u) ? u : null);
    }

    private sealed class FakeFcmPushSender : IPushNotificationSender
    {
        public bool IsConfigured => true;
        public bool IsFcmConfigured => true;
        public string ProviderName => "FCM HTTP v1 (fake)";
        public Task<PushWakeupDeliveryResult> SendWakeupAsync(StoredPushToken target, PushWakeMessage wake, CancellationToken ct = default) =>
            Task.FromResult(new PushWakeupDeliveryResult(true));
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

    private sealed class ToggleableAdService(AdUserInfo? initialUser) : IActiveDirectoryService
    {
        public AdUserInfo? CurrentUser { get; set; } = initialUser;
        public bool ThrowOutage { get; set; }
        public int CallCount { get; set; }

        public Task<AdUserInfo?> ResolveUserAsync(string domain, string username, CancellationToken ct = default)
        {
            CallCount++;
            if (ThrowOutage)
                throw new InvalidOperationException("Simulated transient AD hiccup");
            return Task.FromResult(CurrentUser);
        }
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
