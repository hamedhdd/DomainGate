using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DomainGate.Core.Crypto;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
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
    [Fact]
    public void RelayCrypto_EciesRoundTrip_DetectsTampering_AndQrPayloadRoundTrips()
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

        // QR pairing payload round-trip + deterministic fingerprint format
        using var serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] serverSpki = serverKey.ExportSubjectPublicKeyInfo();
        string fp = RelayCrypto.ComputePublicKeyFingerprint(serverSpki);
        Assert.StartsWith("SHA256:", fp);
        Assert.Equal(46, fp.Length); // "SHA256:" (7) + 32 hex + 7 hyphens

        var qr = new PairingQrPayload(2, "https://relay.example.com", "corp-a", "ABR", "alice", "AB12-CD34",
            Convert.ToBase64String(serverSpki), fp);
        string uri = RelayCrypto.EncodePairingQrUri(qr);
        Assert.StartsWith("domaingate://pair?d=", uri);
        var decoded = RelayCrypto.DecodePairingQrUri(uri);
        Assert.Equal(qr, decoded);
    }

    [Fact]
    public async Task OutboundRelay_FullZeroKnowledgeE2E_OneTapApprove_AndFraudReport()
    {
        // 1. Set up isolated DC database & services (NO inbound HTTP listener on DC!)
        string tempDir = Path.Combine(Path.GetTempPath(), "dg-relay-e2e-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "dc.db");

        using var relayKeys = new RelayKeyStore(tempDir);
        const string tenantId = "acme-prod";

        // 2. Start real DomainGate.Relay Kestrel server on an ephemeral loopback port pinned to DC's RelayClientPublicKeyPem
        var relayOpts = new RelayOptions
        {
            TenantId = tenantId,
            AllowedServerPublicKeyPem = relayKeys.RelayClientPublicKeyPem,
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
        relayApp.MapGet("/health", (RelayOptions o, RelayConnectionPool p) =>
            Results.Ok(new { status = "healthy", tenantId = o.TenantId, connectedServers = p.ConnectedServerCount }));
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
            var (avail, resp) = await pool.ForwardRpcAsync(rpcReq! with { ClientIp = "203.0.113.55" }, ctx.RequestAborted);
            if (!avail) return Results.StatusCode(503);
            if (resp is null) return Results.StatusCode(504);
            return Results.Json(resp, RelayJson.Options);
        });
        relayApp.MapPost("/v1/t/{tid}/push-token", async (string tid, HttpContext ctx, RelayOptions o, IRelayTokenStore ts) =>
        {
            if (!string.Equals(tid, o.TenantId, StringComparison.OrdinalIgnoreCase)) return Results.NotFound();
            var body = await JsonSerializer.DeserializeAsync<RegisterPushTokenRequest>(ctx.Request.Body, RelayJson.Options, ctx.RequestAborted);
            string canonical = $"DGv2|PUSHREG|{o.TenantId}|{body!.DeviceRoutingId.Trim()}";
            if (!RelayCrypto.VerifyUtf8SignaturePem(o.AllowedServerPublicKeyPem, canonical, body.RoutingSecret))
                return Results.Unauthorized();
            ts.Upsert(body.DeviceRoutingId.Trim(), body.Platform, body.PushToken);
            return Results.Ok(new { registered = true });
        });

        await relayApp.StartAsync();
        string relayBaseUrl = relayApp.Services.GetRequiredService<IServer>()
            .Features.Get<IServerAddressesFeature>()!.Addresses.First();

        // 3. Build DC DI container + outbound RelayConnectorHostedService
        var dcServices = new ServiceCollection();
        byte[] masterKey = RandomNumberGenerator.GetBytes(32);
        var relayClientOpts = new RelayClientOptions { Url = relayBaseUrl, TenantId = tenantId };

        dcServices.AddDbContext<DomainGateDbContext>(opt => opt.UseSqlite($"Data Source={dbPath}"));
        dcServices.AddSingleton<ISecretProtector>(new AesGcmSecretProtector(masterKey));
        dcServices.AddSingleton<IPasswordHasher, Argon2PasswordHasher>();
        dcServices.AddSingleton<ITokenHasher>(new HmacTokenHasher(masterKey));
        dcServices.AddSingleton<ITotpAlgorithm, TotpAlgorithm>();
        dcServices.AddSingleton<IPushSignatureVerifier, PushSignatureVerifier>();
        dcServices.AddSingleton<IDecisionTokenService>(new HmacDecisionTokenService(masterKey));
        dcServices.AddSingleton<IRateLimiter, SlidingWindowRateLimiter>();
        dcServices.AddSingleton<IDomainCanonicalizer>(IdentityDomainCanonicalizer.Instance);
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
        dcServices.AddScoped<EnrollmentService>();
        dcServices.AddScoped<MfaOrchestrator>();
        dcServices.AddLogging();

        await using var dcSp = dcServices.BuildServiceProvider();
        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            await db.Database.EnsureCreatedAsync();
            db.PolicyRules.Add(new DomainPolicyRule { Name = "Default One-Tap", Priority = 100, TargetAdGroup = "*", RequirePushNumberMatching = false });
            await db.SaveChangesAsync();
        }

        // Start outbound WSS connector from DC -> Relay
        var connector = dcSp.GetRequiredService<RelayConnectorHostedService>();
        using var cts = new CancellationTokenSource();
        await connector.StartAsync(cts.Token);

        // Wait up to 5s for outbound WS handshake
        for (int i = 0; i < 50 && !connector.GetStatusSnapshot().Connected; i++)
            await Task.Delay(100);
        Assert.True(connector.GetStatusSnapshot().Connected, $"RelayConnector failed to connect: {connector.GetStatusSnapshot().LastError}");

        using var phoneHttp = new HttpClient { BaseAddress = new Uri(relayBaseUrl) };
        var healthJson = await phoneHttp.GetFromJsonAsync<JsonElement>("/health");
        Assert.Equal(1, healthJson.GetProperty("connectedServers").GetInt32());

        // 4. Admin creates user & issues one-time pairing code (QR)
        string pairingCode;
        using (var scope = dcSp.CreateScope())
        {
            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
            var user = await enroll.EnsureUserAsync("ABR", "hamed", "Hamed");
            var issued = await enroll.IssuePushPairingCodeAsync(user.Id, 15, "secadmin");
            pairingCode = issued.PairingCode;
        }

        // 5. Phone generates hardware P-256 Signing Key + P-256 ECDH Encryption Key and pairs via Relay
        using var phoneSignKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var phoneEncKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

        var pairBody = new RelayPairRequest(
            "ABR", "hamed", pairingCode, "Pixel 9 Pro",
            phoneSignKey.ExportSubjectPublicKeyInfoPem(),
            Convert.ToBase64String(phoneEncKey.ExportSubjectPublicKeyInfo()));
        var pairRpc = new RelayRpcRequest("pair", null, null, null, JsonSerializer.Serialize(pairBody, RelayJson.Options));
        var pairHttpResp = await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/rpc", pairRpc, RelayJson.Options);
        Assert.Equal(HttpStatusCode.OK, pairHttpResp.StatusCode);

        var pairEnvelope = await pairHttpResp.Content.ReadFromJsonAsync<RelayRpcResponse>(RelayJson.Options);
        Assert.NotNull(pairEnvelope);
        Assert.Equal(200, pairEnvelope!.StatusCode);
        Assert.False(string.IsNullOrWhiteSpace(pairEnvelope.ServerSignatureBase64));

        var pairData = JsonSerializer.Deserialize<RelayPairResponse>(pairEnvelope.BodyJson, RelayJson.Options)!;
        Assert.Equal(relayKeys.ServerSigningKeyFingerprint, pairData.ServerKeyFingerprint);
        Assert.False(string.IsNullOrWhiteSpace(pairData.DeviceRoutingId));
        Assert.False(string.IsNullOrWhiteSpace(pairData.RoutingSecret));

        // 6. Phone registers FCM token with DC-signed routingSecret; forged secret is rejected with 401
        var badTokenReg = await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/push-token",
            new RegisterPushTokenRequest(pairData.DeviceRoutingId, "Zm9yZ2Vk", "android", "fcm-tok-bad"), RelayJson.Options);
        Assert.Equal(HttpStatusCode.Unauthorized, badTokenReg.StatusCode);

        var goodTokenReg = await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/push-token",
            new RegisterPushTokenRequest(pairData.DeviceRoutingId, pairData.RoutingSecret, "android", "fcm-tok-real-123"), RelayJson.Options);
        Assert.Equal(HttpStatusCode.OK, goodTokenReg.StatusCode);

        // 7. Workstation initiates One-Tap Push on DC -> Relay emits opaque wake-up (zero PII!)
        PushInitiationResult initRes;
        using (var scope = dcSp.CreateScope())
        {
            var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
            initRes = await orch.InitiatePushAsync(new PushInitiationRequest(
                "ABR", "hamed", "RDP-SRV-01", "10.0.5.22", LogonScenario.RemoteDesktop, "corr-e2e-1"));
        }
        Assert.True(initRes.Succeeded);
        Assert.False(initRes.RequireNumberMatch);
        Assert.Equal(string.Empty, initRes.MatchNumber);

        // Confirm wake-up arrived at IPushNotificationSender for the opaque routing ID
        for (int i = 0; i < 30 && wakeCapture.Sent.Count == 0; i++) await Task.Delay(50);
        Assert.Single(wakeCapture.Sent);
        Assert.Equal(pairData.DeviceRoutingId, wakeCapture.Sent[0].Target.DeviceRoutingId);
        Assert.Equal(initRes.ChallengeId, wakeCapture.Sent[0].Wake.ChallengeId);

        // 8. Phone fetches pending challenges via Relay -> raw JSON MUST NOT leak machineName in plaintext (E2EE!)
        var pendRpc = new RelayRpcRequest("pending", pairData.DeviceId.ToString(), pairData.DeviceBearerToken, null, "{}");
        var pendHttpResp = await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/rpc", pendRpc, RelayJson.Options);
        var pendEnv = await pendHttpResp.Content.ReadFromJsonAsync<RelayRpcResponse>(RelayJson.Options);
        Assert.NotNull(pendEnv);
        Assert.Equal(200, pendEnv!.StatusCode);
        Assert.DoesNotContain("RDP-SRV-01", pendEnv.BodyJson, StringComparison.OrdinalIgnoreCase);

        var pendData = JsonSerializer.Deserialize<RelayPendingResponse>(pendEnv.BodyJson, RelayJson.Options)!;
        var item = Assert.Single(pendData.Challenges);
        Assert.NotNull(item.EncryptedDetails);
        Assert.Null(item.PlaintextDetails);

        // Decrypt ECIES envelope on phone with phone's P-256 ECDH private key
        byte[] aad = Encoding.UTF8.GetBytes($"{tenantId}|{item.ChallengeId:N}");
        byte[] plainBytes = RelayCrypto.EciesDecrypt(phoneEncKey, item.EncryptedDetails!, aad);
        var details = JsonSerializer.Deserialize<DecryptedChallengeDetails>(plainBytes, RelayJson.Options)!;
        Assert.Equal("RDP-SRV-01", details.MachineName);
        Assert.Equal("10.0.5.22", details.ClientIp);
        Assert.False(details.RequireNumberMatch);

        // 9. Phone approves with One-Tap + Biometric (DGv2 signature, empty matchNumber) via Relay
        string canonicalApprove = RelayCrypto.BuildApprovalPayloadV2(tenantId, details.ChallengeId, details.ChallengeNonce, "", approved: true);
        string approveSig = RelayCrypto.SignUtf8DerBase64(phoneSignKey, canonicalApprove);
        var approveRpc = new RelayRpcRequest("respond", pairData.DeviceId.ToString(), pairData.DeviceBearerToken, null,
            JsonSerializer.Serialize(new RelayRespondRequest(details.ChallengeId, true, "", approveSig, false), RelayJson.Options));
        var approveResp = await (await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/rpc", approveRpc, RelayJson.Options))
            .Content.ReadFromJsonAsync<RelayRpcResponse>(RelayJson.Options);
        Assert.Equal(200, approveResp!.StatusCode);

        // DC mints single-use DecisionToken for workstation
        using (var scope = dcSp.CreateScope())
        {
            var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
            var status = await orch.GetPushStatusAsync(details.ChallengeId, "RDP-SRV-01");
            Assert.Equal(PushChallengeStatus.Approved, status.Status);
            Assert.False(string.IsNullOrWhiteSpace(status.DecisionToken));
        }

        // 10. Anti-MFA-fatigue: "This wasn't me" (FraudReported=true) writes SecurityAlert_PushFraudReported and applies 5m cooldown
        PushInitiationResult fraudInit;
        using (var scope = dcSp.CreateScope())
        {
            var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
            fraudInit = await orch.InitiatePushAsync(new PushInitiationRequest(
                "ABR", "hamed", "ATTACKER-PC", "198.51.100.9", LogonScenario.RemoteDesktop, "corr-e2e-2"));
        }
        Assert.True(fraudInit.Succeeded);

        var pend2 = JsonSerializer.Deserialize<RelayPendingResponse>(
            (await (await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/rpc", pendRpc, RelayJson.Options))
                .Content.ReadFromJsonAsync<RelayRpcResponse>(RelayJson.Options))!.BodyJson, RelayJson.Options)!;
        var item2 = Assert.Single(pend2.Challenges);
        var details2 = JsonSerializer.Deserialize<DecryptedChallengeDetails>(
            RelayCrypto.EciesDecrypt(phoneEncKey, item2.EncryptedDetails!, Encoding.UTF8.GetBytes($"{tenantId}|{item2.ChallengeId:N}")),
            RelayJson.Options)!;

        string canonicalFraud = RelayCrypto.BuildApprovalPayloadV2(tenantId, details2.ChallengeId, details2.ChallengeNonce, "", approved: false, fraudReported: true);
        string fraudSig = RelayCrypto.SignUtf8DerBase64(phoneSignKey, canonicalFraud);
        var fraudRpc = new RelayRpcRequest("respond", pairData.DeviceId.ToString(), pairData.DeviceBearerToken, null,
            JsonSerializer.Serialize(new RelayRespondRequest(details2.ChallengeId, false, "", fraudSig, FraudReported: true), RelayJson.Options));
        var fraudResp = await (await phoneHttp.PostAsJsonAsync($"/v1/t/{tenantId}/rpc", fraudRpc, RelayJson.Options))
            .Content.ReadFromJsonAsync<RelayRpcResponse>(RelayJson.Options);
        Assert.Equal(200, fraudResp!.StatusCode);

        using (var scope = dcSp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            bool hasFraudAlert = await db.AuditEvents.AnyAsync(a => a.EventType == "SecurityAlert_PushFraudReported");
            Assert.True(hasFraudAlert);

            // Immediate follow-up push attempt is blocked by the 5-minute fraud cooldown
            var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
            var blocked = await orch.InitiatePushAsync(new PushInitiationRequest(
                "ABR", "hamed", "ATTACKER-PC", "198.51.100.9", LogonScenario.RemoteDesktop, "corr-e2e-3"));
            Assert.False(blocked.Succeeded);
        }

        // Clean shutdown
        cts.Cancel();
        await connector.StopAsync(CancellationToken.None);
        await relayApp.StopAsync();
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(tempDir, recursive: true); } catch { }
    }

    private sealed class RecordingPushSender : IPushNotificationSender
    {
        public bool IsConfigured => true;
        public string ProviderName => "TestRecorder";
        public List<(StoredPushToken Target, PushWakeMessage Wake)> Sent { get; } = [];

        public Task<bool> SendWakeupAsync(StoredPushToken target, PushWakeMessage wake, CancellationToken ct = default)
        {
            Sent.Add((target, wake));
            return Task.FromResult(true);
        }
    }
}
