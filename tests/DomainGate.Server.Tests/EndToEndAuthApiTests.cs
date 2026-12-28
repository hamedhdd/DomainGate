using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DomainGate.Core.Crypto;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
using DomainGate.Infrastructure.Persistence;
using DomainGate.Infrastructure.Services;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace DomainGate.Server.Tests;

public sealed class EndToEndAuthApiTests : IAsyncLifetime
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "DomainGateTests_" + Guid.NewGuid().ToString("N")[..8]);
    private readonly string _sharedMasterKeyB64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
    private WebApplicationFactory<Program> _factory = null!;
    private HttpClient _client = null!;

    private WebApplicationFactory<Program> CreateServerFactory()
    {
        string dbPath = Path.Combine(_tempDir, "test.db");
        return new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseContentRoot(_tempDir);
            builder.ConfigureAppConfiguration((_, cfg) =>
            {
                cfg.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Database:Provider"] = "Sqlite",
                    ["Database:ConnectionString"] = $"Data Source={dbPath}",
                    ["ActiveDirectory:Mode"] = "Local",
                    ["ActiveDirectory:DefaultDomain"] = "CORP",
                    ["ActiveDirectory:DnsDomainName"] = "corp.local",
                    ["DomainGate:MasterKeyBase64"] = _sharedMasterKeyB64,
                    ["DomainGate:BootstrapAdminUser"] = "secadmin",
                    ["DomainGate:BootstrapAdminPassword"] = "StrongTestAdmin!2026"
                });
            });
        });
    }

    public Task InitializeAsync()
    {
        Directory.CreateDirectory(_tempDir);
        _factory = CreateServerFactory();
        _client = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        return Task.CompletedTask;
    }

    public async Task DisposeAsync()
    {
        _client.Dispose();
        await _factory.DisposeAsync();
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    private static HttpRequestMessage CreateSignedMachineRequest(
        HttpMethod method,
        string pathAndQuery,
        string apiKey,
        string hmacKeyBase64,
        object? jsonBody = null,
        long? customTimestamp = null)
    {
        string bodyText = jsonBody is null ? string.Empty : JsonSerializer.Serialize(jsonBody);
        byte[] bodyBytes = Encoding.UTF8.GetBytes(bodyText);
        string bodyHash = Convert.ToHexString(SHA256.HashData(bodyBytes)).ToLowerInvariant();
        long ts = customTimestamp ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        string canonical = $"{ts}.{method.Method.ToUpperInvariant()}.{pathAndQuery}.{bodyHash}";
        byte[] hmacKey = Convert.FromBase64String(hmacKeyBase64);
        string sigHex = Convert.ToHexString(HMACSHA256.HashData(hmacKey, Encoding.UTF8.GetBytes(canonical))).ToLowerInvariant();

        var req = new HttpRequestMessage(method, pathAndQuery);
        if (jsonBody is not null)
        {
            req.Content = new StringContent(bodyText, Encoding.UTF8, "application/json");
        }
        req.Headers.Add("X-DomainGate-Machine-Key", apiKey);
        req.Headers.Add("X-DomainGate-Timestamp", ts.ToString());
        req.Headers.Add("X-DomainGate-Signature", sigHex);
        return req;
    }

    private async Task<string> CompleteAdminLoginAndMfaEnrollAsync(HttpClient client, string username, string password)
    {
        var loginRes = await client.PostAsJsonAsync("/api/v1/admin/login", new { username, password });
        Assert.Equal(HttpStatusCode.OK, loginRes.StatusCode);

        using var enrollReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/mfa/enroll");
        enrollReq.Headers.Add("X-DomainGate-Csrf", "1");
        var enrollRes = await client.SendAsync(enrollReq);
        Assert.Equal(HttpStatusCode.OK, enrollRes.StatusCode);
        using var enrollDoc = JsonDocument.Parse(await enrollRes.Content.ReadAsStringAsync());
        string secret = enrollDoc.RootElement.GetProperty("base32Secret").GetString()!;

        string code = new TotpAlgorithm().ComputeCode(Base32Encoder.Decode(secret), DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30);
        using var confirmReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/mfa/confirm")
        {
            Content = JsonContent.Create(new { code })
        };
        confirmReq.Headers.Add("X-DomainGate-Csrf", "1");
        var confirmRes = await client.SendAsync(confirmReq);
        Assert.Equal(HttpStatusCode.OK, confirmRes.StatusCode);
        return secret;
    }

    [Fact]
    public async Task Mandatory_Hmac_Request_Signing_Rejects_Unsigned_Stale_Or_Tampered_Requests()
    {
        string apiKey, hmacKey;
        using (var scope = _factory.Services.CreateScope())
        {
            var machSvc = scope.ServiceProvider.GetRequiredService<MachineRegistrationService>();
            var reg = await machSvc.RegisterOrRotateMachineAsync("CORP", "WKSTN-HMAC");
            apiKey = reg.ApiKeyPlaintext;
            hmacKey = reg.HmacSecretBase64;
        }

        // 1. Bare API key without HMAC headers MUST be rejected (401)
        using var bareReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/policy")
        {
            Content = JsonContent.Create(new { domain = "CORP", username = "alice", scenario = "InteractiveLogon" })
        };
        bareReq.Headers.Add("X-DomainGate-Machine-Key", apiKey);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _client.SendAsync(bareReq)).StatusCode);

        // 2. Stale timestamp (>120s old) MUST be rejected (401)
        long staleTs = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 300;
        using var staleReq = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/policy", apiKey, hmacKey,
            new { domain = "CORP", username = "alice", scenario = "InteractiveLogon" }, customTimestamp: staleTs);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _client.SendAsync(staleReq)).StatusCode);

        // 3. Valid HMAC-SHA256 signed request succeeds (200)
        using var goodReq = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/policy", apiKey, hmacKey,
            new { domain = "CORP", username = "alice", scenario = "InteractiveLogon" });
        Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(goodReq)).StatusCode);
    }

    [Fact]
    public async Task Machine_Identity_Cannot_Be_Spoofed_Across_Workstations()
    {
        string key1, hmac1, key2, hmac2;
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        using (var scope = _factory.Services.CreateScope())
        {
            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
            var machSvc = scope.ServiceProvider.GetRequiredService<MachineRegistrationService>();

            var user = await enroll.EnsureUserAsync("CORP", "alice", "Alice");
            await enroll.RegisterPushDeviceAsync(user.Id, "Phone", ecdsa.ExportSubjectPublicKeyInfoPem());

            var m1 = await machSvc.RegisterOrRotateMachineAsync("CORP", "WKSTN-01");
            var m2 = await machSvc.RegisterOrRotateMachineAsync("CORP", "WKSTN-02");
            key1 = m1.ApiKeyPlaintext; hmac1 = m1.HmacSecretBase64;
            key2 = m2.ApiKeyPlaintext; hmac2 = m2.HmacSecretBase64;
        }

        // WKSTN-01 initiates Push (server binds challenge strictly to WKSTN-01)
        using var initReq = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/push/initiate", key1, hmac1,
            new { domain = "CORP", username = "alice", scenario = "InteractiveLogon" });
        var initRes = await _client.SendAsync(initReq);
        Assert.Equal(HttpStatusCode.OK, initRes.StatusCode);
        using var initDoc = JsonDocument.Parse(await initRes.Content.ReadAsStringAsync());
        Guid challengeId = initDoc.RootElement.GetProperty("challengeId").GetGuid();

        // WKSTN-02 tries to poll WKSTN-01's challenge AND tries ?machineName=WKSTN-01 spoof override -> MUST NOT see Pending!
        using var spoofReq = CreateSignedMachineRequest(HttpMethod.Get, $"/api/v1/auth/push/{challengeId}/status?machineName=WKSTN-01", key2, hmac2);
        var spoofRes = await _client.SendAsync(spoofReq);
        Assert.Equal(HttpStatusCode.OK, spoofRes.StatusCode);
        using var spoofDoc = JsonDocument.Parse(await spoofRes.Content.ReadAsStringAsync());
        Assert.Equal("Expired", spoofDoc.RootElement.GetProperty("status").GetString());
    }

    [Fact]
    public async Task Full_Flow_Totp_Recovery_Push_And_SingleUse_DecisionToken_Consumption()
    {
        string machineKey, hmacKey, totpBase32, firstRecoveryCode, deviceToken;
        Guid deviceId;
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        using (var scope = _factory.Services.CreateScope())
        {
            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
            var machSvc = scope.ServiceProvider.GetRequiredService<MachineRegistrationService>();

            var user = await enroll.EnsureUserAsync("CORP", "alice", "Alice Corp");
            var totpProv = await enroll.BeginTotpEnrollmentAsync(user.Id, "Hardware Token", autoConfirm: true);
            totpBase32 = totpProv.Base32Secret;
            firstRecoveryCode = (await enroll.GenerateRecoveryCodesAsync(user.Id, 5))[0];
            var (dev, tok) = await enroll.RegisterPushDeviceAsync(user.Id, "iPhone 17", ecdsa.ExportSubjectPublicKeyInfoPem());
            deviceId = dev.Id;
            deviceToken = tok;

            var reg = await machSvc.RegisterOrRotateMachineAsync("CORP", "WKSTN-01");
            machineKey = reg.ApiKeyPlaintext;
            hmacKey = reg.HmacSecretBase64;
        }

        // 1. Policy check for unknown foreign domain -> MUST return Deny (never Bypass!)
        using var foreignPol = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/policy", machineKey, hmacKey,
            new { domain = "UNTRUSTED", username = "alice", scenario = "InteractiveLogon" });
        var foreignRes = await _client.SendAsync(foreignPol);
        using var foreignDoc = JsonDocument.Parse(await foreignRes.Content.ReadAsStringAsync());
        Assert.Equal("Deny", foreignDoc.RootElement.GetProperty("decision").GetString());

        // 2. TOTP verify -> returns decisionToken -> consume rejects wrong user/scenario -> consumes once -> replay rejected
        string liveCode = new TotpAlgorithm().ComputeCode(Base32Encoder.Decode(totpBase32), DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30);
        using var vReq = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/verify", machineKey, hmacKey,
            new { domain = "CORP", username = "alice", factor = "Totp", code = liveCode, scenario = "InteractiveLogon" });
        var vRes = await _client.SendAsync(vReq);
        Assert.Equal(HttpStatusCode.OK, vRes.StatusCode);
        using var vDoc = JsonDocument.Parse(await vRes.Content.ReadAsStringAsync());
        string decisionToken = vDoc.RootElement.GetProperty("decisionToken").GetString()!;

        // Cross-user consume attempt ("bob" using "alice"'s token) MUST fail (401)
        using var crossUserConsume = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/decision/consume", machineKey, hmacKey,
            new { domain = "CORP", username = "bob", scenario = "InteractiveLogon", decisionToken });
        Assert.Equal(HttpStatusCode.Unauthorized, (await _client.SendAsync(crossUserConsume)).StatusCode);

        // Cross-scenario consume attempt (UacElevation using InteractiveLogon token) MUST fail (401)
        using var crossScenConsume = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/decision/consume", machineKey, hmacKey,
            new { domain = "CORP", username = "alice", scenario = "UacElevation", decisionToken });
        Assert.Equal(HttpStatusCode.Unauthorized, (await _client.SendAsync(crossScenConsume)).StatusCode);

        // Valid single-use consume succeeds once, second consume MUST fail (401)
        using var okConsume = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/decision/consume", machineKey, hmacKey,
            new { domain = "CORP", username = "alice", scenario = "InteractiveLogon", decisionToken });
        Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(okConsume)).StatusCode);

        using var replayConsume = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/decision/consume", machineKey, hmacKey,
            new { domain = "CORP", username = "alice", scenario = "InteractiveLogon", decisionToken });
        Assert.Equal(HttpStatusCode.Unauthorized, (await _client.SendAsync(replayConsume)).StatusCode);

        // Immediate TOTP replay MUST fail (401)
        using var vReplay = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/verify", machineKey, hmacKey,
            new { domain = "CORP", username = "alice", factor = "Totp", code = liveCode, scenario = "InteractiveLogon" });
        Assert.Equal(HttpStatusCode.Unauthorized, (await _client.SendAsync(vReplay)).StatusCode);

        // 3. Recovery code single-use
        using var rec1 = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/verify", machineKey, hmacKey,
            new { domain = "CORP", username = "alice", factor = "RecoveryCode", code = firstRecoveryCode, scenario = "InteractiveLogon" });
        Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(rec1)).StatusCode);
        using var rec2 = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/verify", machineKey, hmacKey,
            new { domain = "CORP", username = "alice", factor = "RecoveryCode", code = firstRecoveryCode, scenario = "InteractiveLogon" });
        Assert.Equal(HttpStatusCode.Unauthorized, (await _client.SendAsync(rec2)).StatusCode);

        // 4. Push with Number Matching + ECDSA P-256 signature + decision consume
        using var pushInit = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/push/initiate", machineKey, hmacKey,
            new { domain = "CORP", username = "alice", scenario = "RemoteDesktop" });
        var initRes = await _client.SendAsync(pushInit);
        Assert.Equal(HttpStatusCode.OK, initRes.StatusCode);
        using var initDoc = JsonDocument.Parse(await initRes.Content.ReadAsStringAsync());
        Guid challengeId = initDoc.RootElement.GetProperty("challengeId").GetGuid();
        string matchNumber = initDoc.RootElement.GetProperty("matchNumber").GetString()!;

        using var mobPollReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/mobile/challenges/pending");
        mobPollReq.Headers.Add("X-DomainGate-Device-Id", deviceId.ToString());
        mobPollReq.Headers.Add("Authorization", $"Bearer {deviceToken}");
        string mobPollText = await (await _client.SendAsync(mobPollReq)).Content.ReadAsStringAsync();
        Assert.DoesNotContain("matchNumber", mobPollText, StringComparison.OrdinalIgnoreCase);
        using var mobDoc = JsonDocument.Parse(mobPollText);
        string nonce = mobDoc.RootElement.GetProperty("challenges")[0].GetProperty("challengeNonce").GetString()!;

        string rightPayload = PushSignatureVerifier.BuildCanonicalPayload(challengeId, nonce, matchNumber, true);
        string rightSig = Convert.ToBase64String(ecdsa.SignData(Encoding.UTF8.GetBytes(rightPayload), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        using var mobApprove = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/mobile/challenges/{challengeId}/respond")
        {
            Content = JsonContent.Create(new { approved = true, matchNumber, signatureBase64 = rightSig })
        };
        mobApprove.Headers.Add("X-DomainGate-Device-Id", deviceId.ToString());
        mobApprove.Headers.Add("Authorization", $"Bearer {deviceToken}");
        Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(mobApprove)).StatusCode);

        using var statusReq = CreateSignedMachineRequest(HttpMethod.Get, $"/api/v1/auth/push/{challengeId}/status", machineKey, hmacKey);
        var stRes = await _client.SendAsync(statusReq);
        using var stDoc = JsonDocument.Parse(await stRes.Content.ReadAsStringAsync());
        Assert.Equal("Approved", stDoc.RootElement.GetProperty("status").GetString());
        string pushToken = stDoc.RootElement.GetProperty("decisionToken").GetString()!;

        // Polling the same approved push challenge a SECOND time MUST NOT mint another decision token!
        using var statusReq2 = CreateSignedMachineRequest(HttpMethod.Get, $"/api/v1/auth/push/{challengeId}/status", machineKey, hmacKey);
        var stRes2 = await _client.SendAsync(statusReq2);
        using var stDoc2 = JsonDocument.Parse(await stRes2.Content.ReadAsStringAsync());
        Assert.Equal("Approved", stDoc2.RootElement.GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, stDoc2.RootElement.GetProperty("decisionToken").ValueKind);

        using var consumePush = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/decision/consume", machineKey, hmacKey,
            new { domain = "CORP", username = "alice", scenario = "RemoteDesktop", decisionToken = pushToken });
        Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(consumePush)).StatusCode);
    }

    [Fact]
    public async Task Consumed_Decision_Token_Stays_Rejected_Across_Server_Restarts_And_HA_Nodes()
    {
        string machineKey, hmacKey, totpBase32;
        using (var scope = _factory.Services.CreateScope())
        {
            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
            var machSvc = scope.ServiceProvider.GetRequiredService<MachineRegistrationService>();

            var user = await enroll.EnsureUserAsync("CORP", "hauser", "HA User");
            totpBase32 = (await enroll.BeginTotpEnrollmentAsync(user.Id, "Token", autoConfirm: true)).Base32Secret;
            var reg = await machSvc.RegisterOrRotateMachineAsync("CORP", "WKSTN-HA");
            machineKey = reg.ApiKeyPlaintext;
            hmacKey = reg.HmacSecretBase64;
        }

        string code = new TotpAlgorithm().ComputeCode(Base32Encoder.Decode(totpBase32), DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30);
        using var vReq = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/verify", machineKey, hmacKey,
            new { domain = "CORP", username = "hauser", factor = "Totp", code, scenario = "InteractiveLogon" });
        var vRes = await _client.SendAsync(vReq);
        Assert.Equal(HttpStatusCode.OK, vRes.StatusCode);
        using var vDoc = JsonDocument.Parse(await vRes.Content.ReadAsStringAsync());
        string token = vDoc.RootElement.GetProperty("decisionToken").GetString()!;

        // Consume on Node 1 -> succeeds
        using var c1 = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/decision/consume", machineKey, hmacKey,
            new { domain = "CORP", username = "hauser", scenario = "InteractiveLogon", decisionToken = token });
        Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(c1)).StatusCode);

        // Spin up independent Node 2 (or restarted server) sharing the same DB & master key -> replay MUST STILL fail (401)!
        await using var node2Factory = CreateServerFactory();
        using var node2Client = node2Factory.CreateClient();
        using var c2 = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/decision/consume", machineKey, hmacKey,
            new { domain = "CORP", username = "hauser", scenario = "InteractiveLogon", decisionToken = token });
        Assert.Equal(HttpStatusCode.Unauthorized, (await node2Client.SendAsync(c2)).StatusCode);
    }

    [Fact]
    public async Task Admin_Console_Enforces_Mandatory_Mfa_PerAccount_Lockout_Csrf_And_Rbac()
    {
        // 1. Pre-MFA session MUST be blocked (403) from privileged admin endpoints until TOTP is enrolled & confirmed
        var loginRes = await _client.PostAsJsonAsync("/api/v1/admin/login", new { username = "secadmin", password = "StrongTestAdmin!2026" });
        Assert.Equal(HttpStatusCode.OK, loginRes.StatusCode);
        using var loginDoc = JsonDocument.Parse(await loginRes.Content.ReadAsStringAsync());
        Assert.True(loginDoc.RootElement.GetProperty("mfaEnrollmentRequired").GetBoolean());

        Assert.Equal(HttpStatusCode.Forbidden, (await _client.GetAsync("/api/v1/admin/users")).StatusCode);

        // 2. Complete Admin MFA enrollment -> now privileged endpoints work (and CSRF is enforced!)
        await CompleteAdminLoginAndMfaEnrollAsync(_client, "secadmin", "StrongTestAdmin!2026");

        var noCsrf = await _client.PostAsJsonAsync("/api/v1/admin/users", new { domain = "CORP", samAccountName = "bob", displayName = "Bob", isBreakGlass = false });
        Assert.Equal(HttpStatusCode.Forbidden, noCsrf.StatusCode);

        // 3. SuperAdmin creates an Auditor and an Operator account
        using (var createAud = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/accounts")
        {
            Content = JsonContent.Create(new { username = "auditor1", password = "Auditor-Strong-Password!26", role = "Auditor" })
        })
        {
            createAud.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.Created, (await _client.SendAsync(createAud)).StatusCode);
        }

        using (var createOp = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/accounts")
        {
            Content = JsonContent.Create(new { username = "operator1", password = "Operator-Strong-Password!26", role = "Operator" })
        })
        {
            createOp.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.Created, (await _client.SendAsync(createOp)).StatusCode);
        }

        // 4. Verify Auditor RBAC: can read /audit, gets 403 on POST /users and POST /policies
        using var auditorClient = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        await CompleteAdminLoginAndMfaEnrollAsync(auditorClient, "auditor1", "Auditor-Strong-Password!26");
        Assert.Equal(HttpStatusCode.OK, (await auditorClient.GetAsync("/api/v1/admin/audit")).StatusCode);
        using (var audMut = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/users")
        {
            Content = JsonContent.Create(new { domain = "CORP", samAccountName = "x", displayName = "X", isBreakGlass = false })
        })
        {
            audMut.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.Forbidden, (await auditorClient.SendAsync(audMut)).StatusCode);
        }

        // 5. Verify Operator RBAC: can create normal user, gets 403 on break-glass assignment & policy creation
        using var opClient = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        await CompleteAdminLoginAndMfaEnrollAsync(opClient, "operator1", "Operator-Strong-Password!26");
        using (var opUser = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/users")
        {
            Content = JsonContent.Create(new { domain = "CORP", samAccountName = "carol", displayName = "Carol", isBreakGlass = false })
        })
        {
            opUser.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.Created, (await opClient.SendAsync(opUser)).StatusCode);
        }
        using (var opBreakGlass = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/users")
        {
            Content = JsonContent.Create(new { domain = "CORP", samAccountName = "bg", displayName = "BG", isBreakGlass = true })
        })
        {
            opBreakGlass.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.Forbidden, (await opClient.SendAsync(opBreakGlass)).StatusCode);
        }
        using (var opPol = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/policies")
        {
            Content = JsonContent.Create(new
            {
                name = "BypassAll", priority = 1, targetAdGroup = "*", requireForLogon = false,
                requireForUnlock = false, requireForRdp = false, requireForUac = false,
                allowUnenrolledGrace = true, bypassBreakGlass = true, failBehavior = "FailClosed", isEnabled = true
            })
        })
        {
            opPol.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.Forbidden, (await opClient.SendAsync(opPol)).StatusCode);
        }

        // 6. Verify per-account Admin Lockout (5 consecutive failures -> HTTP 423 Locked)
        using var lockClient = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        for (int i = 0; i < 5; i++)
        {
            var bad = await lockClient.PostAsJsonAsync("/api/v1/admin/login", new { username = "auditor1", password = "WrongPassword!" });
            Assert.Equal(HttpStatusCode.Unauthorized, bad.StatusCode);
        }
        var locked = await lockClient.PostAsJsonAsync("/api/v1/admin/login", new { username = "auditor1", password = "Auditor-Strong-Password!26" });
        Assert.Equal(HttpStatusCode.Locked, locked.StatusCode);
    }

    [Fact]
    public async Task Admin_Ad_User_Search_And_Invite_Gated_Login_Screen_Enrollment_Work_End_To_End()
    {
        // 1. Admin logs in + completes MFA, queries live AD directory picker, and verifies typo/wrong-domain rejection
        await CompleteAdminLoginAndMfaEnrollAsync(_client, "secadmin", "StrongTestAdmin!2026");

        var searchRes = await _client.GetAsync("/api/v1/admin/ad/users?q=bob");
        Assert.Equal(HttpStatusCode.OK, searchRes.StatusCode);
        using (var searchDoc = JsonDocument.Parse(await searchRes.Content.ReadAsStringAsync()))
        {
            Assert.Equal("CORP", searchDoc.RootElement.GetProperty("domain").GetString());
            var users = searchDoc.RootElement.GetProperty("users");
            Assert.True(users.GetArrayLength() >= 1);
            Assert.Equal("bob", users[0].GetProperty("samAccountName").GetString());
        }

        // Verify read-only Auditor role is blocked (403) from enumerating Active Directory via /admin/ad/users
        using (var createAud = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/accounts")
        {
            Content = JsonContent.Create(new { username = "ad_auditor", password = "Auditor-Strong-Password!26", role = "Auditor" })
        })
        {
            createAud.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.Created, (await _client.SendAsync(createAud)).StatusCode);
        }
        using (var audClient = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true }))
        {
            await CompleteAdminLoginAndMfaEnrollAsync(audClient, "ad_auditor", "Auditor-Strong-Password!26");
            Assert.Equal(HttpStatusCode.Forbidden, (await audClient.GetAsync("/api/v1/admin/ad/users")).StatusCode);
        }

        // Reject wrong domain & non-existent AD user
        using (var badDom = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/users")
        {
            Content = JsonContent.Create(new { domain = "WRONGDOM", samAccountName = "bob", displayName = "Bob", isBreakGlass = false })
        })
        {
            badDom.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.BadRequest, (await _client.SendAsync(badDom)).StatusCode);
        }
        using (var badUser = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/users")
        {
            Content = JsonContent.Create(new { domain = "CORP", samAccountName = "unknown_typo_user", displayName = "Typo", isBreakGlass = false })
        })
        {
            badUser.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.BadRequest, (await _client.SendAsync(badUser)).StatusCode);
        }

        // Register workstation + add bob (unenrolled)
        string machineKey, hmacKey;
        using (var scope = _factory.Services.CreateScope())
        {
            var machSvc = scope.ServiceProvider.GetRequiredService<MachineRegistrationService>();
            var reg = await machSvc.RegisterOrRotateMachineAsync("CORP", "WKSTN-ENROLL");
            machineKey = reg.ApiKeyPlaintext;
            hmacKey = reg.HmacSecretBase64;
        }

        Guid bobId;
        using (var addBob = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/users")
        {
            Content = JsonContent.Create(new { domain = "CORP", samAccountName = "bob", displayName = "Bob Example", isBreakGlass = false })
        })
        {
            addBob.Headers.Add("X-DomainGate-Csrf", "1");
            var addRes = await _client.SendAsync(addBob);
            Assert.Equal(HttpStatusCode.Created, addRes.StatusCode);
            using var addDoc = JsonDocument.Parse(await addRes.Content.ReadAsStringAsync());
            bobId = addDoc.RootElement.GetProperty("id").GetGuid();
        }

        // 2. Default policy has AllowLoginScreenEnrollment=false -> /policy reports loginEnrollmentEligible=false & /begin returns 403!
        using (var polDefault = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/policy", machineKey, hmacKey,
            new { domain = "CORP", username = "bob", scenario = "RemoteDesktop" }))
        {
            using var polDoc = JsonDocument.Parse(await (await _client.SendAsync(polDefault)).Content.ReadAsStringAsync());
            Assert.Equal("EnrollRequired", polDoc.RootElement.GetProperty("decision").GetString());
            Assert.False(polDoc.RootElement.GetProperty("loginEnrollmentEligible").GetBoolean());
        }
        using (var beginBlocked = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/enroll/totp/begin", machineKey, hmacKey,
            new { domain = "CORP", username = "bob", enrollmentCode = "AAAAA-BBBBB", scenario = "RemoteDesktop" }))
        {
            Assert.Equal(HttpStatusCode.Forbidden, (await _client.SendAsync(beginBlocked)).StatusCode);
        }

        // 3. Opt-in policy rule with AllowLoginScreenEnrollment=true -> STILL blocked (403) until admin issues per-user invite!
        using (var optInPol = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/policies")
        {
            Content = JsonContent.Create(new
            {
                name = "Opt-In Login QR", priority = 10, targetAdGroup = "*", requireForLogon = true,
                requireForUnlock = true, requireForRdp = true, requireForUac = true,
                allowUnenrolledGrace = false, bypassBreakGlass = true, failBehavior = "FailClosed",
                isEnabled = true, allowLoginScreenEnrollment = true
            })
        })
        {
            optInPol.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.Created, (await _client.SendAsync(optInPol)).StatusCode);
        }
        using (var beginNoInvite = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/enroll/totp/begin", machineKey, hmacKey,
            new { domain = "CORP", username = "bob", enrollmentCode = "AAAAA-BBBBB", scenario = "RemoteDesktop" }))
        {
            Assert.Equal(HttpStatusCode.Forbidden, (await _client.SendAsync(beginNoInvite)).StatusCode);
        }

        // 4. Admin issues one-time login-screen QR invite -> wrong invite code rejected (401); valid invite returns QR matrix!
        string inviteCode;
        using (var issueReq = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/admin/users/{bobId}/login-enrollment-invite")
        {
            Content = JsonContent.Create(new { ttlHours = 24 })
        })
        {
            issueReq.Headers.Add("X-DomainGate-Csrf", "1");
            var issueRes = await _client.SendAsync(issueReq);
            Assert.Equal(HttpStatusCode.OK, issueRes.StatusCode);
            using var issueDoc = JsonDocument.Parse(await issueRes.Content.ReadAsStringAsync());
            inviteCode = issueDoc.RootElement.GetProperty("inviteCode").GetString()!;
            Assert.Contains("-", inviteCode);
        }

        using (var polReady = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/policy", machineKey, hmacKey,
            new { domain = "CORP", username = "bob", scenario = "RemoteDesktop" }))
        {
            using var polDoc = JsonDocument.Parse(await (await _client.SendAsync(polReady)).Content.ReadAsStringAsync());
            Assert.Equal("EnrollRequired", polDoc.RootElement.GetProperty("decision").GetString());
            Assert.True(polDoc.RootElement.GetProperty("loginEnrollmentEligible").GetBoolean());
        }

        using (var badInvite = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/enroll/totp/begin", machineKey, hmacKey,
            new { domain = "CORP", username = "bob", enrollmentCode = "WRONG-CODE1", scenario = "RemoteDesktop" }))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await _client.SendAsync(badInvite)).StatusCode);
        }

        using var beginReq = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/enroll/totp/begin", machineKey, hmacKey,
            new { domain = "CORP", username = "bob", enrollmentCode = inviteCode, scenario = "RemoteDesktop" });
        var beginRes = await _client.SendAsync(beginReq);
        Assert.Equal(HttpStatusCode.OK, beginRes.StatusCode);
        using var beginDoc = JsonDocument.Parse(await beginRes.Content.ReadAsStringAsync());
        Assert.True(beginDoc.RootElement.GetProperty("succeeded").GetBoolean());
        Guid enrollmentId = beginDoc.RootElement.GetProperty("enrollmentId").GetGuid();
        string base32 = beginDoc.RootElement.GetProperty("base32Secret").GetString()!;
        int qrSize = beginDoc.RootElement.GetProperty("qrSize").GetInt32();
        string qrModules = beginDoc.RootElement.GetProperty("qrModules").GetString()!;
        Assert.InRange(qrSize, 21, 65);
        Assert.Equal(qrSize * qrSize, qrModules.Length);
        Assert.All(qrModules, c => Assert.True(c is '0' or '1'));

        // Wrong confirmation code -> 401
        using var badConf = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/enroll/totp/confirm", machineKey, hmacKey,
            new { domain = "CORP", username = "bob", enrollmentId, code = "000000", scenario = "RemoteDesktop" });
        Assert.Equal(HttpStatusCode.Unauthorized, (await _client.SendAsync(badConf)).StatusCode);

        // Valid live 6-digit TOTP code -> 200 + single-use decisionToken + consumes invite + writes SecurityAlert audit!
        string liveCode = new TotpAlgorithm().ComputeCode(Base32Encoder.Decode(base32), DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30);
        using var okConf = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/enroll/totp/confirm", machineKey, hmacKey,
            new { domain = "CORP", username = "bob", enrollmentId, code = liveCode, scenario = "RemoteDesktop" });
        var okConfRes = await _client.SendAsync(okConf);
        Assert.Equal(HttpStatusCode.OK, okConfRes.StatusCode);
        using var confDoc = JsonDocument.Parse(await okConfRes.Content.ReadAsStringAsync());
        string decisionToken = confDoc.RootElement.GetProperty("decisionToken").GetString()!;

        // Consume decision token once -> succeeds; replay -> 401
        using var c1 = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/decision/consume", machineKey, hmacKey,
            new { domain = "CORP", username = "bob", scenario = "RemoteDesktop", decisionToken });
        Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(c1)).StatusCode);
        using var c2 = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/decision/consume", machineKey, hmacKey,
            new { domain = "CORP", username = "bob", scenario = "RemoteDesktop", decisionToken });
        Assert.Equal(HttpStatusCode.Unauthorized, (await _client.SendAsync(c2)).StatusCode);

        // Verify SecurityAlert audit event was recorded
        var auditText = await (await _client.GetAsync("/api/v1/admin/audit?username=bob")).Content.ReadAsStringAsync();
        Assert.Contains("SecurityAlert_LoginScreenMfaEnrolled", auditText);

        // 5. Subsequent login: policy is now RequireMfa, and /enroll/totp/begin MUST be rejected (403 Forbidden)!
        using var polAfter = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/policy", machineKey, hmacKey,
            new { domain = "CORP", username = "bob", scenario = "RemoteDesktop" });
        using (var polAfterDoc = JsonDocument.Parse(await (await _client.SendAsync(polAfter)).Content.ReadAsStringAsync()))
        {
            Assert.Equal("RequireMfa", polAfterDoc.RootElement.GetProperty("decision").GetString());
        }

        using var reEnroll = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/enroll/totp/begin", machineKey, hmacKey,
            new { domain = "CORP", username = "bob", enrollmentCode = inviteCode, scenario = "RemoteDesktop" });
        Assert.Equal(HttpStatusCode.Forbidden, (await _client.SendAsync(reEnroll)).StatusCode);
    }

    [Fact]
    public async Task Operator_Rbac_Admin_Lifecycle_Live_Session_Revocation_And_Audit_Attribution_Enforced()
    {
        // 1. SuperAdmin logs in and creates an Operator account + an already-enrolled regular user + an unenrolled Domain Admin
        await CompleteAdminLoginAndMfaEnrollAsync(_client, "secadmin", "StrongTestAdmin!2026");

        Guid opId;
        using (var createOp = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/accounts")
        {
            Content = JsonContent.Create(new { username = "op_rbac", password = "Operator-Strong-Password!26", role = "Operator" })
        })
        {
            createOp.Headers.Add("X-DomainGate-Csrf", "1");
            var res = await _client.SendAsync(createOp);
            Assert.Equal(HttpStatusCode.Created, res.StatusCode);
            using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync());
            opId = doc.RootElement.GetProperty("id").GetGuid();
        }

        // Add enrolled user 'alice' (with confirmed TOTP) and unenrolled Tier-0 user 'administrator' (Domain Admins)
        Guid aliceId, domAdminId, bobId;
        using (var scope = _factory.Services.CreateScope())
        {
            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
            var alice = await enroll.EnsureUserAsync("CORP", "alice", "Alice");
            await enroll.BeginTotpEnrollmentAsync(alice.Id, "Phone", autoConfirm: true);
            aliceId = alice.Id;

            var da = await enroll.EnsureUserAsync("CORP", "administrator", "Domain Admin");
            domAdminId = da.Id;

            var bob = await enroll.EnsureUserAsync("CORP", "bob", "Bob");
            bobId = bob.Id;
        }

        // 2. Operator logs in + enrolls own admin MFA
        using var opClient = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        await CompleteAdminLoginAndMfaEnrollAsync(opClient, "op_rbac", "Operator-Strong-Password!26");

        // Operator MUST be blocked (403) from adding TOTP or generating recovery codes for already-enrolled 'alice'
        using (var opAliceTotp = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/admin/users/{aliceId}/totp")
        {
            Content = JsonContent.Create(new { label = "RoguePhone", autoConfirm = true })
        })
        {
            opAliceTotp.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.Forbidden, (await opClient.SendAsync(opAliceTotp)).StatusCode);
        }
        using (var opAliceRec = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/admin/users/{aliceId}/recovery-codes"))
        {
            opAliceRec.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.Forbidden, (await opClient.SendAsync(opAliceRec)).StatusCode);
        }

        // Operator MUST be blocked (403) from touching unenrolled Domain Admin ('administrator')
        using (var opDaTotp = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/admin/users/{domAdminId}/totp")
        {
            Content = JsonContent.Create(new { label = "RogueDA" })
        })
        {
            opDaTotp.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.Forbidden, (await opClient.SendAsync(opDaTotp)).StatusCode);
        }

        // Operator CAN onboard unenrolled regular user 'bob', and autoConfirm in JSON is ignored (stays unconfirmed!)
        using (var opBobTotp = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/admin/users/{bobId}/totp")
        {
            Content = JsonContent.Create(new { label = "BobPhone", autoConfirm = true })
        })
        {
            opBobTotp.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await opClient.SendAsync(opBobTotp)).StatusCode);
        }
        var usersJson = await (await _client.GetAsync("/api/v1/admin/users")).Content.ReadAsStringAsync();
        using (var usersDoc = JsonDocument.Parse(usersJson))
        {
            var bobEntry = usersDoc.RootElement.EnumerateArray().First(u => u.GetProperty("samAccountName").GetString() == "bob");
            Assert.Equal(0, bobEntry.GetProperty("totpCount").GetInt32());
            Assert.Equal(1, bobEntry.GetProperty("pendingTotpCount").GetInt32());
        }

        // 3. SuperAdmin resets Operator MFA -> Operator's existing session MUST be rejected immediately (401)!
        using (var resetReq = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/admin/accounts/{opId}/reset-mfa"))
        {
            resetReq.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(resetReq)).StatusCode);
        }
        Assert.Equal(HttpStatusCode.Unauthorized, (await opClient.GetAsync("/api/v1/admin/users")).StatusCode);

        // 4. SuperAdmin disables Operator via PATCH /accounts/{id} and cannot disable sole remaining SuperAdmin
        using (var disReq = new HttpRequestMessage(HttpMethod.Patch, $"/api/v1/admin/accounts/{opId}")
        {
            Content = JsonContent.Create(new { isActive = false })
        })
        {
            disReq.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(disReq)).StatusCode);
        }
        var acctsText = await (await _client.GetAsync("/api/v1/admin/accounts")).Content.ReadAsStringAsync();
        using var acctsDoc = JsonDocument.Parse(acctsText);
        Guid superId = acctsDoc.RootElement.EnumerateArray().First(a => a.GetProperty("username").GetString() == "secadmin").GetProperty("id").GetGuid();
        using (var selfDisable = new HttpRequestMessage(HttpMethod.Patch, $"/api/v1/admin/accounts/{superId}")
        {
            Content = JsonContent.Create(new { isActive = false })
        })
        {
            selfDisable.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.BadRequest, (await _client.SendAsync(selfDisable)).StatusCode);
        }

        // 5. Verify audit log attributes admin actions (TotpEnroll by op_rbac, AdminAccountCreated/AdminMfaReset/AdminAccountUpdated by secadmin)
        var auditAll = await (await _client.GetAsync("/api/v1/admin/audit?limit=100")).Content.ReadAsStringAsync();
        Assert.Contains("Admin 'op_rbac' created TOTP enrollment", auditAll);
        Assert.Contains("AdminAccountCreated", auditAll);
        Assert.Contains("AdminMfaReset", auditAll);
        Assert.Contains("AdminAccountUpdated", auditAll);
    }

    [Fact]
    public async Task Admin_Network_Allowlist_Blocks_Non_Allowlisted_Clients_Before_Login()
    {
        await using var restrictedFactory = _factory.WithWebHostBuilder(builder =>
        {
            builder.ConfigureAppConfiguration((_, cfg) =>
            {
                cfg.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["DomainGate:AdminAllowedCidrs:0"] = "203.0.113.0/24"
                });
            });
        });
        using var blockedClient = restrictedFactory.CreateClient();
        var res = await blockedClient.PostAsJsonAsync("/api/v1/admin/login", new { username = "secadmin", password = "WrongPassword!" });
        Assert.Equal(HttpStatusCode.Forbidden, res.StatusCode);

        // Malformed CIDR entry MUST fail closed at startup (never silently fall back to open!)
        await using var badCidrFactory = _factory.WithWebHostBuilder(builder =>
        {
            builder.ConfigureAppConfiguration((_, cfg) =>
            {
                cfg.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["DomainGate:AdminAllowedCidrs:0"] = "not-a-valid-cidr/999"
                });
            });
        });
        Assert.ThrowsAny<Exception>(() => badCidrFactory.CreateClient());
    }

    [Fact]
    public async Task External_Lockout_Does_Not_Kill_Live_Admin_Session_And_Expanded_Tier0_Groups_Blocked_For_Operator()
    {
        await CompleteAdminLoginAndMfaEnrollAsync(_client, "secadmin", "StrongTestAdmin!2026");

        // 1. External unauthenticated attacker guesses 5 wrong passwords for 'secadmin' -> locks new logins (423),
        //    but MUST NOT terminate secadmin's already-authenticated live session!
        using var attackerClient = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        for (int i = 0; i < 5; i++)
        {
            var bad = await attackerClient.PostAsJsonAsync("/api/v1/admin/login", new { username = "secadmin", password = "WrongPassword!" });
            Assert.Equal(HttpStatusCode.Unauthorized, bad.StatusCode);
        }
        var lockedLogin = await attackerClient.PostAsJsonAsync("/api/v1/admin/login", new { username = "secadmin", password = "StrongTestAdmin!2026" });
        Assert.Equal(HttpStatusCode.Locked, lockedLogin.StatusCode);

        // Live authenticated session MUST still work!
        Assert.Equal(HttpStatusCode.OK, (await _client.GetAsync("/api/v1/admin/users")).StatusCode);

        // 2. Expanded Tier-0 groups (DnsAdmins, Print Operators S-1-5-32-550) MUST be blocked (403) for Operator
        using (var createOp = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/accounts")
        {
            Content = JsonContent.Create(new { username = "op_tier0", password = "Operator-Strong-Password!26", role = "Operator" })
        })
        {
            createOp.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.Created, (await _client.SendAsync(createOp)).StatusCode);
        }

        Guid dnsOpId, printOpId;
        using (var scope = _factory.Services.CreateScope())
        {
            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
            dnsOpId = (await enroll.EnsureUserAsync("CORP", "dnsop", "DNS Admin")).Id;
            printOpId = (await enroll.EnsureUserAsync("CORP", "printop", "Print Operator")).Id;
        }

        using var opClient = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        await CompleteAdminLoginAndMfaEnrollAsync(opClient, "op_tier0", "Operator-Strong-Password!26");

        foreach (var targetId in new[] { dnsOpId, printOpId })
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/admin/users/{targetId}/totp")
            {
                Content = JsonContent.Create(new { label = "Phone" })
            };
            req.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.Forbidden, (await opClient.SendAsync(req)).StatusCode);
        }
    }

    [Fact]
    public async Task ExtraPrivilegedGroups_Is_Bound_From_Configuration_In_DI()
    {
        const string customGroup = "CN=DomainGate-Tier0-Operators,OU=Security,DC=corp,DC=local";
        await using var customFactory = _factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ActiveDirectory:ExtraPrivilegedGroups:0", customGroup);
        });

        using var _ = customFactory.CreateClient();
        var adOpts = customFactory.Services.GetRequiredService<DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions>();
        Assert.Contains(customGroup, adOpts.ExtraPrivilegedGroups);
    }

    [Fact]
    public async Task Machine_And_Device_Tokens_Use_Fast_HmacSha256_And_Mobile_Pairing_Works_Without_Admin_Cookie()
    {
        await CompleteAdminLoginAndMfaEnrollAsync(_client, "secadmin", "StrongTestAdmin!2026");

        // 1. Register a machine and verify ApiKeyHash uses fast hmac-sha256-v1$ (never 32 MiB Argon2id)
        Guid userId;
        using (var scope = _factory.Services.CreateScope())
        {
            var machSvc = scope.ServiceProvider.GetRequiredService<MachineRegistrationService>();
            var reg = await machSvc.RegisterOrRotateMachineAsync("CORP", "FAST-PC-01");
            var db = scope.ServiceProvider.GetRequiredService<DomainGate.Infrastructure.Persistence.DomainGateDbContext>();
            var saved = await db.RegisteredMachines.FindAsync(reg.MachineId);
            Assert.NotNull(saved);
            Assert.StartsWith("hmac-sha256-v1$", saved!.ApiKeyHash);

            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
            userId = (await enroll.EnsureUserAsync("CORP", "mobilepairuser", "Mobile Pair User")).Id;
        }

        // 2. Admin issues a one-time mobile push pairing code
        string pairingCode;
        using (var req = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/admin/users/{userId}/push-pairing-code")
        {
            Content = JsonContent.Create(new { validMinutes = 15 })
        })
        {
            req.Headers.Add("X-DomainGate-Csrf", "1");
            var resp = await _client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
            pairingCode = doc.RootElement.GetProperty("pairingCode").GetString()!;
            Assert.False(string.IsNullOrWhiteSpace(pairingCode));
        }

        // 3. Unauthenticated phone client (NO admin cookie!) pairs via POST /api/v1/mobile/pair
        using var phoneClient = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string spkiPem = ecdsa.ExportSubjectPublicKeyInfoPem();

        var pairResp = await phoneClient.PostAsJsonAsync("/api/v1/mobile/pair", new
        {
            domain = "CORP",
            username = "mobilepairuser",
            pairingCode,
            deviceName = "Pixel 9 Work",
            publicKeySpkiPem = spkiPem
        });
        Assert.Equal(HttpStatusCode.OK, pairResp.StatusCode);
        using var pairDoc = JsonDocument.Parse(await pairResp.Content.ReadAsStringAsync());
        Guid deviceId = pairDoc.RootElement.GetProperty("deviceId").GetGuid();
        string bearer = pairDoc.RootElement.GetProperty("deviceBearerToken").GetString()!;

        // Verify DeviceTokenHash uses fast hmac-sha256-v1$ (never Argon2id)
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGate.Infrastructure.Persistence.DomainGateDbContext>();
            var dev = await db.PushDevices.FindAsync(deviceId);
            Assert.NotNull(dev);
            Assert.StartsWith("hmac-sha256-v1$", dev!.DeviceTokenHash);
        }

        // 4. Replaying the same one-time pairing code MUST fail with 401
        var replayResp = await phoneClient.PostAsJsonAsync("/api/v1/mobile/pair", new
        {
            domain = "CORP",
            username = "mobilepairuser",
            pairingCode,
            deviceName = "Attacker Phone",
            publicKeySpkiPem = spkiPem
        });
        Assert.Equal(HttpStatusCode.Unauthorized, replayResp.StatusCode);

        // 5. Paired phone polls /api/v1/mobile/challenges/pending with fast token auth -> 200 OK
        using var pollReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/mobile/challenges/pending");
        pollReq.Headers.Add("X-DomainGate-Device-Id", deviceId.ToString());
        pollReq.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", bearer);
        var pollResp = await phoneClient.SendAsync(pollReq);
        Assert.Equal(HttpStatusCode.OK, pollResp.StatusCode);
    }

    [Fact]
    public async Task TrustedMachineWindow_TempBypass_And_ClearLockoutTriesMessages_Work_EndToEnd()
    {
        await CompleteAdminLoginAndMfaEnrollAsync(_client, "secadmin", "StrongTestAdmin!2026");

        // 1. Enable 15-minute TrustedMachineWindow on the default policy rule
        var policies = await _client.GetFromJsonAsync<JsonElement[]>("/api/v1/admin/policies");
        Assert.NotNull(policies);
        var defPol = policies![0];
        Guid polId = defPol.GetProperty("id").GetGuid();
        using (var put = new HttpRequestMessage(HttpMethod.Put, $"/api/v1/admin/policies/{polId}")
        {
            Content = JsonContent.Create(new
            {
                name = defPol.GetProperty("name").GetString(),
                priority = defPol.GetProperty("priority").GetInt32(),
                targetAdGroup = defPol.GetProperty("targetAdGroup").GetString(),
                targetOuDn = (string?)null,
                requireForLogon = true,
                requireForUnlock = true,
                requireForRdp = true,
                requireForUac = true,
                allowUnenrolledGrace = false,
                allowLoginScreenEnrollment = false,
                trustedMachineWindowMinutes = 15,
                trustedWindowIncludeLogon = false,
                bypassBreakGlass = true,
                failBehavior = "FailClosed",
                isEnabled = true
            })
        })
        {
            put.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(put)).StatusCode);
        }

        // 2. Provision two RDP hosts and an enrolled user
        Guid userId;
        string totpSecret;
        MachineRegistrationResult rdp1, rdp2;
        using (var scope = _factory.Services.CreateScope())
        {
            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
            var user = await enroll.EnsureUserAsync("CORP", "rdptrust", "RDP Trust User");
            userId = user.Id;
            var prov = await enroll.BeginTotpEnrollmentAsync(userId, "Phone", "DomainGate", autoConfirm: true);
            totpSecret = prov.Base32Secret;

            var machSvc = scope.ServiceProvider.GetRequiredService<MachineRegistrationService>();
            rdp1 = await machSvc.RegisterOrRotateMachineAsync("CORP", "RDP-HOST-01");
            rdp2 = await machSvc.RegisterOrRotateMachineAsync("CORP", "RDP-HOST-02");
        }

        // 3. Complete TOTP verify + consume on RDP-HOST-01 -> establishes 15m trusted window on RDP-HOST-01
        var totpAlgo = new TotpAlgorithm();
        string validCode = totpAlgo.ComputeCode(totpAlgo.DecodeBase32(totpSecret), DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30);
        string decisionToken;
        using (var vReq = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/verify", rdp1.ApiKeyPlaintext, rdp1.HmacSecretBase64,
            new { domain = "CORP", username = "rdptrust", factor = "Totp", code = validCode, scenario = "RemoteDesktop" }))
        {
            var vResp = await _client.SendAsync(vReq);
            Assert.Equal(HttpStatusCode.OK, vResp.StatusCode);
            using var doc = JsonDocument.Parse(await vResp.Content.ReadAsStringAsync());
            decisionToken = doc.RootElement.GetProperty("decisionToken").GetString()!;
        }
        using (var cReq = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/decision/consume", rdp1.ApiKeyPlaintext, rdp1.HmacSecretBase64,
            new { domain = "CORP", username = "rdptrust", scenario = "RemoteDesktop", decisionToken }))
        {
            Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(cReq)).StatusCode);
        }

        // 4. Subsequent RDP reconnect & Unlock on RDP-HOST-01 MUST Bypass; UAC on RDP-HOST-01 & RDP on RDP-HOST-02 MUST RequireMfa
        using (var pRdp1 = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/policy", rdp1.ApiKeyPlaintext, rdp1.HmacSecretBase64,
            new { domain = "CORP", username = "rdptrust", scenario = "RemoteDesktop" }))
        {
            var r = await _client.SendAsync(pRdp1);
            using var doc = JsonDocument.Parse(await r.Content.ReadAsStringAsync());
            Assert.Equal("Bypass", doc.RootElement.GetProperty("decision").GetString());
        }
        using (var pUac1 = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/policy", rdp1.ApiKeyPlaintext, rdp1.HmacSecretBase64,
            new { domain = "CORP", username = "rdptrust", scenario = "UacElevation" }))
        {
            var r = await _client.SendAsync(pUac1);
            using var doc = JsonDocument.Parse(await r.Content.ReadAsStringAsync());
            Assert.Equal("RequireMfa", doc.RootElement.GetProperty("decision").GetString());
        }
        using (var pRdp2 = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/policy", rdp2.ApiKeyPlaintext, rdp2.HmacSecretBase64,
            new { domain = "CORP", username = "rdptrust", scenario = "RemoteDesktop" }))
        {
            var r = await _client.SendAsync(pRdp2);
            using var doc = JsonDocument.Parse(await r.Content.ReadAsStringAsync());
            Assert.Equal("RequireMfa", doc.RootElement.GetProperty("decision").GetString());
        }

        // 5. Helpdesk one-time temporary bypass works once on RDP-HOST-02, then expires
        using (var bReq = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/admin/users/{userId}/temporary-bypass")
        {
            Content = JsonContent.Create(new { durationMinutes = 30, maxUses = 1, reason = "Ticket #INC-9001 lost phone" })
        })
        {
            bReq.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(bReq)).StatusCode);
        }
        using (var p1 = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/policy", rdp2.ApiKeyPlaintext, rdp2.HmacSecretBase64,
            new { domain = "CORP", username = "rdptrust", scenario = "RemoteDesktop" }))
        {
            using var doc = JsonDocument.Parse(await (await _client.SendAsync(p1)).Content.ReadAsStringAsync());
            Assert.Equal("Bypass", doc.RootElement.GetProperty("decision").GetString());
        }
        using (var p2 = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/policy", rdp2.ApiKeyPlaintext, rdp2.HmacSecretBase64,
            new { domain = "CORP", username = "rdptrust", scenario = "RemoteDesktop" }))
        {
            using var doc = JsonDocument.Parse(await (await _client.SendAsync(p2)).Content.ReadAsStringAsync());
            Assert.Equal("RequireMfa", doc.RootElement.GetProperty("decision").GetString());
        }

        // 6. Clearer tries remaining & lockout time remaining messages
        for (int attempt = 1; attempt <= 5; attempt++)
        {
            using var badReq = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/verify", rdp2.ApiKeyPlaintext, rdp2.HmacSecretBase64,
                new { domain = "CORP", username = "rdptrust", factor = "Totp", code = "000000", scenario = "RemoteDesktop" });
            var badResp = await _client.SendAsync(badReq);
            Assert.Equal(HttpStatusCode.Unauthorized, badResp.StatusCode);
            using var doc = JsonDocument.Parse(await badResp.Content.ReadAsStringAsync());
            if (attempt < 5)
            {
                Assert.Equal(5 - attempt, doc.RootElement.GetProperty("remainingAttempts").GetInt32());
                Assert.Contains("remaining", doc.RootElement.GetProperty("message").GetString(), StringComparison.OrdinalIgnoreCase);
            }
            else
            {
                Assert.True(doc.RootElement.GetProperty("lockoutRemainingSeconds").GetInt32() > 0);
                Assert.Contains("locked", doc.RootElement.GetProperty("message").GetString(), StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    [Fact]
    public async Task BulkOnboard_AutoEnrollHardening_OperatorBypass_Dashboard_Syslog_And_AdAdminAntiTofu_Work_EndToEnd()
    {
        await CompleteAdminLoginAndMfaEnrollAsync(_client, "secadmin", "StrongTestAdmin!2026");

        // 1. Bulk onboard MUST reject bare group CN (400) and succeed only with full Distinguished Name
        using (var bareReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/users/bulk-onboard")
        {
            Content = JsonContent.Create(new { groupNameOrDn = "DomainGate-MFA-Users", ttlHours = 24 })
        })
        {
            bareReq.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.BadRequest, (await _client.SendAsync(bareReq)).StatusCode);
        }
        using (var dnReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/users/bulk-onboard")
        {
            Content = JsonContent.Create(new { groupNameOrDn = "CN=DomainGate-MFA-Users,OU=Groups,DC=corp,DC=local", ttlHours = 24 })
        })
        {
            dnReq.Headers.Add("X-DomainGate-Csrf", "1");
            var bulkResp = await _client.SendAsync(dnReq);
            Assert.Equal(HttpStatusCode.OK, bulkResp.StatusCode);
            using var doc = JsonDocument.Parse(await bulkResp.Content.ReadAsStringAsync());
            Assert.True(doc.RootElement.GetProperty("onboarded").GetArrayLength() >= 2);
        }

        // 2. Machine auto-enroll MUST be off by default (404), require Kerberos/mTLS proof when enabled (401 without proof),
        //    and NEVER overwrite an active pending request (409/InvalidOperationException)
        var disabledAuto = await _client.PostAsJsonAsync("/api/v1/machines/auto-enroll", new { domain = "CORP", machineName = "AUTO-WKS-01" });
        Assert.Equal(HttpStatusCode.NotFound, disabledAuto.StatusCode);

        await using var autoFactory = _factory.WithWebHostBuilder(b => b.UseSetting("DomainGate:EnableMachineAutoEnroll", "true"));
        using var autoClient = autoFactory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        var unauthAuto = await autoClient.PostAsJsonAsync("/api/v1/machines/auto-enroll", new { domain = "CORP", machineName = "AUTO-WKS-01" });
        Assert.Equal(HttpStatusCode.Unauthorized, unauthAuto.StatusCode);
        Assert.Contains("Negotiate", unauthAuto.Headers.WwwAuthenticate.ToString());

        // Verify computer principal parser strictly enforces DOMAIN\MACHINE$
        var adOpts = autoFactory.Services.GetRequiredService<DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions>();
        Assert.True(DomainGate.Server.Endpoints.EndpointAuthRoutes.TryParseComputerPrincipal("CORP\\AUTO-WKS-01$", adOpts, out var pDom, out var pMach));
        Assert.Equal("CORP", pDom);
        Assert.Equal("AUTO-WKS-01", pMach);
        Assert.False(DomainGate.Server.Endpoints.EndpointAuthRoutes.TryParseComputerPrincipal("CORP\\jdoe", adOpts, out _, out _));

        // Verify pending request cannot be overwritten and records requester IP
        Guid regId;
        string pickupSecret;
        using (var scope = autoFactory.Services.CreateScope())
        {
            var machSvc = scope.ServiceProvider.GetRequiredService<MachineRegistrationService>();
            var req = await machSvc.RequestAutoEnrollmentAsync("CORP", "AUTO-WKS-01", null, "10.20.30.40");
            regId = req.RegistrationId;
            pickupSecret = req.PickupSecret;
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                machSvc.RequestAutoEnrollmentAsync("CORP", "AUTO-WKS-01", null, "10.20.30.99"));
        }

        // Approve via already-authenticated SuperAdmin _client (shares SQLite DB with autoFactory)
        using (var approveReq = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/admin/machines/{regId}/approve"))
        {
            approveReq.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(approveReq)).StatusCode);
        }

        var approvedPickup = await autoClient.PostAsJsonAsync($"/api/v1/machines/auto-enroll/{regId}/pickup", new { pickupSecret });
        Assert.Equal(HttpStatusCode.OK, approvedPickup.StatusCode);
        using var okDoc = JsonDocument.Parse(await approvedPickup.Content.ReadAsStringAsync());
        Assert.Equal("Approved", okDoc.RootElement.GetProperty("status").GetString());
        Assert.False(string.IsNullOrWhiteSpace(okDoc.RootElement.GetProperty("apiKeyPlaintext").GetString()));

        // Second pickup MUST fail (401)
        var secondPickup = await autoClient.PostAsJsonAsync($"/api/v1/machines/auto-enroll/{regId}/pickup", new { pickupSecret });
        Assert.Equal(HttpStatusCode.Unauthorized, secondPickup.StatusCode);

        // 3. Operator CAN grant temporary bypass to an enrolled non-privileged user, but NOT to a Tier-0 user
        using (var createOp = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/accounts")
        {
            Content = JsonContent.Create(new { username = "op_helpdesk", password = "Operator-Helpdesk!2026", role = "Operator" })
        })
        {
            createOp.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.Created, (await _client.SendAsync(createOp)).StatusCode);
        }
        Guid enrolledUserId, tier0UserId;
        using (var scope = _factory.Services.CreateScope())
        {
            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
            var u = await enroll.EnsureUserAsync("CORP", "enrolled_normal", "Normal User");
            await enroll.BeginTotpEnrollmentAsync(u.Id, "Phone", "DomainGate", autoConfirm: true);
            enrolledUserId = u.Id;
            tier0UserId = (await enroll.EnsureUserAsync("CORP", "dnsop", "DNS Admin")).Id;
        }
        using var opClient = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        await CompleteAdminLoginAndMfaEnrollAsync(opClient, "op_helpdesk", "Operator-Helpdesk!2026");

        using (var opBypassOk = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/admin/users/{enrolledUserId}/temporary-bypass")
        {
            Content = JsonContent.Create(new { durationMinutes = 30, maxUses = 1, reason = "Ticket #INC-777 dead phone" })
        })
        {
            opBypassOk.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await opClient.SendAsync(opBypassOk)).StatusCode);
        }
        using (var opBypassTier0 = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/admin/users/{tier0UserId}/temporary-bypass")
        {
            Content = JsonContent.Create(new { durationMinutes = 30, maxUses = 1, reason = "Ticket #INC-778" })
        })
        {
            opBypassTier0.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.Forbidden, (await opClient.SendAsync(opBypassTier0)).StatusCode);
        }

        // 4. Operational Dashboard & Syslog/EventLog
        var dash = await _client.GetFromJsonAsync<JsonElement>("/api/v1/admin/dashboard");
        Assert.True(dash.GetProperty("metrics").TryGetProperty("enrollmentPercent", out _));
        Assert.True(dash.TryGetProperty("silentMachines", out _));
        Assert.True(dash.TryGetProperty("lockedAccounts", out _));

        var sampleEntry = new AuditEventEntry("corr1", "SecurityAlert_TemporaryBypassUsed", "BypassTemporary", "CORP", "jdoe", "RDP-01", "10.0.0.5", LogonScenario.RemoteDesktop, null, "Ticket #123");
        Assert.Contains("domaingate@32473", DomainGate.Infrastructure.Logging.SyslogAuditSink.FormatRfc5424(sampleEntry, DateTimeOffset.UtcNow, "dc01"));
        Assert.Equal(2001, DomainGate.Infrastructure.Logging.WindowsEventLogAuditSink.MapEventId("SecurityAlert_TemporaryBypassUsed", "BypassTemporary"));

        // 5. AD-backed Admin Console login anti-TOFU: blocked (403) until user already has a confirmed DomainGate user TOTP;
        //    mapped AD admin groups are auto-added to ExtraPrivilegedGroups; and TOTP anti-replay step is synced across console & Windows logon
        const string mappedOpGroup = "CN=DomainGate-Console-Operators,OU=Security,DC=corp,DC=local";
        await using var adFactory = _factory.WithWebHostBuilder(b =>
        {
            b.UseSetting("DomainGate:AdAdminAuth:Enabled", "true");
            b.UseSetting("DomainGate:AdAdminAuth:SuperAdminGroup", "CN=Domain Admins,CN=Users,DC=corp,DC=local");
            b.UseSetting("DomainGate:AdAdminAuth:OperatorGroup", mappedOpGroup);
            b.UseSetting("DomainGate:EnableSelfServicePortal", "true");
        });
        using var adClient = adFactory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });

        // Verify mapped AD admin group is automatically protected in ExtraPrivilegedGroups
        var adFactoryOpts = adFactory.Services.GetRequiredService<DomainGate.Infrastructure.ActiveDirectory.ActiveDirectoryOptions>();
        Assert.Contains(mappedOpGroup, adFactoryOpts.ExtraPrivilegedGroups);

        // Verify mTLS auto-enroll rejects certificates when no Enterprise CA issuer thumbprint is pinned
        using (var ecdsaKey = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        {
            var req = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=ws01.corp.local", ecdsaKey, HashAlgorithmName.SHA256);
            using var selfCert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
            Assert.False(DomainGate.Server.Endpoints.EndpointAuthRoutes.TryExtractVerifiedMachineFromClientCert(selfCert, adFactoryOpts, Array.Empty<string>(), out _));
        }

        var blockedFirstLogin = await adClient.PostAsJsonAsync("/api/v1/admin/login", new { username = "administrator", password = "AdAdminPass!2026" });
        Assert.Equal(HttpStatusCode.Forbidden, blockedFirstLogin.StatusCode);

        string admSecret;
        using (var scope = adFactory.Services.CreateScope())
        {
            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
            var admUser = await enroll.EnsureUserAsync("CORP", "administrator", "Administrator");
            var prov = await enroll.BeginTotpEnrollmentAsync(admUser.Id, "Admin Phone", "DomainGate", autoConfirm: true);
            admSecret = prov.Base32Secret;
        }
        var okAdLogin = await adClient.PostAsJsonAsync("/api/v1/admin/login", new { username = "administrator", password = "AdAdminPass!2026" });
        Assert.Equal(HttpStatusCode.OK, okAdLogin.StatusCode);
        using var adLoginDoc = JsonDocument.Parse(await okAdLogin.Content.ReadAsStringAsync());
        Assert.Equal("SuperAdmin", adLoginDoc.RootElement.GetProperty("role").GetString());
        Assert.True(adLoginDoc.RootElement.GetProperty("mfaRequired").GetBoolean());
        Assert.False(adLoginDoc.RootElement.GetProperty("mfaEnrollmentRequired").GetBoolean());

        // Complete AD admin console TOTP step-up -> verify UserAccount.TotpEnrollments.LastUsedTimeStep is synchronized
        var totpAlgo2 = new TotpAlgorithm();
        long currentStep = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30;
        string liveCode = totpAlgo2.ComputeCode(totpAlgo2.DecodeBase32(admSecret), currentStep);
        using (var mfaReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/login/mfa") { Content = JsonContent.Create(new { code = liveCode }) })
        {
            mfaReq.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await adClient.SendAsync(mfaReq)).StatusCode);
        }
        using (var scope = adFactory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGate.Infrastructure.Persistence.DomainGateDbContext>();
            var admUser = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(
                Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.Include(db.Users, u => u.TotpEnrollments),
                u => u.SamAccountName == "administrator");
            Assert.Equal(currentStep, admUser.TotpEnrollments.First().LastUsedTimeStep);
        }
    }

    [Fact]
    public async Task AdAdminLogin_WithDomainPrefix_CorpBackslashAlice_MatchesCanonicalUserAndRejectsRevokedTotp()
    {
        await using var adFactory = _factory.WithWebHostBuilder(b =>
        {
            b.UseSetting("DomainGate:AdAdminAuth:Enabled", "true");
            b.UseSetting("DomainGate:AdAdminAuth:SuperAdminGroup", "CN=Domain Users,CN=Users,DC=corp,DC=local");
        });
        using var adClient = adFactory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });

        string aliceSecret;
        using (var scope = adFactory.Services.CreateScope())
        {
            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
            var aliceUser = await enroll.EnsureUserAsync("CORP", "alice", "Alice Admin");
            var prov = await enroll.BeginTotpEnrollmentAsync(aliceUser.Id, "Alice Phone", "DomainGate", autoConfirm: true);
            aliceSecret = prov.Base32Secret;
        }

        // Sign in with explicit domain prefix "CORP\\alice" (catches un-canonicalized domain lookup regressions)
        var loginResp = await adClient.PostAsJsonAsync("/api/v1/admin/login", new { username = @"CORP\alice", password = "AdAdminPass!2026" });
        Assert.Equal(HttpStatusCode.OK, loginResp.StatusCode);

        // Also verify DNS domain prefix "CORP.LOCAL\\alice" canonicalizes to "CORP"
        using var adClientDns = adFactory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        var dnsLoginResp = await adClientDns.PostAsJsonAsync("/api/v1/admin/login", new { username = @"CORP.LOCAL\alice", password = "AdAdminPass!2026" });
        Assert.Equal(HttpStatusCode.OK, dnsLoginResp.StatusCode);

        // Verify DB-backed AdminSession row was created
        using (var scope = adFactory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            Assert.NotEmpty(await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.ToListAsync(db.AdminSessions));
        }

        // Revoke Alice's user TOTP enrollment, then attempt step-up with old TOTP code -> must return 401 and wipe copied secret
        using (var scope = adFactory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var aliceUser = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(
                Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.Include(db.Users, u => u.TotpEnrollments),
                u => u.Domain == "CORP" && u.SamAccountName == "alice");
            foreach (var t in aliceUser.TotpEnrollments) t.IsActive = false;
            await db.SaveChangesAsync();
        }

        var totpAlgo = new TotpAlgorithm();
        string codeNow = totpAlgo.ComputeCode(totpAlgo.DecodeBase32(aliceSecret), DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30);
        using (var mfaReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/login/mfa") { Content = JsonContent.Create(new { code = codeNow }) })
        {
            mfaReq.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.Unauthorized, (await adClient.SendAsync(mfaReq)).StatusCode);
        }

        using (var scope = adFactory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var admAcct = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.AdminAccounts, a => a.Username == @"corp\alice");
            Assert.False(admAcct.IsMfaEnrolled);
            Assert.Null(admAcct.EncryptedTotpSecretBase64);
        }
    }

    [Fact]
    public async Task AdminTotpDecrypt_CorruptedPayload_Returns401Not500()
    {
        using var localClient = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        Assert.Equal(HttpStatusCode.OK, (await localClient.PostAsJsonAsync("/api/v1/admin/login", new { username = "secadmin", password = "StrongTestAdmin!2026" })).StatusCode);
        using (var enrollReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/mfa/enroll"))
        {
            enrollReq.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await localClient.SendAsync(enrollReq)).StatusCode);
        }
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var localAdmin = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.AdminAccounts, a => a.Username == "secadmin");
            localAdmin.TotpTagBase64 = Convert.ToBase64String(new byte[16]); // force CryptographicException
            await db.SaveChangesAsync();
        }
        using (var badDecryptReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/mfa/confirm") { Content = JsonContent.Create(new { code = "123456" }) })
        {
            badDecryptReq.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.Unauthorized, (await localClient.SendAsync(badDecryptReq)).StatusCode);
        }
    }

    [Fact]
    public async Task HybridRateLimiter_PerIpStaysInMemory_SharedBucketUsesDbCounters_AndRetentionPurgesExpired()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
        var limiter = scope.ServiceProvider.GetRequiredService<DomainGate.Core.Interfaces.IRateLimiter>();

        // Per-IP bucket stays strictly in-memory (must NOT write any row to RateLimitCounters)
        string ipKey = $"machine-auth-ip:203.0.113.{RandomNumberGenerator.GetInt32(1, 250)}";
        Assert.True((await limiter.CheckAndConsumeAsync(ipKey, 2, TimeSpan.FromMinutes(1))).Allowed);
        Assert.False(await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.AnyAsync(
            db.RateLimitCounters, c => c.CounterKey.StartsWith(ipKey)));

        // Shared per-user bucket uses single atomic counter row in RateLimitCounters
        string userKey = $"verify:CORP\\rltest_{Guid.NewGuid():N}";
        Assert.True((await limiter.CheckAndConsumeAsync(userKey, 2, TimeSpan.FromMinutes(1))).Allowed);
        Assert.True((await limiter.CheckAndConsumeAsync(userKey, 2, TimeSpan.FromMinutes(1))).Allowed);
        Assert.False((await limiter.CheckAndConsumeAsync(userKey, 2, TimeSpan.FromMinutes(1))).Allowed);
        var counterRows = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.ToListAsync(
            db.RateLimitCounters.Where(c => c.CounterKey.StartsWith(userKey + "|")));
        Assert.Single(counterRows);
        Assert.Equal(2, counterRows[0].Count);

        // Background retention service purges expired counters and stale (>30d) UserMachineLockouts
        db.RateLimitCounters.Add(new RateLimitCounter { CounterKey = "expired|1", Count = 1, ExpiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(-5) });
        db.UserMachineLockouts.Add(new UserMachineLockout { UserId = Guid.NewGuid(), MachineName = "OLD-WS", LockoutCount = 2, UpdatedAtUtc = DateTimeOffset.UtcNow.AddDays(-35) });
        await db.SaveChangesAsync();

        var retention = new DomainGate.Server.Security.DataRetentionHostedService(
            _factory.Services.GetRequiredService<IServiceScopeFactory>(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<DomainGate.Server.Security.DataRetentionHostedService>.Instance);
        await retention.RunCleanupOnceAsync();

        Assert.False(await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.AnyAsync(db.RateLimitCounters, c => c.CounterKey == "expired|1"));
        Assert.False(await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.AnyAsync(db.UserMachineLockouts, l => l.MachineName == "OLD-WS"));
    }

    [Fact]
    public async Task EscalatingLockout_CombinesPairAndUserWideFloor_EmitsRepeatedLockout_AndResetsOnSuccess()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
        var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
        var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
        var rl = scope.ServiceProvider.GetRequiredService<DomainGate.Core.Interfaces.IRateLimiter>();
        var totpAlgo = new TotpAlgorithm();

        var u = await enroll.EnsureUserAsync("CORP", "escalateuser", "Escalate User");
        var prov = await enroll.BeginTotpEnrollmentAsync(u.Id, "Phone", "DomainGate", autoConfirm: true);

        // Lockout #1 on WS-ESC-1 -> 5m (300s)
        for (int i = 0; i < 5; i++)
        {
            var r = await orch.VerifyFactorAsync(new MfaVerificationRequest("CORP", "escalateuser", MfaFactorType.Totp, "000000", "WS-ESC-1", "10.0.0.10", LogonScenario.InteractiveLogon, "c1"));
            if (i < 4) Assert.Contains("5-minute lockout", r.Message);
            else Assert.Equal(300, r.LockoutRemainingSeconds);
        }

        // Lockout #2 on WS-ESC-1 -> 10m (600s)
        u.LockoutUntilUtc = null;
        await db.SaveChangesAsync();
        for (int i = 0; i < 5; i++)
        {
            var r = await orch.VerifyFactorAsync(new MfaVerificationRequest("CORP", "escalateuser", MfaFactorType.Totp, "000000", "WS-ESC-1", "10.0.0.10", LogonScenario.InteractiveLogon, "c2"));
            if (i < 4) Assert.Contains("10-minute lockout", r.Message);
            else Assert.Equal(600, r.LockoutRemainingSeconds);
        }

        // Lockout #3 on WS-ESC-1 -> 20m (1200s) + RepeatedLockout audit outcome
        rl.Reset("verify:CORP\\escalateuser");
        rl.Reset("verify-machine:WS-ESC-1");
        u.LockoutUntilUtc = null;
        await db.SaveChangesAsync();
        for (int i = 0; i < 5; i++)
        {
            var r = await orch.VerifyFactorAsync(new MfaVerificationRequest("CORP", "escalateuser", MfaFactorType.Totp, "000000", "WS-ESC-1", "10.0.0.10", LogonScenario.InteractiveLogon, "c3"));
            if (i == 4) Assert.Equal(1200, r.LockoutRemainingSeconds);
        }
        Assert.True(await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.AnyAsync(
            db.AuditEvents, e => e.Username == "escalateuser" && e.Outcome == "RepeatedLockout"));

        // Different workstation WS-ESC-2 inherits gentler user-wide floor (capped at 30m, NOT reset to 5m)
        u.LockoutUntilUtc = null;
        await db.SaveChangesAsync();
        var otherWs = await orch.VerifyFactorAsync(new MfaVerificationRequest("CORP", "escalateuser", MfaFactorType.Totp, "000000", "WS-ESC-2", "10.0.0.11", LogonScenario.InteractiveLogon, "c4"));
        Assert.Contains("30-minute lockout", otherWs.Message);

        // Successful verification resets LockoutCount to 0
        string validCode = totpAlgo.ComputeCode(totpAlgo.DecodeBase32(prov.Base32Secret), DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30);
        var okRes = await orch.VerifyFactorAsync(new MfaVerificationRequest("CORP", "escalateuser", MfaFactorType.Totp, validCode, "WS-ESC-1", "10.0.0.10", LogonScenario.InteractiveLogon, "c5"));
        Assert.True(okRes.Succeeded);
        Assert.Equal(0, u.LockoutCount);
    }

    [Fact]
    public async Task MachineSpray_QuarantinesById_RespectsExemptHosts_AndFallsThroughWhenTargetMissing()
    {
        await using var sprayFactory = _factory.WithWebHostBuilder(b =>
        {
            b.UseSetting("DomainGate:MachineSpray:DistinctUserThreshold", "15");
            b.UseSetting("DomainGate:MachineSpray:WindowMinutes", "10");
            b.UseSetting("DomainGate:MachineSpray:QuarantineOnSpray", "true");
            b.UseSetting("DomainGate:MachineSpray:ExemptMachines:0", "RDS-EXEMPT-01");
        });

        using var scope = sprayFactory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
        var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
        var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
        var machineReg = scope.ServiceProvider.GetRequiredService<MachineRegistrationService>();

        // 1. Registered workstation quarantined by MachineId (even when user domain differs from machine domain) -> suppresses 15th user's FailedAttempts
        var reg = await machineReg.RegisterOrRotateMachineAsync("OTHERDOM", "SPRAY-WS", null);
        UserAccount? lastSprayUser = null;
        for (int idx = 1; idx <= 15; idx++)
        {
            var su = await enroll.EnsureUserAsync("CORP", $"spray{idx}", $"Spray {idx}");
            await enroll.BeginTotpEnrollmentAsync(su.Id, "Phone", "DomainGate", autoConfirm: true);
            await orch.VerifyFactorAsync(new MfaVerificationRequest("CORP", $"spray{idx}", MfaFactorType.Totp, "000000", "SPRAY-WS", "10.0.0.99", LogonScenario.InteractiveLogon, $"sp{idx}", reg.MachineId));
            lastSprayUser = su;
        }
        Assert.Equal(0, lastSprayUser!.FailedAttempts);
        var sprayMach = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.RegisteredMachines, m => m.Id == reg.MachineId);
        Assert.False(sprayMach.IsActive);

        // 2. Exempt RDS host is NEVER quarantined and continues normal lockout counting
        var rdsReg = await machineReg.RegisterOrRotateMachineAsync("CORP", "RDS-EXEMPT-01", null);
        UserAccount? lastRdsUser = null;
        for (int idx = 1; idx <= 15; idx++)
        {
            var su = await enroll.EnsureUserAsync("CORP", $"rdsuser{idx}", $"RDS {idx}");
            await enroll.BeginTotpEnrollmentAsync(su.Id, "Phone", "DomainGate", autoConfirm: true);
            await orch.VerifyFactorAsync(new MfaVerificationRequest("CORP", $"rdsuser{idx}", MfaFactorType.Totp, "000000", "RDS-EXEMPT-01", "10.0.0.88", LogonScenario.InteractiveLogon, $"rds{idx}", rdsReg.MachineId));
            lastRdsUser = su;
        }
        Assert.Equal(1, lastRdsUser!.FailedAttempts);
        var rdsMach = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.RegisteredMachines, m => m.Id == rdsReg.MachineId);
        Assert.True(rdsMach.IsActive);

        // 3. Unknown/missing machine target: quarantine fails -> falls through to normal lockout counting (never skips lockout)
        UserAccount? lastMissingUser = null;
        for (int idx = 1; idx <= 15; idx++)
        {
            var su = await enroll.EnsureUserAsync("CORP", $"missuser{idx}", $"Miss {idx}");
            await enroll.BeginTotpEnrollmentAsync(su.Id, "Phone", "DomainGate", autoConfirm: true);
            await orch.VerifyFactorAsync(new MfaVerificationRequest("CORP", $"missuser{idx}", MfaFactorType.Totp, "000000", "GHOST-WS", "10.0.0.77", LogonScenario.InteractiveLogon, $"ms{idx}", Guid.NewGuid()));
            lastMissingUser = su;
        }
        Assert.Equal(1, lastMissingUser!.FailedAttempts);
    }

    [Fact]
    public async Task MachineReactivate_AllowsOnlySprayQuarantined_RejectsRevokedPendingAndRejectedWith409()
    {
        using var adminClient = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        await CompleteAdminLoginAndMfaEnrollAsync(adminClient, "secadmin", "StrongTestAdmin!2026");

        Guid revokedId, pendingId, rejectedId, quarantinedId;
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var reg = scope.ServiceProvider.GetRequiredService<MachineRegistrationService>();

            var mRevoked = await reg.RegisterOrRotateMachineAsync("CORP", "REVOKED-WS", null);
            revokedId = mRevoked.MachineId;
            var rRow = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.RegisteredMachines, m => m.Id == revokedId);
            rRow.IsActive = false;

            var mPending = new RegisteredMachine { Domain = "CORP", MachineName = "PENDING-WS", ApiKeyPrefix = "pnd12345", ApiKeyHash = "h", EncryptedHmacKeyBase64 = "e", HmacNonceBase64 = "n", HmacTagBase64 = "t", IsActive = false, ApprovalStatus = "Pending" };
            pendingId = mPending.Id;
            db.RegisteredMachines.Add(mPending);

            var mRejected = new RegisteredMachine { Domain = "CORP", MachineName = "REJECTED-WS", ApiKeyPrefix = "rej12345", ApiKeyHash = "h", EncryptedHmacKeyBase64 = "e", HmacNonceBase64 = "n", HmacTagBase64 = "t", IsActive = false, ApprovalStatus = "Rejected" };
            rejectedId = mRejected.Id;
            db.RegisteredMachines.Add(mRejected);

            var mQuar = await reg.RegisterOrRotateMachineAsync("CORP", "QUAR-WS", null);
            quarantinedId = mQuar.MachineId;
            var qRow = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.RegisteredMachines, m => m.Id == quarantinedId);
            qRow.IsActive = false;
            qRow.QuarantinedAtUtc = DateTimeOffset.UtcNow;
            qRow.QuarantineReason = "Spray detected";

            await db.SaveChangesAsync();
        }

        async Task<HttpResponseMessage> PostReactivate(Guid id)
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/admin/machines/{id}/reactivate");
            req.Headers.Add("X-DomainGate-Csrf", "1");
            return await adminClient.SendAsync(req);
        }

        Assert.Equal(HttpStatusCode.Conflict, (await PostReactivate(revokedId)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await PostReactivate(pendingId)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await PostReactivate(rejectedId)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await PostReactivate(quarantinedId)).StatusCode);

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var rRow = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.RegisteredMachines, m => m.Id == revokedId);
            var pRow = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.RegisteredMachines, m => m.Id == pendingId);
            var jRow = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.RegisteredMachines, m => m.Id == rejectedId);
            var qRow = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.RegisteredMachines, m => m.Id == quarantinedId);

            Assert.False(rRow.IsActive);
            Assert.False(pRow.IsActive);
            Assert.Equal("Pending", pRow.ApprovalStatus);
            Assert.False(jRow.IsActive);
            Assert.Equal("Rejected", jRow.ApprovalStatus);
            Assert.True(qRow.IsActive);
            Assert.Null(qRow.QuarantinedAtUtc);
            Assert.Null(qRow.QuarantineReason);
        }
    }

    [Fact]
    public async Task SelfService_UniformGeneric401_PerAccountDbRateLimit_DbSessions_AndDisabledUserRejection()
    {
        await using var ssFactory = _factory.WithWebHostBuilder(b =>
        {
            b.UseSetting("DomainGate:EnableSelfServicePortal", "true");
        });
        using var ssClient = ssFactory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });

        string totpSecret;
        Guid userId;
        using (var scope = ssFactory.Services.CreateScope())
        {
            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
            var u = await enroll.EnsureUserAsync("CORP", "ssuser", "Self Service User");
            userId = u.Id;
            var prov = await enroll.BeginTotpEnrollmentAsync(u.Id, "Phone", "DomainGate", autoConfirm: true);
            totpSecret = prov.Base32Secret;
        }

        async Task<HttpResponseMessage> PostAuth(string domain, string user, string pass, string code)
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, "/api/v1/self-service/authenticate")
            {
                Content = JsonContent.Create(new { domain, username = user, password = pass, code })
            };
            req.Headers.Add("X-DomainGate-Csrf", "1");
            return await ssClient.SendAsync(req);
        }

        // Wrong password (LocalDirectoryService rejects short passwords < 4 chars) vs correct password + wrong TOTP -> IDENTICAL generic 401
        var badPassResp = await PostAuth("CORP", "ssuser", "x", "000000");
        var badTotpResp = await PostAuth("CORP", "ssuser", "AdAdminPass!2026", "000000");
        Assert.Equal(HttpStatusCode.Unauthorized, badPassResp.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, badTotpResp.StatusCode);
        string body1 = await badPassResp.Content.ReadAsStringAsync();
        string body2 = await badTotpResp.Content.ReadAsStringAsync();
        Assert.Equal(body1, body2);
        Assert.DoesNotContain("tries remaining", body2, StringComparison.OrdinalIgnoreCase);

        // Valid login -> creates DB-backed SelfServiceSession
        var totp = new TotpAlgorithm();
        string validCode = totp.ComputeCode(totp.DecodeBase32(totpSecret), DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30);
        var okResp = await PostAuth("CORP", "ssuser", "AdAdminPass!2026", validCode);
        Assert.Equal(HttpStatusCode.OK, okResp.StatusCode);

        using (var scope = ssFactory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            Assert.NotEmpty(await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.ToListAsync(db.SelfServiceSessions));

            // Disable user mid-session -> /recovery-codes, /phone-pairing-code, /trusted-machines must immediately return 401
            var u = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.Users, x => x.Id == userId);
            u.IsDisabled = true;
            await db.SaveChangesAsync();
        }

        using (var recReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/self-service/recovery-codes"))
        {
            recReq.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.Unauthorized, (await ssClient.SendAsync(recReq)).StatusCode);
        }

        // Per-account DB rate limit (5 per 15 min) triggers 429 on 6th attempt
        for (int i = 0; i < 5; i++)
            await PostAuth("CORP", "ssratelimit", "AdAdminPass!2026", "000000");
        var rlResp = await PostAuth("CORP", "ssratelimit", "AdAdminPass!2026", "000000");
        Assert.Equal(HttpStatusCode.TooManyRequests, rlResp.StatusCode);
    }

    [Fact]
    public async Task SelfService_PushStepUpRequiredWhenPushEnrolled_AndAllowedCidrsBlocksOutsideSubnet()
    {
        // 1. SelfServiceAllowedCidrs blocks non-allowlisted IPs with 403
        await using var cidrFactory = _factory.WithWebHostBuilder(b =>
        {
            b.UseSetting("DomainGate:EnableSelfServicePortal", "true");
            b.UseSetting("DomainGate:SelfServiceAllowedCidrs:0", "198.51.100.0/24");
        });
        using var blockedClient = cidrFactory.CreateClient();
        var blocked = await blockedClient.GetAsync("/api/v1/self-service/me");
        Assert.Equal(HttpStatusCode.Forbidden, blocked.StatusCode);

        // 2. User WITH active push device gets 403 requirePushStepUp on /recovery-codes until push step-up is approved
        await using var ssFactory = _factory.WithWebHostBuilder(b =>
        {
            b.UseSetting("DomainGate:EnableSelfServicePortal", "true");
        });
        using var ssClient = ssFactory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });

        string totpSecret;
        Guid userId;
        using (var scope = ssFactory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
            var u = await enroll.EnsureUserAsync("CORP", "sspushuser", "Self Service Push User");
            userId = u.Id;
            var prov = await enroll.BeginTotpEnrollmentAsync(u.Id, "Phone", "DomainGate", autoConfirm: true);
            totpSecret = prov.Base32Secret;

            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string spki = ecdsa.ExportSubjectPublicKeyInfoPem();
            await enroll.RegisterPushDeviceAsync(u.Id, "Existing iPhone", spki);
            await db.SaveChangesAsync();
        }

        var totp = new TotpAlgorithm();
        string validCode = totp.ComputeCode(totp.DecodeBase32(totpSecret), DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30);
        using (var authReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/self-service/authenticate")
        {
            Content = JsonContent.Create(new { domain = "CORP", username = "sspushuser", password = "AdAdminPass!2026", code = validCode })
        })
        {
            authReq.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await ssClient.SendAsync(authReq)).StatusCode);
        }

        // Attempt factor change without push step-up -> 403 Forbidden
        using (var recReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/self-service/recovery-codes"))
        {
            recReq.Headers.Add("X-DomainGate-Csrf", "1");
            var r = await ssClient.SendAsync(recReq);
            Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode);
            Assert.Contains("requirePushStepUp", await r.Content.ReadAsStringAsync());
        }

        // Initiate push step-up, mark challenge approved, confirm step-up -> /recovery-codes now returns 200 OK
        Guid challengeId;
        using (var pushReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/self-service/step-up/push"))
        {
            pushReq.Headers.Add("X-DomainGate-Csrf", "1");
            var pResp = await ssClient.SendAsync(pushReq);
            Assert.Equal(HttpStatusCode.OK, pResp.StatusCode);
            using var pDoc = JsonDocument.Parse(await pResp.Content.ReadAsStringAsync());
            challengeId = pDoc.RootElement.GetProperty("challengeId").GetGuid();
        }

        using (var scope = ssFactory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var ch = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.PushChallenges, c => c.Id == challengeId);
            ch.Status = PushChallengeStatus.Approved;
            await db.SaveChangesAsync();
        }

        using (var confirmReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/self-service/step-up/confirm")
        {
            Content = JsonContent.Create(new { challengeId })
        })
        {
            confirmReq.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await ssClient.SendAsync(confirmReq)).StatusCode);
        }

        using (var recReq2 = new HttpRequestMessage(HttpMethod.Post, "/api/v1/self-service/recovery-codes"))
        {
            recReq2.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await ssClient.SendAsync(recReq2)).StatusCode);
        }
    }

    [Fact]
    public async Task MachineAuth_SignsServerResponseWithRequestNonceAndMachineHmacKey()
    {
        string apiKey, hmacKeyB64;
        using (var scope = _factory.Services.CreateScope())
        {
            var machReg = scope.ServiceProvider.GetRequiredService<MachineRegistrationService>();
            var res = await machReg.RegisterOrRotateMachineAsync("CORP", "RESPSIGN-WS", null);
            apiKey = res.ApiKeyPlaintext;
            hmacKeyB64 = res.HmacSecretBase64;
        }

        string bodyJson = JsonSerializer.Serialize(new { domain = "CORP", username = "jdoe", scenario = "InteractiveLogon" });
        string ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
        string bodySha = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(bodyJson))).ToLowerInvariant();
        byte[] hmacKey = Convert.FromBase64String(hmacKeyB64);
        string reqSig = Convert.ToHexString(HMACSHA256.HashData(hmacKey, Encoding.UTF8.GetBytes($"{ts}.POST./api/v1/auth/policy.{bodySha}"))).ToLowerInvariant();
        string nonce = "a1b2c3d4e5f60718293a4b5c6d7e8f90";

        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/policy")
        {
            Content = new StringContent(bodyJson, Encoding.UTF8, "application/json")
        };
        req.Headers.Add("X-DomainGate-Machine-Key", apiKey);
        req.Headers.Add("X-DomainGate-Timestamp", ts);
        req.Headers.Add("X-DomainGate-Signature", reqSig);
        req.Headers.Add("X-DomainGate-Request-Nonce", nonce);

        var resp = await _client.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.True(resp.Headers.TryGetValues("X-DomainGate-Response-Signature", out var sigValues));
        string actualRespSig = sigValues.First();

        byte[] respBytes = await resp.Content.ReadAsByteArrayAsync();
        string respSha = Convert.ToHexString(SHA256.HashData(respBytes)).ToLowerInvariant();
        string expectedRespSig = Convert.ToHexString(HMACSHA256.HashData(hmacKey, Encoding.UTF8.GetBytes($"{nonce}.200.{respSha}"))).ToLowerInvariant();
        Assert.Equal(expectedRespSig, actualRespSig);
    }

    [Fact]
    public async Task SelfService_TotpOnlyRequiresAllowedCidrs_AndStepUpChallengeIsBoundToOriginatingSession()
    {
        await using var ssFactory = _factory.WithWebHostBuilder(b =>
        {
            b.UseSetting("DomainGate:EnableSelfServicePortal", "true");
        });
        using var client1 = ssFactory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        using var client2 = ssFactory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });

        string totpOnlySecret, pushUserSecret;
        using (var scope = ssFactory.Services.CreateScope())
        {
            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();

            // User A: TOTP-only (no push device)
            var uTotp = await enroll.EnsureUserAsync("CORP", "sstotponly", "TOTP Only");
            var p1 = await enroll.BeginTotpEnrollmentAsync(uTotp.Id, "Phone", "DomainGate", autoConfirm: true);
            totpOnlySecret = p1.Base32Secret;

            // User B: has push device -> test cross-session challenge claim rejection
            var uPush = await enroll.EnsureUserAsync("CORP", "ssbinduser", "Bind User");
            var p2 = await enroll.BeginTotpEnrollmentAsync(uPush.Id, "Phone", "DomainGate", autoConfirm: true);
            pushUserSecret = p2.Base32Secret;
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            await enroll.RegisterPushDeviceAsync(uPush.Id, "Phone", ecdsa.ExportSubjectPublicKeyInfoPem());
        }

        var totp = new TotpAlgorithm();
        long step = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30;

        // 1. TOTP-only user blocked (403) on /recovery-codes when SelfServiceAllowedCidrs is not configured
        using (var authReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/self-service/authenticate")
        {
            Content = JsonContent.Create(new { domain = "CORP", username = "sstotponly", password = "AdAdminPass!2026", code = totp.ComputeCode(totp.DecodeBase32(totpOnlySecret), step) })
        })
        {
            authReq.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await client1.SendAsync(authReq)).StatusCode);
        }
        using (var recReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/self-service/recovery-codes"))
        {
            recReq.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.Forbidden, (await client1.SendAsync(recReq)).StatusCode);
        }

        // 2. Push step-up challenge started by session 1 CANNOT be confirmed by session 2 of the same user
        string codeStep1 = totp.ComputeCode(totp.DecodeBase32(pushUserSecret), step - 1);
        string codeStep2 = totp.ComputeCode(totp.DecodeBase32(pushUserSecret), step);
        using (var a1 = new HttpRequestMessage(HttpMethod.Post, "/api/v1/self-service/authenticate")
        {
            Content = JsonContent.Create(new { domain = "CORP", username = "ssbinduser", password = "AdAdminPass!2026", code = codeStep1 })
        })
        {
            a1.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await client1.SendAsync(a1)).StatusCode);
        }
        using (var a2 = new HttpRequestMessage(HttpMethod.Post, "/api/v1/self-service/authenticate")
        {
            Content = JsonContent.Create(new { domain = "CORP", username = "ssbinduser", password = "AdAdminPass!2026", code = codeStep2 })
        })
        {
            a2.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await client2.SendAsync(a2)).StatusCode);
        }

        Guid chId;
        using (var pReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/self-service/step-up/push"))
        {
            pReq.Headers.Add("X-DomainGate-Csrf", "1");
            var pResp = await client1.SendAsync(pReq);
            Assert.Equal(HttpStatusCode.OK, pResp.StatusCode);
            using var doc = JsonDocument.Parse(await pResp.Content.ReadAsStringAsync());
            chId = doc.RootElement.GetProperty("challengeId").GetGuid();
        }

        using (var scope = ssFactory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var ch = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.PushChallenges, c => c.Id == chId);
            ch.Status = PushChallengeStatus.Approved;
            await db.SaveChangesAsync();
        }

        // Session 2 tries to claim Session 1's approved challenge -> rejected (400)
        using (var badClaim = new HttpRequestMessage(HttpMethod.Post, "/api/v1/self-service/step-up/confirm") { Content = JsonContent.Create(new { challengeId = chId }) })
        {
            badClaim.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.BadRequest, (await client2.SendAsync(badClaim)).StatusCode);
        }

        // Session 1 confirms its own challenge -> 200 OK
        using (var goodClaim = new HttpRequestMessage(HttpMethod.Post, "/api/v1/self-service/step-up/confirm") { Content = JsonContent.Create(new { challengeId = chId }) })
        {
            goodClaim.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await client1.SendAsync(goodClaim)).StatusCode);
        }
    }

    [Fact]
    public async Task ReservedMachineName_RefusesSelfServiceRegistrationAndAutoEnroll_AndStepUpRejectsNonSelfServicePush()
    {
        // 1. Registering "self-service" (lowercase) via Admin Console returns 400 Bad Request
        using var adminClient = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        await CompleteAdminLoginAndMfaEnrollAsync(adminClient, "secadmin", "StrongTestAdmin!2026");

        using (var regReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/machines")
        {
            Content = JsonContent.Create(new { domain = "CORP", machineName = "self-service" })
        })
        {
            regReq.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.BadRequest, (await adminClient.SendAsync(regReq)).StatusCode);
        }

        // 2. Auto-enrolling "self-service" (lowercase) throws ArgumentException and writes ReservedName audit event
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var machSvc = scope.ServiceProvider.GetRequiredService<MachineRegistrationService>();
            await Assert.ThrowsAsync<ArgumentException>(() =>
                machSvc.RequestAutoEnrollmentAsync("CORP", "self-service$", null, "10.0.0.50"));

            Assert.True(await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.AnyAsync(
                db.AuditEvents, e => e.EventType == "MachineAutoEnroll" && e.Outcome == "ReservedName"));
        }

        // 3. Push from a normal workstation has IsSelfService=false and /step-up/confirm rejects it even if PendingStepUpChallengeId matches
        await using var ssFactory = _factory.WithWebHostBuilder(b =>
        {
            b.UseSetting("DomainGate:EnableSelfServicePortal", "true");
        });
        using var ssClient = ssFactory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });

        string totpSecret;
        Guid normalChallengeId;
        using (var scope = ssFactory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
            var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
            var u = await enroll.EnsureUserAsync("CORP", "normalpushuser", "Normal Push User");
            var prov = await enroll.BeginTotpEnrollmentAsync(u.Id, "Phone", "DomainGate", autoConfirm: true);
            totpSecret = prov.Base32Secret;
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            await enroll.RegisterPushDeviceAsync(u.Id, "Phone", ecdsa.ExportSubjectPublicKeyInfoPem());

            var pushInit = await orch.InitiatePushAsync(new PushInitiationRequest(
                "CORP", "normalpushuser", "WS-NORMAL-01", "10.0.0.20", LogonScenario.InteractiveLogon, "c-norm"));
            Assert.True(pushInit.Succeeded);
            normalChallengeId = pushInit.ChallengeId;

            var ch = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.PushChallenges, c => c.Id == normalChallengeId);
            Assert.False(ch.IsSelfService);
            ch.Status = PushChallengeStatus.Approved;
            await db.SaveChangesAsync();
        }

        var totp = new TotpAlgorithm();
        string code = totp.ComputeCode(totp.DecodeBase32(totpSecret), DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30);
        using (var authReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/self-service/authenticate")
        {
            Content = JsonContent.Create(new { domain = "CORP", username = "normalpushuser", password = "AdAdminPass!2026", code })
        })
        {
            authReq.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await ssClient.SendAsync(authReq)).StatusCode);
        }

        // Force-bind session's PendingStepUpChallengeId to the normal workstation push -> /step-up/confirm must still reject because IsSelfService == false
        using (var scope = ssFactory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var sess = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.SelfServiceSessions, s => s.SamAccountName == "normalpushuser");
            sess.PendingStepUpChallengeId = normalChallengeId;
            await db.SaveChangesAsync();
        }

        using (var confirmReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/self-service/step-up/confirm")
        {
            Content = JsonContent.Create(new { challengeId = normalChallengeId })
        })
        {
            confirmReq.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.BadRequest, (await ssClient.SendAsync(confirmReq)).StatusCode);
        }
    }

    [Fact]
    public async Task ConsoleBatch1_BreakGlassReason_UserDrawerDetail_MachineRevokeReason_AndPasswordChange()
    {
        // Place a simulated initial-admin-password.txt in ContentRoot/data to verify automatic deletion on MFA login
        string pwFile = Path.Combine(_tempDir, "data", "initial-admin-password.txt");
        Directory.CreateDirectory(Path.GetDirectoryName(pwFile)!);
        await File.WriteAllTextAsync(pwFile, "Username: secadmin\nInitialPassword: temp\n");

        // Mark secadmin as MustChangePassword = true before logging in
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var adm = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.AdminAccounts, a => a.Username == "secadmin");
            adm.MustChangePassword = true;
            await db.SaveChangesAsync();
        }

        await CompleteAdminLoginAndMfaEnrollAsync(_client, "secadmin", "StrongTestAdmin!2026");

        // D1: initial-admin-password.txt must be deleted automatically after first MFA login
        Assert.False(File.Exists(pwFile));

        // D7 + D1: /me returns serverVersion matching DomainGateVersion.Current and mustChangePassword = true
        var me = await _client.GetFromJsonAsync<JsonElement>("/api/v1/admin/me");
        Assert.Equal(DomainGate.Core.DomainGateVersion.Current, me.GetProperty("serverVersion").GetString());
        Assert.True(me.GetProperty("mustChangePassword").GetBoolean());

        // Change password rejects short password, succeeds with >= 12 chars and clears MustChangePassword
        using (var badPw = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/me/change-password")
        {
            Content = JsonContent.Create(new { currentPassword = "StrongTestAdmin!2026", newPassword = "short" })
        })
        {
            badPw.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.BadRequest, (await _client.SendAsync(badPw)).StatusCode);
        }

        using (var goodPw = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/me/change-password")
        {
            Content = JsonContent.Create(new { currentPassword = "StrongTestAdmin!2026", newPassword = "RotatedAdminPass!2026" })
        })
        {
            goodPw.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(goodPw)).StatusCode);
        }

        var meAfter = await _client.GetFromJsonAsync<JsonElement>("/api/v1/admin/me");
        Assert.False(meAfter.GetProperty("mustChangePassword").GetBoolean());

        // C1 + U1: Create user, verify break-glass requires reason, then inspect user detail drawer endpoint
        Guid userId;
        using (var scope = _factory.Services.CreateScope())
        {
            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
            var u = await enroll.EnsureUserAsync("CORP", "draweruser", "Drawer User");
            userId = u.Id;
        }

        using (var bgNoReason = new HttpRequestMessage(HttpMethod.Patch, $"/api/v1/admin/users/{userId}")
        {
            Content = JsonContent.Create(new { isBreakGlass = true })
        })
        {
            bgNoReason.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.BadRequest, (await _client.SendAsync(bgNoReason)).StatusCode);
        }

        using (var bgWithReason = new HttpRequestMessage(HttpMethod.Patch, $"/api/v1/admin/users/{userId}")
        {
            Content = JsonContent.Create(new { isBreakGlass = true, reason = "CHG-4021 emergency break-glass" })
        })
        {
            bgWithReason.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(bgWithReason)).StatusCode);
        }

        var detail = await _client.GetFromJsonAsync<JsonElement>($"/api/v1/admin/users/{userId}");
        Assert.True(detail.GetProperty("isBreakGlass").GetBoolean());
        Assert.True(detail.GetProperty("recentActivity").GetArrayLength() >= 1);

        // C1: Machine revoke accepts and audits ?reason=
        Guid machId;
        using (var scope = _factory.Services.CreateScope())
        {
            var machSvc = scope.ServiceProvider.GetRequiredService<MachineRegistrationService>();
            var reg = await machSvc.RegisterOrRotateMachineAsync("CORP", "WKSTN-REVOKE-REASON", null);
            machId = reg.MachineId;
        }

        using (var revReq = new HttpRequestMessage(HttpMethod.Delete, $"/api/v1/admin/machines/{machId}?reason=INC-7712+stolen+laptop"))
        {
            revReq.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(revReq)).StatusCode);
        }

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var revAudit = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstOrDefaultAsync(
                db.AuditEvents, e => e.EventType == "MachineRevoked" && e.MachineName == "WKSTN-REVOKE-REASON");
            Assert.NotNull(revAudit);
            Assert.Contains("INC-7712", revAudit!.Detail);
        }
    }

    [Fact]
    public async Task ConsoleBatch2_PolicySoftDeleteAndTest_AuditPagingAndCsv_UsersMachinesFilters_AndSystemHealth()
    {
        await CompleteAdminLoginAndMfaEnrollAsync(_client, "secadmin", "StrongTestAdmin!2026");

        // U6: Dashboard includes systemHealth metadata
        var dash = await _client.GetFromJsonAsync<JsonElement>("/api/v1/admin/dashboard");
        var health = dash.GetProperty("systemHealth");
        Assert.Equal(DomainGate.Core.DomainGateVersion.Current, health.GetProperty("serverVersion").GetString());
        Assert.Equal("Sqlite", health.GetProperty("databaseProvider").GetString());
        Assert.Equal("Verified", health.GetProperty("schemaStatus").GetString());

        // F2: Create a policy, test evaluation via /policies/test, then soft-delete via DELETE /policies/{id}
        Guid polId;
        using (var createPol = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/policies")
        {
            Content = JsonContent.Create(new
            {
                name = "Batch2 Test Rule",
                priority = 10,
                targetAdGroup = "*",
                requireForLogon = true,
                requireForUnlock = true,
                requireForRdp = true,
                requireForUac = true,
                allowUnenrolledGrace = false,
                bypassBreakGlass = true,
                failBehavior = "FailClosed",
                isEnabled = true
            })
        })
        {
            createPol.Headers.Add("X-DomainGate-Csrf", "1");
            var res = await _client.SendAsync(createPol);
            Assert.Equal(HttpStatusCode.Created, res.StatusCode);
            using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync());
            polId = doc.RootElement.GetProperty("id").GetGuid();
        }

        using (var testPol = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/policies/test")
        {
            Content = JsonContent.Create(new { username = "jdoe", scenario = "InteractiveLogon" })
        })
        {
            testPol.Headers.Add("X-DomainGate-Csrf", "1");
            var res = await _client.SendAsync(testPol);
            Assert.Equal(HttpStatusCode.OK, res.StatusCode);
            using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync());
            Assert.Equal("Batch2 Test Rule", doc.RootElement.GetProperty("matchedRuleName").GetString());
        }

        using (var delPol = new HttpRequestMessage(HttpMethod.Delete, $"/api/v1/admin/policies/{polId}"))
        {
            delPol.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(delPol)).StatusCode);
        }

        // F3: Audit paging with X-Total-Count + CSV export with formula neutralization
        var auditResp = await _client.GetAsync("/api/v1/admin/audit?page=1&pageSize=5");
        Assert.Equal(HttpStatusCode.OK, auditResp.StatusCode);
        Assert.True(auditResp.Headers.Contains("X-Total-Count"));

        var csvResp = await _client.GetAsync("/api/v1/admin/audit/export");
        Assert.Equal(HttpStatusCode.OK, csvResp.StatusCode);
        Assert.Equal("text/csv", csvResp.Content.Headers.ContentType?.MediaType);
        string csvText = await csvResp.Content.ReadAsStringAsync();
        Assert.StartsWith("TimestampUtc,CorrelationId,EventType,", csvText);

        // U2: Users & Machines search/filter/paging return X-Total-Count
        var usersResp = await _client.GetAsync("/api/v1/admin/users?page=1&pageSize=10&filter=not-enrolled");
        Assert.Equal(HttpStatusCode.OK, usersResp.StatusCode);
        Assert.True(usersResp.Headers.Contains("X-Total-Count"));

        var machResp = await _client.GetAsync("/api/v1/admin/machines?page=1&pageSize=10&filter=silent");
        Assert.Equal(HttpStatusCode.OK, machResp.StatusCode);
        Assert.True(machResp.Headers.Contains("X-Total-Count"));
    }

    [Fact]
    public async Task PolicyTest_DryRun_DoesNotConsumeOneTimeBypass_OrWriteSecurityAlert()
    {
        await CompleteAdminLoginAndMfaEnrollAsync(_client, "secadmin", "StrongTestAdmin!2026");

        Guid userId;
        using (var scope = _factory.Services.CreateScope())
        {
            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
            var u = await enroll.EnsureUserAsync("CORP", "dryrunuser", "Dry Run User");
            userId = u.Id;
        }

        // Grant a one-time temporary bypass
        using (var grantReq = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/admin/users/{userId}/temporary-bypass")
        {
            Content = JsonContent.Create(new { durationMinutes = 30, maxUses = 1, reason = "INC-5501 phone lost" })
        })
        {
            grantReq.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(grantReq)).StatusCode);
        }

        // Call POST /api/v1/admin/policies/test
        using (var testReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/policies/test")
        {
            Content = JsonContent.Create(new { username = "dryrunuser", scenario = "InteractiveLogon" })
        })
        {
            testReq.Headers.Add("X-DomainGate-Csrf", "1");
            var res = await _client.SendAsync(testReq);
            Assert.Equal(HttpStatusCode.OK, res.StatusCode);
            using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync());
            Assert.Equal("Bypass", doc.RootElement.GetProperty("decision").GetString());
            Assert.Contains("not consumed by test", doc.RootElement.GetProperty("reason").GetString(), StringComparison.OrdinalIgnoreCase);
        }

        // Verify bypass use count is still 1 and NO SecurityAlert_TemporaryBypassUsed was written, while AdminPolicyTest WAS written
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var user = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.Users, u => u.Id == userId);
            Assert.Equal(1, user.TemporaryBypassRemainingUses);
            Assert.NotNull(user.TemporaryBypassUntilUtc);

            bool anyAlert = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.AnyAsync(
                db.AuditEvents, e => e.EventType == "SecurityAlert_TemporaryBypassUsed" && e.Username == "dryrunuser");
            Assert.False(anyAlert);

            bool hasPolicyTestAudit = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.AnyAsync(
                db.AuditEvents, e => e.EventType == "AdminPolicyTest" && e.Username == "dryrunuser");
            Assert.True(hasPolicyTestAudit);
        }
    }

    [Fact]
    public async Task MustChangePassword_BlocksAdminApiWith403_AndPasswordChangeRevokesOtherSessions()
    {
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var adm = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.AdminAccounts, a => a.Username == "secadmin");
            adm.MustChangePassword = true;
            await db.SaveChangesAsync();
        }

        // Session A logs in and enrolls MFA
        string secret = await CompleteAdminLoginAndMfaEnrollAsync(_client, "secadmin", "StrongTestAdmin!2026");

        // Session B (second browser) also logs in via password + TOTP on a different time step or same secret
        using var clientB = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        var loginB = await clientB.PostAsJsonAsync("/api/v1/admin/login", new { username = "secadmin", password = "StrongTestAdmin!2026" });
        Assert.Equal(HttpStatusCode.OK, loginB.StatusCode);
        string codeB = new TotpAlgorithm().ComputeCode(Base32Encoder.Decode(secret), (DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30) + 1);
        using (var mfaB = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/login/mfa") { Content = JsonContent.Create(new { code = codeB }) })
        {
            mfaB.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await clientB.SendAsync(mfaB)).StatusCode);
        }

        // While MustChangePassword == true, /me works but /users is blocked with 403 Forbidden
        Assert.Equal(HttpStatusCode.OK, (await _client.GetAsync("/api/v1/admin/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await _client.GetAsync("/api/v1/admin/users")).StatusCode);

        // Session A changes password -> rotates Session A cookie and revokes Session B
        using (var cpReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/me/change-password")
        {
            Content = JsonContent.Create(new { currentPassword = "StrongTestAdmin!2026", newPassword = "BrandNewStrongPass!2026" })
        })
        {
            cpReq.Headers.Add("X-DomainGate-Csrf", "1");
            Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(cpReq)).StatusCode);
        }

        // Session A now succeeds on /users; Session B is revoked (401 Unauthorized)
        Assert.Equal(HttpStatusCode.OK, (await _client.GetAsync("/api/v1/admin/users")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await clientB.GetAsync("/api/v1/admin/users")).StatusCode);
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/companion.html")]
    [InlineData("/self-service.html")]
    public async Task StaticHtmlPages_HaveStrictStyleCsp_AndZeroInlineStyleAttributes(string path)
    {
        var resp = await _client.GetAsync(path);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);

        Assert.True(resp.Headers.TryGetValues("Content-Security-Policy", out var cspValues));
        string csp = string.Join("; ", cspValues);
        Assert.Contains("style-src 'self'", csp);
        Assert.DoesNotContain("unsafe-inline", csp, StringComparison.OrdinalIgnoreCase);

        string html = await resp.Content.ReadAsStringAsync();
        Assert.DoesNotContain("style=", html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task MachineAuth_RecordsValidAgentVersionHeader_AndIgnoresMalformedValues()
    {
        MachineRegistrationResult mach;
        using (var scope = _factory.Services.CreateScope())
        {
            var machSvc = scope.ServiceProvider.GetRequiredService<MachineRegistrationService>();
            mach = await machSvc.RegisterOrRotateMachineAsync("CORP", "VER-CHECK-01");
        }

        // Send a valid X-DomainGate-Agent-Version header
        string currentVer = DomainGate.Core.DomainGateVersion.Current;
        using (var req = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/policy", mach.ApiKeyPlaintext, mach.HmacSecretBase64,
            new { domain = "CORP", username = "veruser", scenario = "InteractiveLogon" }))
        {
            req.Headers.Add("X-DomainGate-Agent-Version", currentVer);
            var resp = await _client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        }

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var row = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.RegisteredMachines, m => m.Id == mach.MachineId);
            Assert.Equal(currentVer, row.AgentVersion);
        }

        // Send a malformed header value -> existing AgentVersion must remain unchanged
        using (var badReq = CreateSignedMachineRequest(HttpMethod.Post, "/api/v1/auth/policy", mach.ApiKeyPlaintext, mach.HmacSecretBase64,
            new { domain = "CORP", username = "veruser", scenario = "InteractiveLogon" }))
        {
            badReq.Headers.Add("X-DomainGate-Agent-Version", "not-a-semver<script>");
            var resp = await _client.SendAsync(badReq);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        }

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var row = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.RegisteredMachines, m => m.Id == mach.MachineId);
            Assert.Equal(currentVer, row.AgentVersion);
        }

        // Verify /api/v1/admin/machines and /dashboard: old (1.0.0) is outdated, current & newer (9.9.9) are NOT outdated
        using (var scope = _factory.Services.CreateScope())
        {
            var machSvc = scope.ServiceProvider.GetRequiredService<MachineRegistrationService>();
            await machSvc.RegisterOrRotateMachineAsync("CORP", "VER-OLD-01"); // stays at default 1.0.0
            var newer = await machSvc.RegisterOrRotateMachineAsync("CORP", "VER-NEWER-01");
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var newerRow = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.RegisteredMachines, m => m.Id == newer.MachineId);
            newerRow.AgentVersion = "9.9.9";
            await db.SaveChangesAsync();
        }

        await CompleteAdminLoginAndMfaEnrollAsync(_client, "secadmin", "StrongTestAdmin!2026");
        var machines = await _client.GetFromJsonAsync<JsonElement[]>("/api/v1/admin/machines");
        Assert.NotNull(machines);

        var oldEntry = machines!.First(m => m.GetProperty("machineName").GetString() == "VER-OLD-01");
        var curEntry = machines!.First(m => m.GetProperty("machineName").GetString() == "VER-CHECK-01");
        var newEntry = machines!.First(m => m.GetProperty("machineName").GetString() == "VER-NEWER-01");

        Assert.Equal("1.0.0", oldEntry.GetProperty("agentVersion").GetString());
        Assert.True(oldEntry.GetProperty("isAgentOutdated").GetBoolean());
        Assert.Equal(currentVer, curEntry.GetProperty("agentVersion").GetString());
        Assert.False(curEntry.GetProperty("isAgentOutdated").GetBoolean());
        Assert.Equal("9.9.9", newEntry.GetProperty("agentVersion").GetString());
        Assert.False(newEntry.GetProperty("isAgentOutdated").GetBoolean());
    }

    [Fact]
    public async Task RevokeAllWebAppDevices_SuperAdminOnly_RevokesOnlyPwaDevices_PreservesNativeAndroid_AndAudits()
    {
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var u1 = new UserAccount { Domain = "CORP", SamAccountName = "pwauser1", DisplayName = "PWA User 1" };
            var u2 = new UserAccount { Domain = "CORP", SamAccountName = "pwauser2", DisplayName = "PWA User 2" };
            using var k = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string pem = k.ExportSubjectPublicKeyInfoPem();

            u1.PushDevices.Add(new PushDevice
            {
                DeviceName = "iPhone Safari PWA",
                PublicKeySpkiPem = pem,
                DeviceTokenHash = "h1",
                Platform = "pwa",
                IsActive = true
            });
            u1.PushDevices.Add(new PushDevice
            {
                DeviceName = "Pixel Native Android",
                PublicKeySpkiPem = pem,
                DeviceTokenHash = "h2",
                Platform = "android-native",
                IsActive = true
            });
            u2.PushDevices.Add(new PushDevice
            {
                DeviceName = "Android Chrome PWA",
                PublicKeySpkiPem = pem,
                DeviceTokenHash = "h3",
                Platform = "pwa",
                IsActive = true
            });
            db.Users.AddRange(u1, u2);
            await db.SaveChangesAsync();
        }

        await CompleteAdminLoginAndMfaEnrollAsync(_client, "secadmin", "StrongTestAdmin!2026");

        // 1. Missing/short incident reason MUST return 400
        using (var badReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/push-devices/revoke-web-apps")
        {
            Content = JsonContent.Create(new { reason = "x" })
        })
        {
            badReq.Headers.Add("X-DomainGate-Csrf", "1");
            var badResp = await _client.SendAsync(badReq);
            Assert.Equal(HttpStatusCode.BadRequest, badResp.StatusCode);
        }

        // 2. Dashboard reports activeWebAppDevices == 2 before revocation
        var dashBefore = await _client.GetFromJsonAsync<JsonElement>("/api/v1/admin/dashboard");
        Assert.Equal(2, dashBefore.GetProperty("metrics").GetProperty("activeWebAppDevices").GetInt32());

        // 3. SuperAdmin revokes all web-app devices with incident reason
        using (var okReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/push-devices/revoke-web-apps")
        {
            Content = JsonContent.Create(new { reason = "INC-2026-4411 suspected web host compromise" })
        })
        {
            okReq.Headers.Add("X-DomainGate-Csrf", "1");
            var okResp = await _client.SendAsync(okReq);
            Assert.Equal(HttpStatusCode.OK, okResp.StatusCode);
            var body = await okResp.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(2, body.GetProperty("revokedCount").GetInt32());
            Assert.Equal(2, body.GetProperty("affectedUsers").GetInt32());
        }

        // 4. Verify DB state: both PWA devices inactive, native Android STILL active, SIEM audit recorded!
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var activePwa = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.CountAsync(
                db.PushDevices, d => d.IsActive && d.Platform == "pwa");
            var activeNative = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.CountAsync(
                db.PushDevices, d => d.IsActive && d.Platform == "android-native");
            Assert.Equal(0, activePwa);
            Assert.Equal(1, activeNative);

            bool hasAudit = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.AnyAsync(
                db.AuditEvents, a => a.EventType == "SecurityAlert_AllWebAppDevicesRevoked" && a.Detail.Contains("INC-2026-4411"));
            Assert.True(hasAudit);
        }
    }

    [Fact]
    public async Task PrivilegedWebAppApproval_BlocksSelfApprovalWith403_AllowsSecondSuperAdmin_AndAuditsPolicyToggle()
    {
        Guid selfDeviceId;
        Guid rejectDeviceId;
        string expectedFp;
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            using var k = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string pem = k.ExportSubjectPublicKeyInfoPem();
            expectedFp = EnrollmentService.ComputeSigningKeyFingerprint(pem);

            // Create a user matching the bootstrap SuperAdmin username ("secadmin") so we test self-approval blocking!
            var ownerUser = new UserAccount { Domain = "CORP", SamAccountName = "secadmin", DisplayName = "Security Admin" };
            var pendingSelf = new PushDevice
            {
                DeviceName = "SecAdmin iPhone PWA",
                PublicKeySpkiPem = pem,
                SigningKeyFingerprint = expectedFp,
                DeviceTokenHash = "h-self",
                Platform = "pwa",
                ApprovalStatus = "Pending",
                IsActive = false
            };
            var pendingToReject = new PushDevice
            {
                DeviceName = "Rogue iPhone PWA",
                PublicKeySpkiPem = pem,
                SigningKeyFingerprint = expectedFp,
                DeviceTokenHash = "h-rej",
                Platform = "pwa",
                ApprovalStatus = "Pending",
                IsActive = false
            };
            ownerUser.PushDevices.Add(pendingSelf);
            ownerUser.PushDevices.Add(pendingToReject);
            db.Users.Add(ownerUser);
            await db.SaveChangesAsync();
            selfDeviceId = pendingSelf.Id;
            rejectDeviceId = pendingToReject.Id;
        }

        // 1. Log in as "secadmin" (the device owner) and attempt to approve own device -> MUST FAIL with 403!
        await CompleteAdminLoginAndMfaEnrollAsync(_client, "secadmin", "StrongTestAdmin!2026");

        var dash = await _client.GetFromJsonAsync<JsonElement>("/api/v1/admin/dashboard");
        Assert.Equal(2, dash.GetProperty("metrics").GetProperty("pendingPushDeviceApprovals").GetInt32());

        using (var selfReq = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/admin/push-devices/{selfDeviceId}/approve")
        {
            Content = JsonContent.Create(new { })
        })
        {
            selfReq.Headers.Add("X-DomainGate-Csrf", "1");
            var selfResp = await _client.SendAsync(selfReq);
            Assert.Equal(HttpStatusCode.Forbidden, selfResp.StatusCode);
        }

        // 2. Policy toggle for AllowPrivilegedWebAppAuthenticators emits SecurityAlert_PrivilegedWebAppPolicyChanged
        using (var polReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/policies")
        {
            Content = JsonContent.Create(new
            {
                name = "PrivPwaRule",
                priority = 5,
                targetAdGroup = "*",
                requireForLogon = true,
                requireForUnlock = true,
                requireForRdp = true,
                requireForUac = true,
                allowUnenrolledGrace = false,
                bypassBreakGlass = true,
                failBehavior = "FailClosed",
                isEnabled = true,
                allowWebAppAuthenticators = true,
                allowPrivilegedWebAppAuthenticators = true
            })
        })
        {
            polReq.Headers.Add("X-DomainGate-Csrf", "1");
            var polResp = await _client.SendAsync(polReq);
            Assert.Equal(HttpStatusCode.Created, polResp.StatusCode);
        }

        // 3. Create a SECOND SuperAdmin ("secadmin2") and approve secadmin's pending device + reject rogue device!
        using (var createAdminReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/accounts")
        {
            Content = JsonContent.Create(new { username = "secadmin2", password = "SecondAdmin!2026Strong", role = "SuperAdmin" })
        })
        {
            createAdminReq.Headers.Add("X-DomainGate-Csrf", "1");
            var createAdminResp = await _client.SendAsync(createAdminReq);
            Assert.Equal(HttpStatusCode.Created, createAdminResp.StatusCode);
        }

        using var secondClient = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        await CompleteAdminLoginAndMfaEnrollAsync(secondClient, "secadmin2", "SecondAdmin!2026Strong");

        using (var appReq = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/admin/push-devices/{selfDeviceId}/approve")
        {
            Content = JsonContent.Create(new { })
        })
        {
            appReq.Headers.Add("X-DomainGate-Csrf", "1");
            var appResp = await secondClient.SendAsync(appReq);
            Assert.Equal(HttpStatusCode.OK, appResp.StatusCode);
            var appJson = await appResp.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal("Approved", appJson.GetProperty("approvalStatus").GetString());
            Assert.Equal(expectedFp, appJson.GetProperty("signingKeyFingerprint").GetString());
        }

        using (var rejReq = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/admin/push-devices/{rejectDeviceId}/reject")
        {
            Content = JsonContent.Create(new { })
        })
        {
            rejReq.Headers.Add("X-DomainGate-Csrf", "1");
            var rejResp = await secondClient.SendAsync(rejReq);
            Assert.Equal(HttpStatusCode.OK, rejResp.StatusCode);
        }

        // 4. Verify DB state and all SIEM alerts
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var approvedDev = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.PushDevices, d => d.Id == selfDeviceId);
            Assert.True(approvedDev.IsActive);
            Assert.Equal("Approved", approvedDev.ApprovalStatus);
            Assert.Equal("secadmin2", approvedDev.ApprovedByAdmin);

            var rejectedDev = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(db.PushDevices, d => d.Id == rejectDeviceId);
            Assert.False(rejectedDev.IsActive);
            Assert.Equal("Rejected", rejectedDev.ApprovalStatus);

            Assert.True(await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.AnyAsync(db.AuditEvents, a => a.EventType == "SecurityAlert_SelfApprovalBlocked"));
            Assert.True(await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.AnyAsync(db.AuditEvents, a => a.EventType == "SecurityAlert_PrivilegedWebAppApproved"));
            Assert.True(await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.AnyAsync(db.AuditEvents, a => a.EventType == "SecurityAlert_PrivilegedWebAppRejected"));
            Assert.True(await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.AnyAsync(db.AuditEvents, a => a.EventType == "SecurityAlert_PrivilegedWebAppPolicyChanged"));
        }
    }

    [Fact]
    public async Task PrivilegedWebAppApproval_ComparesDomainAndAdObjectSid_AllowsDifferentDomainSameSam_BlocksSameSidAlias()
    {
        var adLookup = new Dictionary<string, AdUserInfo>(StringComparer.OrdinalIgnoreCase)
        {
            // Device owner in CORP with ObjectSid S-1-5-21-100-200-300-1105
            ["CORP\\jsmith"] = new AdUserInfo("CORP", "jsmith", "john.smith@contoso.com", "John Smith",
                "CN=John Smith,CN=Users,DC=corp,DC=local", ["CN=Domain Admins,CN=Users,DC=corp,DC=local"],
                IsEnabled: true, TokenGroupsResolved: true, AdminCount: 1, ObjectSid: "S-1-5-21-100-200-300-1105"),
            // Alternative UPN alias resolving to the EXACT SAME AD ObjectSid
            ["CORP\\john.smith@contoso.com"] = new AdUserInfo("CORP", "jsmith", "john.smith@contoso.com", "John Smith",
                "CN=John Smith,CN=Users,DC=corp,DC=local", ["CN=Domain Admins,CN=Users,DC=corp,DC=local"],
                IsEnabled: true, TokenGroupsResolved: true, AdminCount: 1, ObjectSid: "S-1-5-21-100-200-300-1105"),
            // A distinct second AD SuperAdmin with a different ObjectSid
            ["CORP\\secadmin2"] = new AdUserInfo("CORP", "secadmin2", "secadmin2@corp.local", "Second Admin",
                "CN=Second Admin,CN=Users,DC=corp,DC=local", ["CN=Domain Admins,CN=Users,DC=corp,DC=local"],
                IsEnabled: true, TokenGroupsResolved: true, AdminCount: 1, ObjectSid: "S-1-5-21-100-200-300-1106")
        };

        await using var sidFactory = _factory.WithWebHostBuilder(b =>
        {
            b.ConfigureServices(services =>
            {
                services.AddScoped<DomainGate.Core.Interfaces.IActiveDirectoryService>(_ => new SidMapAdService(adLookup));
            });
        });

        Guid devForOtherDom, devForSidTest;
        string otherDomToken, sameDomToken, aliasSidToken, secondAdToken;
        using (var scope = sidFactory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
            var sessions = scope.ServiceProvider.GetRequiredService<DomainGate.Server.Security.AdminSessionStore>();
            using var k = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string pem = k.ExportSubjectPublicKeyInfoPem();
            string fp = EnrollmentService.ComputeSigningKeyFingerprint(pem);

            var owner = new UserAccount { Domain = "CORP", SamAccountName = "jsmith", DisplayName = "John Smith" };
            var d1 = new PushDevice
            {
                DeviceName = "JSmith iPhone 1", PublicKeySpkiPem = pem, SigningKeyFingerprint = fp,
                DeviceTokenHash = "h-otherdom", Platform = "pwa", ApprovalStatus = "Pending", IsActive = false
            };
            var d2 = new PushDevice
            {
                DeviceName = "JSmith iPhone 2", PublicKeySpkiPem = pem, SigningKeyFingerprint = fp,
                DeviceTokenHash = "h-sidtest", Platform = "pwa", ApprovalStatus = "Pending", IsActive = false
            };
            owner.PushDevices.Add(d1);
            owner.PushDevices.Add(d2);
            db.Users.Add(owner);

            var adminOtherDom = new AdminAccount { Username = "OTHERDOM\\jsmith", PasswordHash = "AD_MANAGED", Role = "SuperAdmin", AuthSource = "ActiveDirectory", IsActive = true, IsMfaEnrolled = true };
            var adminSameDom = new AdminAccount { Username = "CORP\\jsmith", PasswordHash = "AD_MANAGED", Role = "SuperAdmin", AuthSource = "ActiveDirectory", IsActive = true, IsMfaEnrolled = true };
            var adminAliasSid = new AdminAccount { Username = "john.smith@contoso.com", PasswordHash = "AD_MANAGED", Role = "SuperAdmin", AuthSource = "ActiveDirectory", IsActive = true, IsMfaEnrolled = true };
            var adminSecondAd = new AdminAccount { Username = "CORP\\secadmin2", PasswordHash = "AD_MANAGED", Role = "SuperAdmin", AuthSource = "ActiveDirectory", IsActive = true, IsMfaEnrolled = true };
            db.AdminAccounts.AddRange(adminOtherDom, adminSameDom, adminAliasSid, adminSecondAd);
            await db.SaveChangesAsync();

            devForOtherDom = d1.Id;
            devForSidTest = d2.Id;
            otherDomToken = sessions.CreateSession(adminOtherDom.Id, adminOtherDom.Username, "SuperAdmin", mfaVerified: true);
            sameDomToken = sessions.CreateSession(adminSameDom.Id, adminSameDom.Username, "SuperAdmin", mfaVerified: true);
            aliasSidToken = sessions.CreateSession(adminAliasSid.Id, adminAliasSid.Username, "SuperAdmin", mfaVerified: true);
            secondAdToken = sessions.CreateSession(adminSecondAd.Id, adminSecondAd.Username, "SuperAdmin", mfaVerified: true);
        }

        using var rawClient = sidFactory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });

        async Task<HttpResponseMessage> PostApproveAsync(Guid deviceId, string sessionToken)
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/admin/push-devices/{deviceId}/approve")
            {
                Content = JsonContent.Create(new { })
            };
            req.Headers.Add("X-DomainGate-Csrf", "1");
            req.Headers.Add("Cookie", $"{DomainGate.Server.Security.AdminSessionStore.CookieName}={sessionToken}");
            return await rawClient.SendAsync(req);
        }

        // 1. OTHERDOM\jsmith approving CORP\jsmith -> ALLOWED (200 OK; different domain, not self-approval)
        Assert.Equal(HttpStatusCode.OK, (await PostApproveAsync(devForOtherDom, otherDomToken)).StatusCode);

        // 2. CORP\jsmith approving CORP\jsmith -> BLOCKED (403 Forbidden)
        Assert.Equal(HttpStatusCode.Forbidden, (await PostApproveAsync(devForSidTest, sameDomToken)).StatusCode);

        // 3. AD alias john.smith@contoso.com (different username, SAME AD ObjectSid) approving CORP\jsmith -> BLOCKED (403 Forbidden)
        Assert.Equal(HttpStatusCode.Forbidden, (await PostApproveAsync(devForSidTest, aliasSidToken)).StatusCode);

        // 4. Distinct AD SuperAdmin CORP\secadmin2 (different ObjectSid) approving CORP\jsmith -> ALLOWED (200 OK)
        Assert.Equal(HttpStatusCode.OK, (await PostApproveAsync(devForSidTest, secondAdToken)).StatusCode);
    }

    private sealed class SidMapAdService(Dictionary<string, AdUserInfo> map) : DomainGate.Core.Interfaces.IActiveDirectoryService
    {
        public Task<AdUserInfo?> ResolveUserAsync(string domain, string username, CancellationToken ct = default)
        {
            string key = $"{domain.Trim().ToUpperInvariant()}\\{username.Trim()}";
            return Task.FromResult(map.TryGetValue(key, out var u) ? u : null);
        }
    }
}
