using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DomainGate.Core.Crypto;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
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
    private WebApplicationFactory<Program> _factory = null!;
    private HttpClient _client = null!;

    public Task InitializeAsync()
    {
        Directory.CreateDirectory(_tempDir);
        string dbPath = Path.Combine(_tempDir, "test.db");

        _factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseContentRoot(_tempDir);
            builder.ConfigureAppConfiguration((_, cfg) =>
            {
                cfg.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Database:Provider"] = "Sqlite",
                    ["Database:ConnectionString"] = $"Data Source={dbPath}",
                    ["ActiveDirectory:Mode"] = "Local",
                    ["DomainGate:BootstrapAdminUser"] = "secadmin",
                    ["DomainGate:BootstrapAdminPassword"] = "StrongTestAdmin!2026"
                });
            });
        });

        _client = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        return Task.CompletedTask;
    }

    public async Task DisposeAsync()
    {
        _client.Dispose();
        await _factory.DisposeAsync();
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    [Fact]
    public async Task SecurityHeaders_And_Unauthorized_Machine_Enforcement()
    {
        var health = await _client.GetAsync("/api/v1/health");
        Assert.Equal(HttpStatusCode.OK, health.StatusCode);
        Assert.True(health.Headers.Contains("Content-Security-Policy"));
        Assert.Equal("nosniff", health.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("DENY", health.Headers.GetValues("X-Frame-Options").Single());

        // Calling /api/v1/auth/policy without registered machine key MUST fail with 401
        var unauth = await _client.PostAsJsonAsync("/api/v1/auth/policy", new
        {
            domain = "CORP",
            username = "jdoe",
            machineName = "ROGUE-PC",
            scenario = "InteractiveLogon"
        });
        Assert.Equal(HttpStatusCode.Unauthorized, unauth.StatusCode);
    }

    [Fact]
    public async Task Full_Flow_Totp_AntiReplay_RecoveryCode_And_Push_NumberMatching()
    {
        // 1. Seed user, TOTP, Recovery codes, Push device, and Machine directly via services
        string machineKey;
        string totpBase32;
        string firstRecoveryCode;
        Guid deviceId;
        string deviceToken;
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        using (var scope = _factory.Services.CreateScope())
        {
            var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
            var machSvc = scope.ServiceProvider.GetRequiredService<MachineRegistrationService>();

            var user = await enroll.EnsureUserAsync("CORP", "alice", "Alice Corp");
            var totpProv = await enroll.BeginTotpEnrollmentAsync(user.Id, "Hardware Token", autoConfirm: true);
            totpBase32 = totpProv.Base32Secret;

            var codes = await enroll.GenerateRecoveryCodesAsync(user.Id, 5);
            firstRecoveryCode = codes[0];

            var (dev, tok) = await enroll.RegisterPushDeviceAsync(user.Id, "iPhone 17", ecdsa.ExportSubjectPublicKeyInfoPem());
            deviceId = dev.Id;
            deviceToken = tok;

            var reg = await machSvc.RegisterOrRotateMachineAsync("CORP", "WKSTN-01");
            machineKey = reg.ApiKeyPlaintext;
        }

        // 2. Policy check with valid machine key -> RequireMfa with Totp, Push, RecoveryCode
        using var policyReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/policy")
        {
            Content = JsonContent.Create(new { domain = "CORP", username = "alice", machineName = "WKSTN-01", scenario = "UacElevation" })
        };
        policyReq.Headers.Add("X-DomainGate-Machine-Key", machineKey);
        var policyRes = await _client.SendAsync(policyReq);
        Assert.Equal(HttpStatusCode.OK, policyRes.StatusCode);
        using var polDoc = JsonDocument.Parse(await policyRes.Content.ReadAsStringAsync());
        Assert.Equal("RequireMfa", polDoc.RootElement.GetProperty("decision").GetString());

        // 3. Verify live TOTP code -> Succeeds once, Replay MUST fail
        var totpAlgo = new TotpAlgorithm();
        string liveCode = totpAlgo.ComputeCode(Base32Encoder.Decode(totpBase32), DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30);

        async Task<HttpResponseMessage> CallVerifyAsync(string factor, string code)
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/verify")
            {
                Content = JsonContent.Create(new { domain = "CORP", username = "alice", factor, code, machineName = "WKSTN-01", scenario = "InteractiveLogon" })
            };
            req.Headers.Add("X-DomainGate-Machine-Key", machineKey);
            return await _client.SendAsync(req);
        }

        var v1 = await CallVerifyAsync("Totp", liveCode);
        Assert.Equal(HttpStatusCode.OK, v1.StatusCode);

        var vReplay = await CallVerifyAsync("Totp", liveCode);
        Assert.Equal(HttpStatusCode.Unauthorized, vReplay.StatusCode);

        // 4. Verify single-use Recovery Code -> Succeeds once, second use MUST fail
        var r1 = await CallVerifyAsync("RecoveryCode", firstRecoveryCode);
        Assert.Equal(HttpStatusCode.OK, r1.StatusCode);

        var r2 = await CallVerifyAsync("RecoveryCode", firstRecoveryCode);
        Assert.Equal(HttpStatusCode.Unauthorized, r2.StatusCode);

        // 5. Push with Number Matching: initiate -> check mobile does NOT receive matchNumber -> wrong number rejected -> right ECDSA-signed number approved
        using var pushInitReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/push/initiate")
        {
            Content = JsonContent.Create(new { domain = "CORP", username = "alice", machineName = "WKSTN-01", scenario = "RemoteDesktop" })
        };
        pushInitReq.Headers.Add("X-DomainGate-Machine-Key", machineKey);
        var pushInitRes = await _client.SendAsync(pushInitReq);
        Assert.Equal(HttpStatusCode.OK, pushInitRes.StatusCode);
        using var initDoc = JsonDocument.Parse(await pushInitRes.Content.ReadAsStringAsync());
        Guid challengeId = initDoc.RootElement.GetProperty("challengeId").GetGuid();
        string matchNumber = initDoc.RootElement.GetProperty("matchNumber").GetString()!;
        Assert.Equal(2, matchNumber.Length);

        // Mobile polls pending challenges (must NOT leak matchNumber!)
        using var mobPollReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/mobile/challenges/pending");
        mobPollReq.Headers.Add("X-DomainGate-Device-Id", deviceId.ToString());
        mobPollReq.Headers.Add("Authorization", $"Bearer {deviceToken}");
        var mobPollRes = await _client.SendAsync(mobPollReq);
        Assert.Equal(HttpStatusCode.OK, mobPollRes.StatusCode);
        string mobPollText = await mobPollRes.Content.ReadAsStringAsync();
        Assert.DoesNotContain("matchNumber", mobPollText, StringComparison.OrdinalIgnoreCase);
        using var mobDoc = JsonDocument.Parse(mobPollText);
        string challengeNonce = mobDoc.RootElement.GetProperty("challenges")[0].GetProperty("challengeNonce").GetString()!;

        // Mobile signs WRONG match number -> rejected
        string wrongNum = matchNumber == "11" ? "22" : "11";
        string wrongCanonical = PushSignatureVerifier.BuildCanonicalPayload(challengeId, challengeNonce, wrongNum, true);
        string wrongSig = Convert.ToBase64String(ecdsa.SignData(Encoding.UTF8.GetBytes(wrongCanonical), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        using var wrongRespReq = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/mobile/challenges/{challengeId}/respond")
        {
            Content = JsonContent.Create(new { approved = true, matchNumber = wrongNum, signatureBase64 = wrongSig })
        };
        wrongRespReq.Headers.Add("X-DomainGate-Device-Id", deviceId.ToString());
        wrongRespReq.Headers.Add("Authorization", $"Bearer {deviceToken}");
        var wrongRespRes = await _client.SendAsync(wrongRespReq);
        Assert.Equal(HttpStatusCode.BadRequest, wrongRespRes.StatusCode);

        // Mobile signs CORRECT match number -> approved
        string rightCanonical = PushSignatureVerifier.BuildCanonicalPayload(challengeId, challengeNonce, matchNumber, true);
        string rightSig = Convert.ToBase64String(ecdsa.SignData(Encoding.UTF8.GetBytes(rightCanonical), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        using var rightRespReq = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/mobile/challenges/{challengeId}/respond")
        {
            Content = JsonContent.Create(new { approved = true, matchNumber, signatureBase64 = rightSig })
        };
        rightRespReq.Headers.Add("X-DomainGate-Device-Id", deviceId.ToString());
        rightRespReq.Headers.Add("Authorization", $"Bearer {deviceToken}");
        var rightRespRes = await _client.SendAsync(rightRespReq);
        Assert.Equal(HttpStatusCode.OK, rightRespRes.StatusCode);

        // Workstation polls status -> Approved + decisionToken issued
        using var pollStatusReq = new HttpRequestMessage(HttpMethod.Get, $"/api/v1/auth/push/{challengeId}/status?machineName=WKSTN-01");
        pollStatusReq.Headers.Add("X-DomainGate-Machine-Key", machineKey);
        var pollStatusRes = await _client.SendAsync(pollStatusReq);
        Assert.Equal(HttpStatusCode.OK, pollStatusRes.StatusCode);
        using var stDoc = JsonDocument.Parse(await pollStatusRes.Content.ReadAsStringAsync());
        Assert.Equal("Approved", stDoc.RootElement.GetProperty("status").GetString());
        Assert.StartsWith("dg1.", stDoc.RootElement.GetProperty("decisionToken").GetString());
    }

    [Fact]
    public async Task Admin_Login_Requires_Csrf_Header_For_Mutations()
    {
        var loginRes = await _client.PostAsJsonAsync("/api/v1/admin/login", new { username = "secadmin", password = "StrongTestAdmin!2026" });
        Assert.Equal(HttpStatusCode.OK, loginRes.StatusCode);

        // Mutation without X-DomainGate-Csrf header MUST be rejected (403)
        var noCsrf = await _client.PostAsJsonAsync("/api/v1/admin/users", new { domain = "CORP", samAccountName = "bob", displayName = "Bob", isBreakGlass = false });
        Assert.Equal(HttpStatusCode.Forbidden, noCsrf.StatusCode);

        // With X-DomainGate-Csrf: 1 -> succeeds
        using var withCsrf = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/users")
        {
            Content = JsonContent.Create(new { domain = "CORP", samAccountName = "bob", displayName = "Bob", isBreakGlass = false })
        };
        withCsrf.Headers.Add("X-DomainGate-Csrf", "1");
        var okRes = await _client.SendAsync(withCsrf);
        Assert.Equal(HttpStatusCode.Created, okRes.StatusCode);
    }
}
