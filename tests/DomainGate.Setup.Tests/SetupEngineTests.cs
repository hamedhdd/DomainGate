using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text.Json;
using DomainGate.Setup.Core;
using DomainGate.Setup.Core.Interfaces;
using DomainGate.Setup.Core.Models;
using DomainGate.Setup.Core.Services;
using DomainGate.Setup.Core.Steps;
using Xunit;

namespace DomainGate.Setup.Tests;

public sealed class SetupEngineTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "DomainGateSetupTests_" + Guid.NewGuid().ToString("N")[..8]);

    public SetupEngineTests() => Directory.CreateDirectory(_tempDir);

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    private sealed class FakeProcessRunner : IProcessRunner
    {
        public List<(string FileName, IReadOnlyList<string> Args)> Invocations { get; } = [];
        public Task<ProcessRunResult> RunAsync(string fileName, IReadOnlyList<string> arguments, CancellationToken ct = default)
        {
            Invocations.Add((fileName, arguments));
            return Task.FromResult(new ProcessRunResult(0, "OK", string.Empty));
        }
    }

    [Fact]
    public void CertificateInspector_Accepts_Strong_EcdsaP256_Sha256_And_Flags_Weak_Or_Expired_Certs()
    {
        var inspector = new CertificateInspector();
        var now = DateTimeOffset.UtcNow;

        // 1. Valid ECDSA P-256 + SHA-256 + matching SAN (still flagged self-signed for prod awareness, usable for lab)
        using (var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        {
            var req = new CertificateRequest("CN=mfa.corp.local", ec, HashAlgorithmName.SHA256);
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName("mfa.corp.local");
            req.CertificateExtensions.Add(san.Build());
            using var cert = req.CreateSelfSigned(now.AddHours(-1), now.AddDays(90));

            var audit = inspector.Inspect(cert, "mfa.corp.local");
            Assert.True(audit.IsUsableForLab);
            Assert.False(audit.IsExpired);
            Assert.False(audit.HasWeakKey);
            Assert.False(audit.HasWeakSignature);
            Assert.True(audit.IsSelfSigned);
            Assert.Contains("mfa.corp.local", audit.DnsSans);
        }

        // 2. Expired certificate MUST be flagged IsExpired and NOT usable
        using (var rsa = RSA.Create(2048))
        {
            var req = new CertificateRequest("CN=old.corp.local", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var expired = req.CreateSelfSigned(now.AddDays(-60), now.AddDays(-1));
            var audit = inspector.Inspect(expired, "old.corp.local");
            Assert.True(audit.IsExpired);
            Assert.False(audit.IsUsableForLab);
        }

        // 3. Weak RSA 1024-bit key MUST fail HasWeakKey (and not-yet-valid future cert fails IsNotYetValid)
        using (var weakRsa = RSA.Create(1024))
        {
            var req = new CertificateRequest("CN=weak.corp.local", weakRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var weakCert = req.CreateSelfSigned(now.AddHours(-1), now.AddDays(30));
            var audit = inspector.Inspect(weakCert, "weak.corp.local");
            Assert.True(audit.HasWeakKey);
            Assert.False(audit.IsUsableForLab);
        }

        using (var futureRsa = RSA.Create(2048))
        {
            var req = new CertificateRequest("CN=future.corp.local", futureRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var futureCert = req.CreateSelfSigned(now.AddDays(5), now.AddDays(90));
            var audit = inspector.Inspect(futureCert, "future.corp.local");
            Assert.True(audit.IsNotYetValid);
            Assert.False(audit.IsUsableForLab);
        }
    }

    [Fact]
    public async Task WriteServerConfigStep_Writes_Hardened_Kestrel_Https_And_Ldaps_Json()
    {
        var step = new WriteServerConfigStep(new CertificateInspector());
        var opts = new WizardInstallOptions
        {
            InstallDirectory = _tempDir,
            ListenFqdn = "mfa.corp.local",
            Port = 8443,
            TlsCertThumbprint = "ABCDEF0123456789ABCDEF0123456789ABCDEF01",
            DatabaseProvider = "SqlServer",
            DatabaseConnectionString = "Server=sql01;Database=DomainGate;Encrypt=True;",
            AdMode = "Ldaps",
            DomainControllerFqdn = "dc01.corp.local",
            LdapsPort = 636,
            BaseDn = "DC=corp,DC=local",
            NetBiosDomain = "CORP",
            DnsDomainName = "corp.local",
            BootstrapAdminUser = "secadmin"
        };

        var res = await step.ExecuteAsync(opts);
        Assert.True(res.Succeeded);

        string cfgPath = Path.Combine(_tempDir, "appsettings.Production.json");
        Assert.True(File.Exists(cfgPath));
        using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(cfgPath));
        Assert.Equal("https://0.0.0.0:8443", doc.RootElement.GetProperty("Kestrel").GetProperty("Endpoints").GetProperty("Https").GetProperty("Url").GetString());
        Assert.False(doc.RootElement.GetProperty("Kestrel").GetProperty("Endpoints").GetProperty("Https").GetProperty("Certificate").GetProperty("AllowInvalid").GetBoolean());
        Assert.Equal("Ldaps", doc.RootElement.GetProperty("ActiveDirectory").GetProperty("Mode").GetString());
        Assert.Equal(636, doc.RootElement.GetProperty("ActiveDirectory").GetProperty("Port").GetInt32());
        Assert.Equal("CORP", doc.RootElement.GetProperty("ActiveDirectory").GetProperty("DefaultDomain").GetString());
    }

    [Fact]
    public async Task DeploySysvolAdmx_And_StageMsi_And_CopyServer_Harden_Artifacts_Cleanly()
    {
        // Setup mock source folders
        string srcServer = Path.Combine(_tempDir, "src-server");
        string srcGpo = Path.Combine(_tempDir, "src-gpo");
        string srcEnUs = Path.Combine(srcGpo, "en-US");
        string msiSrc = Path.Combine(_tempDir, "DomainGateEndpoint-1.3.0-x64.msi");
        Directory.CreateDirectory(srcServer);
        Directory.CreateDirectory(srcEnUs);
        await File.WriteAllTextAsync(Path.Combine(srcServer, "DomainGate.Server.dll"), "binary-stub");
        await File.WriteAllTextAsync(Path.Combine(srcGpo, "DomainGate.admx"), "<policyDefinitions/>");
        await File.WriteAllTextAsync(Path.Combine(srcEnUs, "DomainGate.adml"), "<policyDefinitionResources/>");
        await File.WriteAllTextAsync(msiSrc, "msi-stub");

        string targetInstall = Path.Combine(_tempDir, "installed-server");
        string targetSysvol = Path.Combine(_tempDir, "mock-sysvol", "PolicyDefinitions");
        string targetShare = Path.Combine(_tempDir, "mock-share");

        var opts = new WizardInstallOptions
        {
            ServerSourceDirectory = srcServer,
            InstallDirectory = targetInstall,
            ServiceAccount = "LocalSystem",
            AdmxSourceDirectory = srcGpo,
            SysvolPolicyDefinitionsPath = targetSysvol,
            DeploySysvolAdmx = true,
            StageEndpointMsi = true,
            MsiSourcePath = msiSrc,
            MsiStagingDirectory = targetShare
        };

        var copyRes = await new CopyServerBinariesAndHardenAclStep().ExecuteAsync(opts);
        Assert.True(copyRes.Succeeded);
        Assert.True(File.Exists(Path.Combine(targetInstall, "DomainGate.Server.dll")));
        string dataDir = Path.Combine(targetInstall, "data");
        Assert.True(Directory.Exists(dataDir));
        var acl = new DirectoryInfo(dataDir).GetAccessControl();
        Assert.True(acl.AreAccessRulesProtected); // Inheritance strictly disabled

        var admxRes = await new DeploySysvolAdmxStep().ExecuteAsync(opts);
        Assert.True(admxRes.Succeeded);
        Assert.True(File.Exists(Path.Combine(targetSysvol, "DomainGate.admx")));
        Assert.True(File.Exists(Path.Combine(targetSysvol, "en-US", "DomainGate.adml")));

        var msiRes = await new StageEndpointMsiStep().ExecuteAsync(opts);
        Assert.True(msiRes.Succeeded);
        Assert.True(File.Exists(Path.Combine(targetShare, "DomainGateEndpoint-1.3.0-x64.msi")));
    }

    [Fact]
    public async Task Firewall_Gpo_And_AdGroups_Steps_Use_Safe_Arguments_And_DryRun_Leaves_Zero_SideEffects()
    {
        var runner = new FakeProcessRunner();
        var orch = SetupOrchestrator.CreateDefault(new CertificateInspector(), runner);

        string dryTarget = Path.Combine(_tempDir, "should-not-exist");
        var opts = new WizardInstallOptions
        {
            InstallDirectory = dryTarget,
            ServerSourceDirectory = _tempDir,
            ListenFqdn = "dc01.corp.local",
            Port = 8443,
            CreateLabSelfSignedCert = true,
            AdMode = "Ldaps",
            DomainControllerFqdn = "dc01.corp.local",
            BaseDn = "DC=corp,DC=local",
            NetBiosDomain = "CORP",
            DnsDomainName = "corp.local",
            SysvolPolicyDefinitionsPath = Path.Combine(_tempDir, "sysvol-dry"),
            MsiStagingDirectory = Path.Combine(_tempDir, "msi-dry"),
            DryRun = true
        };

        var summary = await orch.ExecuteAsync(opts);
        Assert.True(summary.AllSucceeded);
        Assert.True(summary.WasDryRun);
        Assert.False(Directory.Exists(dryTarget)); // Dry-run MUST NOT touch disk!
        Assert.Empty(runner.Invocations);          // Dry-run MUST NOT spawn external processes!

        // Now verify live Firewall step strictly passes profile=domain via ArgumentList
        opts.DryRun = false;
        var fwRes = await new ConfigureFirewallStep(runner).ExecuteAsync(opts);
        Assert.True(fwRes.Succeeded);
        Assert.Contains(runner.Invocations, inv =>
            inv.FileName == "netsh.exe" &&
            inv.Args.Contains("profile=domain") &&
            inv.Args.Contains("localport=8443"));

        // Verify injection payloads in GPO / AD Group names are rejected before spawning powershell.exe
        var badOpts = new WizardInstallOptions { ListenFqdn = "dc01.corp.local", GpoName = "Bad; Remove-Item C:\\", CreateDomainGpo = true };
        var gpoReject = await new CreateDomainGpoStep(runner).ExecuteAsync(badOpts);
        Assert.False(gpoReject.Succeeded);
    }

    [Fact]
    public void GenerateHaMasterKeyBase64_Returns_32_Random_Bytes()
    {
        string k1 = SetupOrchestrator.GenerateHaMasterKeyBase64();
        string k2 = SetupOrchestrator.GenerateHaMasterKeyBase64();
        Assert.Equal(32, Convert.FromBase64String(k1).Length);
        Assert.NotEqual(k1, k2);
    }

    [Fact]
    public async Task InstallWindowsServiceStep_Passes_Separate_ScExe_KeyValue_Arguments()
    {
        string exePath = Path.Combine(_tempDir, "DomainGate.Server.exe");
        await File.WriteAllTextAsync(exePath, "stub");

        var runner = new FakeProcessRunner();
        var step = new InstallWindowsServiceStep(runner);
        var opts = new WizardInstallOptions
        {
            InstallDirectory = _tempDir,
            ServiceName = "DomainGateTestSvc_" + Guid.NewGuid().ToString("N")[..6],
            ServiceAccount = @"NT AUTHORITY\NetworkService",
            InstallWindowsService = true,
            DryRun = false
        };

        var res = await step.ExecuteAsync(opts);
        Assert.True(res.Succeeded);

        var createCall = Assert.Single(runner.Invocations, i => i.FileName == "sc.exe" && i.Args.FirstOrDefault() == "create");
        int binIdx = createCall.Args.ToList().IndexOf("binPath=");
        Assert.True(binIdx >= 0 && binIdx + 1 < createCall.Args.Count);
        Assert.Equal(exePath, createCall.Args[binIdx + 1]);

        int objIdx = createCall.Args.ToList().IndexOf("obj=");
        Assert.True(objIdx >= 0 && objIdx + 1 < createCall.Args.Count);
        Assert.Equal(@"NT AUTHORITY\NetworkService", createCall.Args[objIdx + 1]);
    }
}
