using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using DomainGate.Infrastructure.Crypto;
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
        try
        {
            RestoreOwnerAccessRecursive(_tempDir);
            Directory.Delete(_tempDir, recursive: true);
        }
        catch { }
    }

    private static void RestoreOwnerAccessRecursive(string path)
    {
        if (!Directory.Exists(path)) return;
        var me = WindowsIdentity.GetCurrent().User;
        if (me is not null)
        {
            try
            {
                var di = new DirectoryInfo(path);
                var sec = di.GetAccessControl(AccessControlSections.Access);
                sec.AddAccessRule(new FileSystemAccessRule(me, FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                di.SetAccessControl(sec);
            }
            catch { }
        }
        foreach (var sub in Directory.GetDirectories(path))
            RestoreOwnerAccessRecursive(sub);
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

    private sealed class RecordingCertificateInspector : ICertificateInspector
    {
        private readonly CertificateInspector _inner = new();
        public List<(string Thumbprint, string ServiceAccount)> PrivateKeyAclGrants { get; } = [];

        public TlsCertificateCandidate Inspect(X509Certificate2 cert, string? expectedFqdn = null) =>
            _inner.Inspect(cert, expectedFqdn);

        public IReadOnlyList<TlsCertificateCandidate> ListLocalMachineCertificates(string? expectedFqdn = null) =>
            _inner.ListLocalMachineCertificates(expectedFqdn);

        public TlsCertificateCandidate CreateLabSelfSignedCertificate(string dnsFqdn, StoreLocation storeLocation = StoreLocation.LocalMachine, bool installToTrustedRoot = true) =>
            _inner.CreateLabSelfSignedCertificate(dnsFqdn, storeLocation, installToTrustedRoot);

        public PrivateKeyAclResult GrantPrivateKeyReadAccess(string thumbprint, string serviceAccount, StoreLocation storeLocation = StoreLocation.LocalMachine)
        {
            PrivateKeyAclGrants.Add((thumbprint, serviceAccount));
            return new PrivateKeyAclResult(true, "Recorded grant");
        }
    }

    [Fact]
    public void CertificateInspector_Enforces_KeyStrength_Validity_ServerAuthEku_And_SanMatch()
    {
        var inspector = new CertificateInspector();
        var now = DateTimeOffset.UtcNow;

        // 1. Valid ECDSA P-256 + SHA-256 + ServerAuth EKU + matching SAN
        using (var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        {
            var req = new CertificateRequest("CN=mfa.corp.local", ec, HashAlgorithmName.SHA256);
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName("mfa.corp.local");
            req.CertificateExtensions.Add(san.Build());
            using var cert = req.CreateSelfSigned(now.AddHours(-1), now.AddDays(90));

            var audit = inspector.Inspect(cert, "mfa.corp.local");
            Assert.True(audit.IsUsableForLab);
            Assert.True(audit.HasServerAuthEku);
            Assert.True(audit.MatchesExpectedFqdn);
            Assert.False(audit.IsExpired);
            Assert.False(audit.HasWeakKey);
            Assert.False(audit.HasWeakSignature);
            Assert.True(audit.IsSelfSigned);
            Assert.Contains("mfa.corp.local", audit.DnsSans);
        }

        // 2. Client-Auth-only EKU MUST be rejected
        using (var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        {
            var req = new CertificateRequest("CN=mfa.corp.local", ec, HashAlgorithmName.SHA256);
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.2") }, false)); // Client Auth ONLY
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName("mfa.corp.local");
            req.CertificateExtensions.Add(san.Build());
            using var clientOnlyCert = req.CreateSelfSigned(now.AddHours(-1), now.AddDays(90));

            var audit = inspector.Inspect(clientOnlyCert, "mfa.corp.local");
            Assert.False(audit.HasServerAuthEku);
            Assert.False(audit.IsUsableForLab);
        }

        // 3. SAN mismatch or missing SAN MUST fail MatchesExpectedFqdn and IsUsableForLab
        using (var rsa = RSA.Create(2048))
        {
            var req = new CertificateRequest("CN=mfa.corp.local", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName("other.corp.local");
            req.CertificateExtensions.Add(san.Build());
            using var wrongSan = req.CreateSelfSigned(now.AddHours(-1), now.AddDays(90));

            var audit = inspector.Inspect(wrongSan, "mfa.corp.local");
            Assert.False(audit.MatchesExpectedFqdn);
            Assert.False(audit.IsUsableForLab);
        }

        // 4. Expired certificate MUST be flagged IsExpired and NOT usable
        using (var rsa = RSA.Create(2048))
        {
            var req = new CertificateRequest("CN=old.corp.local", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var expired = req.CreateSelfSigned(now.AddDays(-60), now.AddDays(-1));
            var audit = inspector.Inspect(expired, "old.corp.local");
            Assert.True(audit.IsExpired);
            Assert.False(audit.IsUsableForLab);
        }

        // 5. Weak RSA 1024-bit key MUST fail HasWeakKey
        using (var weakRsa = RSA.Create(1024))
        {
            var req = new CertificateRequest("CN=weak.corp.local", weakRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var weakCert = req.CreateSelfSigned(now.AddHours(-1), now.AddDays(30));
            var audit = inspector.Inspect(weakCert, "weak.corp.local");
            Assert.True(audit.HasWeakKey);
            Assert.False(audit.IsUsableForLab);
        }

        // 6. Future not-yet-valid cert MUST fail IsNotYetValid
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
    public async Task WriteServerConfigStep_Pins_Exact_Thumbprint_Clears_DevHttpUrls_And_Grants_PrivateKey_Acl()
    {
        var certInspector = new RecordingCertificateInspector();
        var step = new WriteServerConfigStep(certInspector);
        const string thumb = "ABCDEF0123456789ABCDEF0123456789ABCDEF01";
        var opts = new WizardInstallOptions
        {
            InstallDirectory = _tempDir,
            ListenFqdn = "mfa.corp.local",
            Port = 8443,
            TlsCertThumbprint = thumb,
            ServiceAccount = @"NT SERVICE\DomainGateAuthServer",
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

        // Must have attempted private-key Read ACL grant for the selected thumbprint & service account
        var grant = Assert.Single(certInspector.PrivateKeyAclGrants);
        Assert.Equal(thumb, grant.Thumbprint);
        Assert.Equal(@"NT SERVICE\DomainGateAuthServer", grant.ServiceAccount);

        string cfgPath = Path.Combine(_tempDir, "appsettings.Production.json");
        Assert.True(File.Exists(cfgPath));
        using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(cfgPath));

        // Dev HTTP Urls must be explicitly cleared; Kestrel Subject substring matching must NOT be present
        Assert.Equal(string.Empty, doc.RootElement.GetProperty("Urls").GetString());
        Assert.False(doc.RootElement.TryGetProperty("Kestrel", out _));

        // Exact thumbprint pinned under DomainGate:Tls with AllowInvalid=false
        var tls = doc.RootElement.GetProperty("DomainGate").GetProperty("Tls");
        Assert.Equal(thumb, tls.GetProperty("CertificateThumbprint").GetString());
        Assert.Equal(8443, tls.GetProperty("ListenPort").GetInt32());
        Assert.Equal("My", tls.GetProperty("StoreName").GetString());
        Assert.Equal("LocalMachine", tls.GetProperty("StoreLocation").GetString());
        Assert.False(tls.GetProperty("AllowInvalid").GetBoolean());

        Assert.Equal("Ldaps", doc.RootElement.GetProperty("ActiveDirectory").GetProperty("Mode").GetString());
        Assert.Equal(636, doc.RootElement.GetProperty("ActiveDirectory").GetProperty("Port").GetInt32());
        Assert.Equal("CORP", doc.RootElement.GetProperty("ActiveDirectory").GetProperty("DefaultDomain").GetString());
    }

    [Fact]
    public async Task CopyServerBinariesStep_Hardens_Both_InstallRoot_And_Data_Acls_With_Zero_Users_Access()
    {
        string srcServer = Path.Combine(_tempDir, "src-server");
        string srcGpo = Path.Combine(_tempDir, "src-gpo");
        string srcEnUs = Path.Combine(srcGpo, "en-US");
        string msiSrc = Path.Combine(_tempDir, "DomainGateEndpoint-1.3.1-x64.msi");
        Directory.CreateDirectory(srcServer);
        Directory.CreateDirectory(srcEnUs);
        await File.WriteAllTextAsync(Path.Combine(srcServer, "DomainGate.Server.dll"), "binary-stub");
        await File.WriteAllTextAsync(Path.Combine(srcGpo, "DomainGate.admx"), "<policyDefinitions/>");
        await File.WriteAllTextAsync(Path.Combine(srcEnUs, "DomainGate.adml"), "<policyDefinitionResources/>");
        await File.WriteAllTextAsync(msiSrc, "msi-stub");

        string targetInstall = Path.Combine(_tempDir, "installed-server");
        string targetSysvol = Path.Combine(_tempDir, "mock-sysvol", "PolicyDefinitions");
        string targetShare = Path.Combine(_tempDir, "mock-share");
        string haKey = SetupOrchestrator.GenerateHaMasterKeyBase64();

        var opts = new WizardInstallOptions
        {
            ServerSourceDirectory = srcServer,
            InstallDirectory = targetInstall,
            ServiceAccount = @"NT SERVICE\DomainGateAuthServer",
            HaMasterKeyBase64 = haKey,
            AdmxSourceDirectory = srcGpo,
            SysvolPolicyDefinitionsPath = targetSysvol,
            DeploySysvolAdmx = true,
            StageEndpointMsi = true,
            MsiSourcePath = msiSrc,
            MsiStagingDirectory = targetShare
        };

        var copyRes = await new CopyServerBinariesAndHardenAclStep().ExecuteAsync(opts);
        Assert.True(copyRes.Succeeded, copyRes.Message);

        var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var authUsersSid = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var expectedSvcSid = ServiceAccountSidResolver.ComputeVirtualServiceSid("DomainGateAuthServer");
        Assert.Equal("S-1-5-80-952458812-4078051909-4053274074-142363699-2383845166", expectedSvcSid.Value);

        // 1. Inspect REAL NTFS ACL on InstallDirectory root: inheritance stripped, zero Users/AuthUsers, Service = ReadAndExecute ONLY
        var rootAcl = new DirectoryInfo(targetInstall).GetAccessControl(AccessControlSections.Access);
        Assert.True(rootAcl.AreAccessRulesProtected);
        var rootRules = rootAcl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
        Assert.DoesNotContain(rootRules, r => r.IdentityReference.Equals(usersSid) || r.IdentityReference.Equals(authUsersSid));
        Assert.Contains(rootRules, r => r.IdentityReference.Equals(systemSid) && r.FileSystemRights.HasFlag(FileSystemRights.FullControl));
        Assert.Contains(rootRules, r => r.IdentityReference.Equals(adminsSid) && r.FileSystemRights.HasFlag(FileSystemRights.FullControl));
        var rootSvcRule = Assert.Single(rootRules, r => r.IdentityReference.Equals(expectedSvcSid));
        Assert.True(rootSvcRule.FileSystemRights.HasFlag(FileSystemRights.ReadAndExecute));
        Assert.False(rootSvcRule.FileSystemRights.HasFlag(FileSystemRights.Write));
        Assert.False(rootSvcRule.FileSystemRights.HasFlag(FileSystemRights.Modify));

        // 2. Inspect REAL NTFS ACL on data\: inheritance stripped, zero Users/AuthUsers, Service = Modify
        string dataDir = Path.Combine(targetInstall, "data");
        var dataAcl = new DirectoryInfo(dataDir).GetAccessControl(AccessControlSections.Access);
        Assert.True(dataAcl.AreAccessRulesProtected);
        var dataRules = dataAcl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
        Assert.DoesNotContain(dataRules, r => r.IdentityReference.Equals(usersSid) || r.IdentityReference.Equals(authUsersSid));
        var dataSvcRule = Assert.Single(dataRules, r => r.IdentityReference.Equals(expectedSvcSid));
        Assert.True(dataSvcRule.FileSystemRights.HasFlag(FileSystemRights.Modify));

        // 3. Verify SYSVOL ADMX + MSI staging still work cleanly
        var admxRes = await new DeploySysvolAdmxStep().ExecuteAsync(opts);
        Assert.True(admxRes.Succeeded);
        Assert.True(File.Exists(Path.Combine(targetSysvol, "DomainGate.admx")));
        Assert.True(File.Exists(Path.Combine(targetSysvol, "en-US", "DomainGate.adml")));

        var msiRes = await new StageEndpointMsiStep().ExecuteAsync(opts);
        Assert.True(msiRes.Succeeded);
        Assert.True(File.Exists(Path.Combine(targetShare, "DomainGateEndpoint-1.3.1-x64.msi")));
    }

    [Fact]
    public void DpapiMasterKeySealer_Roundtrips_Identically_With_Server_MasterKeyProvider_And_Never_Stores_Plaintext()
    {
        string nodeAData = Path.Combine(_tempDir, "ha-node-a", "data");
        string nodeBData = Path.Combine(_tempDir, "ha-node-b", "data");
        string haKeyB64 = SetupOrchestrator.GenerateHaMasterKeyBase64();
        byte[] rawKeyBytes = Convert.FromBase64String(haKeyB64);

        string sealedFile = DpapiMasterKeySealer.SealToDataDirectory(nodeAData, haKeyB64);
        Assert.True(File.Exists(sealedFile));

        // On-disk DPAPI blob must NOT contain plaintext Base64 or raw 32-byte key material
        byte[] diskBytes = File.ReadAllBytes(sealedFile);
        Assert.DoesNotContain(haKeyB64, Encoding.UTF8.GetString(diskBytes));
        Assert.False(diskBytes.AsSpan().IndexOf(rawKeyBytes) >= 0);

        // Real MasterKeyProvider reading data\master.key.dpapi (with NO env var!) MUST derive identical HKDF subkeys as peer node
        var fromDpapi = MasterKeyProvider.LoadOrProvisionKeys(nodeAData, envMasterKeyB64: null);
        var fromDirect = MasterKeyProvider.LoadOrProvisionKeys(nodeBData, envMasterKeyB64: haKeyB64);

        Assert.Equal(fromDirect.VaultKey, fromDpapi.VaultKey);
        Assert.Equal(fromDirect.TokenSigningKey, fromDpapi.TokenSigningKey);
    }

    [Fact]
    public async Task Firewall_Gpo_And_AdGroups_Steps_Use_Safe_Arguments_And_DryRun_Leaves_Zero_SideEffects()
    {
        var runner = new FakeProcessRunner();
        var orch = SetupOrchestrator.CreateDefault(new RecordingCertificateInspector(), runner);

        string dryTarget = Path.Combine(_tempDir, "should-not-exist");
        var opts = new WizardInstallOptions
        {
            InstallDirectory = dryTarget,
            ServerSourceDirectory = _tempDir,
            ListenFqdn = "dc01.corp.local",
            Port = 8443,
            CreateLabSelfSignedCert = true,
            HaMasterKeyBase64 = SetupOrchestrator.GenerateHaMasterKeyBase64(),
            ServiceAccount = @"CORP\gmsa-domaingate$",
            ProvisionGmsa = true,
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
        Assert.False(Directory.Exists(dryTarget)); // Dry-run MUST NOT touch disk
        Assert.Empty(runner.Invocations);          // Dry-run MUST NOT spawn external processes

        // Verify live Firewall step strictly passes profile=domain via ArgumentList
        opts.DryRun = false;
        var fwRes = await new ConfigureFirewallStep(runner).ExecuteAsync(opts);
        Assert.True(fwRes.Succeeded);
        Assert.Contains(runner.Invocations, inv =>
            inv.FileName == "netsh.exe" &&
            inv.Args.Contains("profile=domain") &&
            inv.Args.Contains("localport=8443"));

        // Verify injection payloads in GPO / AD Group / gMSA names are rejected before spawning powershell.exe
        var badOpts = new WizardInstallOptions
        {
            ListenFqdn = "dc01.corp.local",
            GpoName = "Bad; Remove-Item C:\\",
            ServiceAccount = @"CORP\bad;whoami$",
            ProvisionGmsa = true,
            CreateDomainGpo = true
        };
        Assert.False((await new CreateDomainGpoStep(runner).ExecuteAsync(badOpts)).Succeeded);
        Assert.False((await new ProvisionGmsaStep(runner).ExecuteAsync(badOpts)).Succeeded);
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
    public async Task InstallWindowsServiceStep_Passes_Separate_BinPath_Obj_Password_And_UnrestrictedSidType()
    {
        string exePath = Path.Combine(_tempDir, "DomainGate.Server.exe");
        await File.WriteAllTextAsync(exePath, "stub");

        var runner = new FakeProcessRunner();
        var step = new InstallWindowsServiceStep(runner);
        string svcName = "DomainGateTestSvc_" + Guid.NewGuid().ToString("N")[..6];
        var opts = new WizardInstallOptions
        {
            InstallDirectory = _tempDir,
            ServiceName = svcName,
            ServiceAccount = @"CORP\gmsa-domaingate$",
            InstallWindowsService = true,
            DryRun = false
        };

        var res = await step.ExecuteAsync(opts);
        Assert.True(res.Succeeded);

        var createCall = Assert.Single(runner.Invocations, i => i.FileName == "sc.exe" && i.Args.FirstOrDefault() == "create");
        var createList = createCall.Args.ToList();
        Assert.Equal(exePath, createList[createList.IndexOf("binPath=") + 1]);
        Assert.Equal(@"CORP\gmsa-domaingate$", createList[createList.IndexOf("obj=") + 1]);
        Assert.Equal(string.Empty, createList[createList.IndexOf("password=") + 1]);

        // Must configure unrestricted service SID for NT SERVICE\<name> isolation
        Assert.Contains(runner.Invocations, i =>
            i.FileName == "sc.exe" &&
            i.Args.SequenceEqual(["sidtype", svcName, "unrestricted"]));

        // Verify BuildServiceAccountArguments covers virtual account, gMSA, and LocalSystem cleanly
        var warnings = new List<string>();
        Assert.Equal(["obj=", @"NT SERVICE\DomainGateAuthServer", "password=", ""],
            InstallWindowsServiceStep.BuildServiceAccountArguments(@"NT SERVICE\DomainGateAuthServer", warnings));
        Assert.Equal(["obj=", "LocalSystem"],
            InstallWindowsServiceStep.BuildServiceAccountArguments("LocalSystem", warnings));
    }
}
