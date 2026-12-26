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

    public SetupEngineTests()
    {
        Directory.CreateDirectory(_tempDir);
        CopyServerBinariesAndHardenAclStep.AllowNonElevatedTestFallback = true;
    }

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

    private sealed class FakeProcessRunner(Action<string, IReadOnlyList<string>, CancellationToken>? onRun = null) : IProcessRunner
    {
        public List<(string FileName, IReadOnlyList<string> Args, bool WasCancelled)> Invocations { get; } = [];
        public Task<ProcessRunResult> RunAsync(string fileName, IReadOnlyList<string> arguments, CancellationToken ct = default)
        {
            onRun?.Invoke(fileName, arguments, ct);
            Invocations.Add((fileName, arguments, ct.IsCancellationRequested));
            return Task.FromResult(new ProcessRunResult(0, "OK", string.Empty));
        }
    }

    private sealed class FakeRegistryKeyStore(string? initialLegacyKey = null) : IServiceRegistryKeyStore
    {
        public string? CurrentLegacyKey { get; set; } = initialLegacyKey;
        public int RemoveCalls { get; private set; }

        public string? TryReadLegacyMasterKey(string serviceName) => CurrentLegacyKey;

        public bool RemoveLegacyMasterKey(string serviceName)
        {
            RemoveCalls++;
            if (CurrentLegacyKey is null) return false;
            CurrentLegacyKey = null;
            return true;
        }
    }

    private sealed class FakeServiceLifecycle(
        bool exists = false,
        bool running = false,
        Action? onStop = null,
        ServiceConfigSnapshot? snapshot = null,
        Func<int, CancellationToken, bool>? onStart = null) : IWindowsServiceLifecycle
    {
        public bool Exists { get; set; } = exists;
        public bool Running { get; set; } = running;
        public bool StartPending { get; set; }
        public int StopCalls { get; private set; }
        public int StartCalls { get; private set; }
        public List<bool> StartTokenCancelledStates { get; } = [];
        public List<bool> StopTokenCancelledStates { get; } = [];

        public bool ServiceExists(string serviceName) => Exists;
        public bool IsServiceRunning(string serviceName) => Running;
        public bool IsServiceStopped(string serviceName) => Exists && !Running && !StartPending;
        public ServiceConfigSnapshot? CaptureSnapshot(string serviceName) => snapshot;

        public Task<bool> StopAndWaitAsync(string serviceName, TimeSpan timeout, CancellationToken ct = default)
        {
            StopCalls++;
            StopTokenCancelledStates.Add(ct.IsCancellationRequested);
            ct.ThrowIfCancellationRequested();
            Running = false;
            onStop?.Invoke();
            return Task.FromResult(true);
        }

        public Task<bool> StartAndVerifyRunningAsync(string serviceName, TimeSpan timeout, CancellationToken ct = default)
        {
            StartCalls++;
            StartTokenCancelledStates.Add(ct.IsCancellationRequested);
            ct.ThrowIfCancellationRequested();
            bool ok = onStart is null || onStart(StartCalls, ct);
            Running = ok;
            return Task.FromResult(ok);
        }
    }

    private sealed class DelegateSetupStep(string id, string name, Func<WizardInstallOptions, CancellationToken, Task<InstallStepResult>> exec) : ISetupStep
    {
        public string StepId => id;
        public string StepName => name;
        public bool ShouldRun(WizardInstallOptions options) => true;
        public Task<InstallStepResult> ExecuteAsync(WizardInstallOptions options, CancellationToken ct = default) => exec(options, ct);
    }

    private sealed class FailingCertInspector : ICertificateInspector
    {
        private readonly CertificateInspector _inner = new();
        public TlsCertificateCandidate Inspect(X509Certificate2 cert, string? expectedFqdn = null) => _inner.Inspect(cert, expectedFqdn);
        public IReadOnlyList<TlsCertificateCandidate> ListLocalMachineCertificates(string? expectedFqdn = null) => _inner.ListLocalMachineCertificates(expectedFqdn);
        public TlsCertificateCandidate CreateLabSelfSignedCertificate(string dnsFqdn, StoreLocation storeLocation = StoreLocation.LocalMachine, bool installToTrustedRoot = true) =>
            throw new InvalidOperationException("Simulated certificate store write failure after service stop");
        public PrivateKeyAclResult GrantPrivateKeyReadAccess(string thumbprint, string serviceAccount, StoreLocation storeLocation = StoreLocation.LocalMachine) =>
            throw new InvalidOperationException("Simulated private-key ACL failure after service stop");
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
        var step = new InstallWindowsServiceStep(runner, serviceLifecycle: new FakeServiceLifecycle(exists: false));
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
        Assert.Equal(["obj=", @"NT SERVICE\DomainGateAuthServer"],
            InstallWindowsServiceStep.BuildServiceAccountArguments(@"NT SERVICE\DomainGateAuthServer", warnings));
        Assert.Equal(["obj=", @"CORP\gmsa-domaingate$", "password=", ""],
            InstallWindowsServiceStep.BuildServiceAccountArguments(@"CORP\gmsa-domaingate$", warnings));
        Assert.Equal(["obj=", "LocalSystem"],
            InstallWindowsServiceStep.BuildServiceAccountArguments("LocalSystem", warnings));
    }

    [Fact]
    public async Task LegacyV130_RegistryKey_Upgrade_Migrates_To_Dpapi_And_Preserves_Derived_Keys_Before_Scrub()
    {
        string exePath = Path.Combine(_tempDir, "DomainGate.Server.exe");
        await File.WriteAllTextAsync(exePath, "stub");
        string dataDir = Path.Combine(_tempDir, "data");
        Directory.CreateDirectory(dataDir);

        string originalHaKey = SetupOrchestrator.GenerateHaMasterKeyBase64();
        var regStore = new FakeRegistryKeyStore(originalHaKey);
        var runner = new FakeProcessRunner();
        var step = new InstallWindowsServiceStep(runner, regStore, new FakeServiceLifecycle(exists: false));

        // Simulate v1.3.0 -> v1.3.2 upgrade with blank HaMasterKeyBase64 (no master.key.dpapi yet!)
        var opts = new WizardInstallOptions
        {
            InstallDirectory = _tempDir,
            ServiceName = "DomainGateUpgrade_" + Guid.NewGuid().ToString("N")[..6],
            ServiceAccount = @"NT SERVICE\DomainGateAuthServer",
            InstallWindowsService = true,
            HaMasterKeyBase64 = string.Empty,
            ForceOverwriteMasterKey = false
        };

        var res = await step.ExecuteAsync(opts);
        Assert.True(res.Succeeded, res.Message);
        Assert.Null(regStore.CurrentLegacyKey);     // Plaintext key scrubbed ONLY after migration
        Assert.Equal(1, regStore.RemoveCalls);
        Assert.True(File.Exists(Path.Combine(dataDir, "master.key.dpapi")));

        // Verify restarted DomainGate.Server derives the EXACT same VaultKey & TokenSigningKey without any env var!
        string peerDir = Path.Combine(_tempDir, "peer-node");
        var migratedKeys = MasterKeyProvider.LoadOrProvisionKeys(dataDir, envMasterKeyB64: null);
        var originalKeys = MasterKeyProvider.LoadOrProvisionKeys(peerDir, envMasterKeyB64: originalHaKey);
        Assert.Equal(originalKeys.VaultKey, migratedKeys.VaultKey);
        Assert.Equal(originalKeys.TokenSigningKey, migratedKeys.TokenSigningKey);
    }

    [Fact]
    public async Task LegacyRegistryKey_Mismatch_With_Existing_Dpapi_Preserves_Both_And_Aborts_Before_Start()
    {
        string exePath = Path.Combine(_tempDir, "DomainGate.Server.exe");
        await File.WriteAllTextAsync(exePath, "stub");
        string dataDir = Path.Combine(_tempDir, "data");

        string fileKey = SetupOrchestrator.GenerateHaMasterKeyBase64();
        string differentRegKey = SetupOrchestrator.GenerateHaMasterKeyBase64();
        DpapiMasterKeySealer.SealToDataDirectory(dataDir, fileKey);

        var regStore = new FakeRegistryKeyStore(differentRegKey);
        var runner = new FakeProcessRunner();
        var step = new InstallWindowsServiceStep(runner, regStore, new FakeServiceLifecycle(exists: false));

        var opts = new WizardInstallOptions
        {
            InstallDirectory = _tempDir,
            ServiceName = "DomainGateConflict_" + Guid.NewGuid().ToString("N")[..6],
            ServiceAccount = @"NT SERVICE\DomainGateAuthServer",
            InstallWindowsService = true,
            ForceOverwriteMasterKey = false
        };

        var res = await step.ExecuteAsync(opts);
        Assert.False(res.Succeeded);
        Assert.Contains("mismatch", res.Message, StringComparison.OrdinalIgnoreCase);

        // Neither key may be destroyed, and service MUST NOT be started!
        Assert.Equal(differentRegKey, regStore.CurrentLegacyKey);
        Assert.Equal(0, regStore.RemoveCalls);
        Assert.DoesNotContain(runner.Invocations, i => i.FileName == "sc.exe" && i.Args.FirstOrDefault() == "start");

        byte[]? stillInFile = DpapiMasterKeySealer.TryUnprotectExistingKey(dataDir);
        Assert.Equal(Convert.FromBase64String(fileKey), stillInFile);
    }

    [Fact]
    public void SealOrVerify_Is_Idempotent_On_Same_Key_Refuses_Different_Key_And_Allows_Explicit_ForceOverwrite()
    {
        string dataDir = Path.Combine(_tempDir, "ha-guard", "data");
        string key1 = SetupOrchestrator.GenerateHaMasterKeyBase64();
        string key2 = SetupOrchestrator.GenerateHaMasterKeyBase64();

        // 1. Fresh seal succeeds
        var first = DpapiMasterKeySealer.SealOrVerify(dataDir, key1, forceOverwrite: false);
        Assert.True(first.Succeeded);
        Assert.Equal(MasterKeyActionStatus.Created, first.Status);

        // 2. Re-running with SAME key is idempotent
        var same = DpapiMasterKeySealer.SealOrVerify(dataDir, key1, forceOverwrite: false);
        Assert.True(same.Succeeded);
        Assert.Equal(MasterKeyActionStatus.MatchedExisting, same.Status);

        // 3. Re-running with DIFFERENT key refuses and preserves key1
        var conflict = DpapiMasterKeySealer.SealOrVerify(dataDir, key2, forceOverwrite: false);
        Assert.False(conflict.Succeeded);
        Assert.Equal(MasterKeyActionStatus.Conflict, conflict.Status);
        Assert.Equal(Convert.FromBase64String(key1), DpapiMasterKeySealer.TryUnprotectExistingKey(dataDir));

        // 4. Explicit ForceOverwriteMasterKey=true replaces with key2
        var forced = DpapiMasterKeySealer.SealOrVerify(dataDir, key2, forceOverwrite: true);
        Assert.True(forced.Succeeded);
        Assert.Equal(MasterKeyActionStatus.Overwritten, forced.Status);
        Assert.Equal(Convert.FromBase64String(key2), DpapiMasterKeySealer.TryUnprotectExistingKey(dataDir));
    }

    [Fact]
    public async Task CopyServerStep_Refuses_New_HaKey_When_Active_V130_Legacy_Registry_Key_Differs()
    {
        string srcServer = Path.Combine(_tempDir, "src-v130");
        string dstServer = Path.Combine(_tempDir, "dst-v130");
        Directory.CreateDirectory(srcServer);
        await File.WriteAllTextAsync(Path.Combine(srcServer, "DomainGate.Server.dll"), "stub");

        string legacyKey = SetupOrchestrator.GenerateHaMasterKeyBase64();
        string accidentalNewKey = SetupOrchestrator.GenerateHaMasterKeyBase64();
        var regStore = new FakeRegistryKeyStore(legacyKey);

        var opts = new WizardInstallOptions
        {
            ServerSourceDirectory = srcServer,
            InstallDirectory = dstServer,
            ServiceName = "DomainGateV130",
            ServiceAccount = @"NT SERVICE\DomainGateAuthServer",
            HaMasterKeyBase64 = accidentalNewKey,
            ForceOverwriteMasterKey = false
        };

        var res = await new CopyServerBinariesAndHardenAclStep(regStore).ExecuteAsync(opts);
        Assert.False(res.Succeeded);
        Assert.Contains("legacy v1.3.0", res.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(File.Exists(Path.Combine(dstServer, "data", "master.key.dpapi")));
        Assert.Equal(legacyKey, regStore.CurrentLegacyKey);
    }

    [Fact]
    public async Task LiveFileLockUpgrade_Stops_Service_Before_Copy_Migrates_V130_Key_And_Restarts_Cleanly()
    {
        string srcNew = Path.Combine(_tempDir, "new-v133-pkg");
        string liveInstall = Path.Combine(_tempDir, "live-v130-node");
        Directory.CreateDirectory(srcNew);
        Directory.CreateDirectory(liveInstall);

        await File.WriteAllTextAsync(Path.Combine(liveInstall, "DomainGate.Server.exe"), "OLD_V130_EXE");
        await File.WriteAllTextAsync(Path.Combine(liveInstall, "DomainGate.Core.dll"), "OLD_V130_DLL");
        await File.WriteAllTextAsync(Path.Combine(srcNew, "DomainGate.Server.exe"), "NEW_V133_EXE");
        await File.WriteAllTextAsync(Path.Combine(srcNew, "DomainGate.Core.dll"), "NEW_V133_DLL");

        string liveExePath = Path.Combine(liveInstall, "DomainGate.Server.exe");

        // Hold a REAL Windows file lock (FileShare.Read denies write/overwrite just like a running .NET executable!)
        FileStream? runningExeLock = new(liveExePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            // Prove the OS actually blocks overwriting while the lock is held
            Assert.Throws<IOException>(() => File.Copy(Path.Combine(srcNew, "DomainGate.Server.exe"), liveExePath, overwrite: true));

            string legacyV130Key = SetupOrchestrator.GenerateHaMasterKeyBase64();
            var regStore = new FakeRegistryKeyStore(legacyV130Key);
            var runner = new FakeProcessRunner();
            var lifecycle = new FakeServiceLifecycle(exists: true, running: true, onStop: () =>
            {
                runningExeLock?.Dispose();
                runningExeLock = null;
            });

            var orch = SetupOrchestrator.CreateDefault(new RecordingCertificateInspector(), runner, regStore, lifecycle);
            var opts = new WizardInstallOptions
            {
                InstallDirectory = liveInstall,
                ServerSourceDirectory = srcNew,
                ListenFqdn = "dc01.corp.local",
                Port = 8443,
                TlsCertThumbprint = "ABCDEF0123456789ABCDEF0123456789ABCDEF01",
                ServiceName = "DomainGateLiveUpgrade_" + Guid.NewGuid().ToString("N")[..6],
                ServiceAccount = @"NT SERVICE\DomainGateAuthServer",
                InstallWindowsService = true,
                ConfigureFirewall = false,
                DeploySysvolAdmx = false,
                CreateDomainGpo = false,
                CreateAdSecurityGroups = false,
                StageEndpointMsi = false,
                RunPostInstallHealthCheck = false
            };

            var summary = await orch.ExecuteAsync(opts);
            Assert.True(summary.AllSucceeded, string.Join(" | ", summary.StepResults.Where(s => !s.Succeeded).Select(s => $"{s.StepId}: {s.Message}")));

            // Stop MUST have run strictly BEFORE copy
            var executedIds = summary.StepResults.Where(s => !s.Skipped).Select(s => s.StepId).ToList();
            Assert.True(executedIds.IndexOf("preflight-upgrade") < executedIds.IndexOf("stop-service"));
            Assert.True(executedIds.IndexOf("stop-service") < executedIds.IndexOf("copy-server"));
            Assert.True(executedIds.IndexOf("copy-server") < executedIds.IndexOf("windows-service"));
            Assert.Equal(1, lifecycle.StopCalls);

            // Restore owner access briefly (non-elevated test runner) so we can read back upgraded binaries + migrated key
            RestoreOwnerAccessRecursive(liveInstall);
            Assert.Equal("NEW_V133_EXE", await File.ReadAllTextAsync(liveExePath));
            Assert.Equal("NEW_V133_DLL", await File.ReadAllTextAsync(Path.Combine(liveInstall, "DomainGate.Core.dll")));

            // Legacy v1.3.0 Registry key was migrated cleanly into master.key.dpapi and scrubbed
            Assert.Null(regStore.CurrentLegacyKey);
            var migrated = MasterKeyProvider.LoadOrProvisionKeys(Path.Combine(liveInstall, "data"), envMasterKeyB64: null);
            var expected = MasterKeyProvider.LoadOrProvisionKeys(Path.Combine(_tempDir, "peer"), envMasterKeyB64: legacyV130Key);
            Assert.Equal(expected.VaultKey, migrated.VaultKey);
            Assert.Equal(expected.TokenSigningKey, migrated.TokenSigningKey);

            // sc.exe config and StartAndVerifyRunningAsync were executed
            Assert.Contains(runner.Invocations, i => i.FileName == "sc.exe" && i.Args.FirstOrDefault() == "config");
            Assert.Equal(1, lifecycle.StartCalls);
        }
        finally
        {
            runningExeLock?.Dispose();
        }
    }

    [Fact]
    public async Task Preflight_Aborts_On_MasterKey_Conflict_Without_Stopping_Running_Service()
    {
        string srcNew = Path.Combine(_tempDir, "src-conflict");
        string liveInstall = Path.Combine(_tempDir, "live-conflict");
        string dataDir = Path.Combine(liveInstall, "data");
        Directory.CreateDirectory(srcNew);
        Directory.CreateDirectory(liveInstall);
        await File.WriteAllTextAsync(Path.Combine(srcNew, "DomainGate.Server.exe"), "NEW_EXE");

        string fileKey = SetupOrchestrator.GenerateHaMasterKeyBase64();
        string regKey = SetupOrchestrator.GenerateHaMasterKeyBase64();
        DpapiMasterKeySealer.SealToDataDirectory(dataDir, fileKey);

        var regStore = new FakeRegistryKeyStore(regKey); // File != Registry mismatch!
        var runner = new FakeProcessRunner();
        var lifecycle = new FakeServiceLifecycle(exists: true, running: true);

        var orch = SetupOrchestrator.CreateDefault(new RecordingCertificateInspector(), runner, regStore, lifecycle);
        var opts = new WizardInstallOptions
        {
            InstallDirectory = liveInstall,
            ServerSourceDirectory = srcNew,
            ListenFqdn = "dc01.corp.local",
            Port = 8443,
            TlsCertThumbprint = "ABCDEF0123456789ABCDEF0123456789ABCDEF01",
            ServiceName = "DomainGateNoOutage",
            InstallWindowsService = true,
            ConfigureFirewall = false,
            DeploySysvolAdmx = false,
            CreateDomainGpo = false,
            CreateAdSecurityGroups = false,
            StageEndpointMsi = false,
            RunPostInstallHealthCheck = false
        };

        var summary = await orch.ExecuteAsync(opts);
        Assert.False(summary.AllSucceeded);
        Assert.Equal("preflight-upgrade", summary.StepResults.Single().StepId);

        // CRITICAL: Running service was NEVER stopped — zero MFA outage!
        Assert.Equal(0, lifecycle.StopCalls);
        Assert.True(lifecycle.Running);
        Assert.Empty(runner.Invocations);
        Assert.Equal(regKey, regStore.CurrentLegacyKey);
    }

    [Fact]
    public async Task Failure_After_Stop_Restores_Original_Binaries_Config_And_Restarts_Old_Service()
    {
        string srcNew = Path.Combine(_tempDir, "src-rollback");
        string liveInstall = Path.Combine(_tempDir, "live-rollback");
        Directory.CreateDirectory(srcNew);
        Directory.CreateDirectory(liveInstall);

        await File.WriteAllTextAsync(Path.Combine(liveInstall, "DomainGate.Server.exe"), "OLD_V131_EXE");
        await File.WriteAllTextAsync(Path.Combine(liveInstall, "DomainGate.Core.dll"), "OLD_V131_DLL");
        await File.WriteAllTextAsync(Path.Combine(liveInstall, "appsettings.Production.json"), "{\"old\":true}");

        await File.WriteAllTextAsync(Path.Combine(srcNew, "DomainGate.Server.exe"), "NEW_V133_EXE");
        await File.WriteAllTextAsync(Path.Combine(srcNew, "DomainGate.Core.dll"), "NEW_V133_DLL");
        await File.WriteAllTextAsync(Path.Combine(srcNew, "NewV133Only.dll"), "STRAY_NEW_DLL");

        var runner = new FakeProcessRunner();
        var lifecycle = new FakeServiceLifecycle(exists: true, running: true);

        // FailingCertInspector fails inside WriteServerConfigStep AFTER StopExistingServiceStep and CopyServerBinariesAndHardenAclStep!
        var orch = SetupOrchestrator.CreateDefault(new FailingCertInspector(), runner, new FakeRegistryKeyStore(), lifecycle);
        var opts = new WizardInstallOptions
        {
            InstallDirectory = liveInstall,
            ServerSourceDirectory = srcNew,
            ListenFqdn = "dc01.corp.local",
            Port = 8443,
            TlsCertThumbprint = "ABCDEF0123456789ABCDEF0123456789ABCDEF01",
            ServiceName = "DomainGateRollbackSvc",
            ServiceAccount = @"NT SERVICE\DomainGateAuthServer",
            InstallWindowsService = true,
            ConfigureFirewall = false,
            DeploySysvolAdmx = false,
            CreateDomainGpo = false,
            CreateAdSecurityGroups = false,
            StageEndpointMsi = false,
            RunPostInstallHealthCheck = false
        };

        var summary = await orch.ExecuteAsync(opts);
        Assert.False(summary.AllSucceeded);
        Assert.True(lifecycle.StopCalls >= 1);

        // Rollback step MUST have executed and restarted the previously running service
        var rollbackStep = Assert.Single(summary.StepResults, s => s.StepId == "upgrade-rollback");
        Assert.True(rollbackStep.Succeeded);
        Assert.Equal(1, lifecycle.StartCalls);
        Assert.True(lifecycle.Running);

        // Restore owner read access in non-elevated test runner and verify ZERO mixed assemblies remain!
        RestoreOwnerAccessRecursive(liveInstall);
        Assert.Equal("OLD_V131_EXE", await File.ReadAllTextAsync(Path.Combine(liveInstall, "DomainGate.Server.exe")));
        Assert.Equal("OLD_V131_DLL", await File.ReadAllTextAsync(Path.Combine(liveInstall, "DomainGate.Core.dll")));
        Assert.Equal("{\"old\":true}", await File.ReadAllTextAsync(Path.Combine(liveInstall, "appsettings.Production.json")));
        Assert.False(File.Exists(Path.Combine(liveInstall, "NewV133Only.dll")));
    }

    [Fact]
    public void PowerShellErrorFormatter_Strips_CliXml_Progress_And_Wrapped_Footer_Lines()
    {
        const string sampleCliXml =
            "#< CLIXML\r\n" +
            "<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\">" +
            "<Obj S=\"progress\" RefId=\"0\"><MS><PR N=\"Record\"><AV>Loading Active Directory module</AV></PR></MS></Obj>" +
            "<S S=\"Error\">New-ADServiceAccount : Key does not exist_x000D__x000A_</S>" +
            "<S S=\"Error\">At line:1 char:263_x000D__x000A_</S>" +
            "<S S=\"Error\">+ ... ot $acct) { New-ADServiceAccount ..._x000D__x000A_</S>" +
            "<S S=\"Error\">    + CategoryInfo : NotSpecified, ADExcep_x000D__x000A_</S>" +
            "<S S=\"Error\">   tion_x000D__x000A_</S>" +
            "<S S=\"Error\">    + FullyQualifiedErrorId : ActiveDirectoryServer:-2146893811,NewADSer_x000D__x000A_</S>" +
            "<S S=\"Error\">   viceAccount_x000D__x000A_</S>" +
            "</Objs>";

        string cleaned = PowerShellErrorFormatter.CleanStderr(sampleCliXml);
        Assert.Equal("New-ADServiceAccount : Key does not exist", cleaned);
    }

    [Fact]
    public async Task ProvisionGmsaStep_Uses_ForestWide_DcCount_And_Requires_Explicit_OptIn_For_KdsRootKey()
    {
        var runner = new FakeProcessRunner();
        var step = new ProvisionGmsaStep(runner);

        // 1. Default AllowLabKdsRootKeyInit=false MUST NOT auto-create a forest-wide KDS root key
        var defaultOpts = new WizardInstallOptions
        {
            ListenFqdn = "dc01.abr.test",
            ServiceAccount = @"ABR\gmsa-domaingate$",
            ProvisionGmsa = true,
            AllowLabKdsRootKeyInit = false,
            DryRun = false
        };
        Assert.True((await step.ExecuteAsync(defaultOpts)).Succeeded);
        var defaultPs = runner.Invocations.Single(i => i.FileName == "powershell.exe");
        string defaultScript = Encoding.Unicode.GetString(Convert.FromBase64String(defaultPs.Args[defaultPs.Args.ToList().IndexOf("-EncodedCommand") + 1]));
        Assert.Contains("$allowLabKdsInit = $false", defaultScript);
        Assert.Contains("Get-ADForest", defaultScript);
        Assert.Contains("foreach ($dom in @($forest.Domains))", defaultScript);
        Assert.Contains("$allowLabKdsInit -and $forestDcCount -le 1", defaultScript);

        // 2. Explicit opt-in AllowLabKdsRootKeyInit=true enables single-DC-forest backdated KDS init
        runner.Invocations.Clear();
        defaultOpts.AllowLabKdsRootKeyInit = true;
        Assert.True((await step.ExecuteAsync(defaultOpts)).Succeeded);
        var optInPs = runner.Invocations.Single(i => i.FileName == "powershell.exe");
        string optInScript = Encoding.Unicode.GetString(Convert.FromBase64String(optInPs.Args[optInPs.Args.ToList().IndexOf("-EncodedCommand") + 1]));
        Assert.Contains("$allowLabKdsInit = $true", optInScript);
        Assert.Contains("Import-Module Kds", optInScript);
        Assert.Contains("$null -ne $_ -and ($_.EffectiveTime -is [DateTime])", optInScript);
        Assert.Contains("EffectiveTime.ToUniversalTime() -le $readyCutoffUtc", optInScript);
        Assert.Contains("Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-24))", optInScript);
        Assert.Contains("S-1-5-32-560", optInScript);
    }

    [Fact]
    public async Task Rollback_Triggers_On_StartupCrash_Or_HealthCheckFailure_And_Restores_Previous_ServiceAccount()
    {
        string srcNew = Path.Combine(_tempDir, "src-crash-rb");
        string liveInstall = Path.Combine(_tempDir, "live-crash-rb");
        Directory.CreateDirectory(srcNew);
        Directory.CreateDirectory(liveInstall);

        await File.WriteAllTextAsync(Path.Combine(liveInstall, "DomainGate.Server.exe"), "OLD_STABLE_EXE");
        await File.WriteAllTextAsync(Path.Combine(liveInstall, "appsettings.Production.json"),
            "{\"DomainGate\":{\"Tls\":{\"CertificateThumbprint\":\"1111111111111111111111111111111111111111\"}}}");
        await File.WriteAllTextAsync(Path.Combine(srcNew, "DomainGate.Server.exe"), "NEW_CRASHING_EXE");

        var runner = new FakeProcessRunner();
        var certInspector = new RecordingCertificateInspector();
        var prevSnap = new ServiceConfigSnapshot(
            "DomainGateCrashSvc",
            @"NT SERVICE\DomainGateAuthServer",
            Path.Combine(liveInstall, "DomainGate.Server.exe"),
            1,
            "delayed-auto");

        // First StartAndVerifyRunningAsync (new crashing binary) succeeds boot, then health-check fails -> rollback stops, restores, and restarts (2nd start succeeds)
        var lifecycle = new FakeServiceLifecycle(
            exists: true,
            running: true,
            snapshot: prevSnap,
            onStart: (_, _) => true);

        var failingHealth = new DelegateSetupStep("health-check", "Verify HTTPS health", (_, _) =>
            Task.FromResult(new InstallStepResult("health-check", "Verify HTTPS health", false, false, "Simulated new version startup crash / health check failure", [])));

        var orch = SetupOrchestrator.CreateDefault(certInspector, runner, new FakeRegistryKeyStore(), lifecycle, failingHealth);
        var opts = new WizardInstallOptions
        {
            InstallDirectory = liveInstall,
            ServerSourceDirectory = srcNew,
            ListenFqdn = "dc01.corp.local",
            Port = 8443,
            TlsCertThumbprint = "ABCDEF0123456789ABCDEF0123456789ABCDEF01",
            ServiceName = "DomainGateCrashSvc",
            // Service account changed during upgrade -> rollback MUST restore NT SERVICE\DomainGateAuthServer!
            ServiceAccount = @"CORP\gmsa-domaingate$",
            ProvisionGmsa = false,
            InstallWindowsService = true,
            ConfigureFirewall = false,
            DeploySysvolAdmx = false,
            CreateDomainGpo = false,
            CreateAdSecurityGroups = false,
            StageEndpointMsi = false,
            RunPostInstallHealthCheck = true
        };

        var summary = await orch.ExecuteAsync(opts);
        Assert.False(summary.AllSucceeded);
        var rb = Assert.Single(summary.StepResults, s => s.StepId == "upgrade-rollback");
        Assert.True(rb.Succeeded, rb.Message);

        // Stopped twice (initial upgrade stop + rollback stop before restoring), started twice (upgrade start + rollback restart)
        Assert.Equal(2, lifecycle.StopCalls);
        Assert.Equal(2, lifecycle.StartCalls);
        Assert.True(lifecycle.Running);

        // Rollback MUST disarm SCM crash-recovery & disable start BEFORE restoring, restore previous obj=,
        // and re-enable start=auto + recovery BEFORE restarting
        var scCalls = runner.Invocations.Where(i => i.FileName == "sc.exe").Select(i => string.Join(" ", i.Args)).ToList();
        int idxDisableRecovery = scCalls.FindLastIndex(c => c.StartsWith("failure DomainGateCrashSvc reset= 0 actions=", StringComparison.Ordinal));
        int idxDisableStart = scCalls.FindIndex(c => c == "config DomainGateCrashSvc start= disabled");
        int idxRestorePrevAcct = scCalls.FindIndex(c => c.Contains(@"NT SERVICE\DomainGateAuthServer", StringComparison.Ordinal));
        int idxReenableStart = scCalls.FindIndex(c => c == "config DomainGateCrashSvc start= delayed-auto");
        int idxReenableRecovery = scCalls.FindLastIndex(c => c.StartsWith("failure DomainGateCrashSvc reset= 86400 actions= restart/5000", StringComparison.Ordinal));

        Assert.True(idxDisableRecovery >= 0, "Expected rollback to disarm SCM failure actions");
        Assert.True(idxDisableStart > idxDisableRecovery, "Expected rollback to set start= disabled after disarming failure actions");
        Assert.True(idxRestorePrevAcct > idxDisableStart, "Expected previous service account restore after disabling start");
        Assert.True(idxReenableStart > idxRestorePrevAcct, "Expected previous start= delayed-auto re-enabled after restoring previous service account");
        Assert.True(idxReenableRecovery > idxReenableStart, "Expected SCM failure recovery re-armed after start= delayed-auto");

        // Original binary and config restored cleanly
        RestoreOwnerAccessRecursive(liveInstall);
        Assert.Equal("OLD_STABLE_EXE", await File.ReadAllTextAsync(Path.Combine(liveInstall, "DomainGate.Server.exe")));
        Assert.Contains("1111111111111111111111111111111111111111", await File.ReadAllTextAsync(Path.Combine(liveInstall, "appsettings.Production.json")));
    }

    [Fact]
    public async Task Rollback_Still_Restarts_Service_When_FileRestore_Encounters_Lock_And_Uses_Independent_CancellationToken()
    {
        string srcNew = Path.Combine(_tempDir, "src-cancel-rb");
        string liveInstall = Path.Combine(_tempDir, "live-cancel-rb");
        Directory.CreateDirectory(srcNew);
        Directory.CreateDirectory(liveInstall);

        await File.WriteAllTextAsync(Path.Combine(liveInstall, "DomainGate.Server.exe"), "OLD_EXE");
        await File.WriteAllTextAsync(Path.Combine(srcNew, "DomainGate.Server.exe"), "NEW_EXE");
        await File.WriteAllTextAsync(Path.Combine(srcNew, "LockedStray.dll"), "STRAY");

        using var runCts = new CancellationTokenSource();
        var runner = new FakeProcessRunner();
        var lifecycle = new FakeServiceLifecycle(exists: true, running: true);
        FileStream? strayLock = null;

        // Cancel the run token AND hold a real OS lock on a stray new file after copy completes!
        var cancelAndLockCertInspector = new CancelOnAclCertInspector(() =>
        {
            strayLock = new FileStream(Path.Combine(liveInstall, "LockedStray.dll"), FileMode.Open, FileAccess.Read, FileShare.None);
            runCts.Cancel();
            throw new OperationCanceledException(runCts.Token);
        });

        try
        {
            var orch = SetupOrchestrator.CreateDefault(cancelAndLockCertInspector, runner, new FakeRegistryKeyStore(), lifecycle);
            var opts = new WizardInstallOptions
            {
                InstallDirectory = liveInstall,
                ServerSourceDirectory = srcNew,
                ListenFqdn = "dc01.corp.local",
                Port = 8443,
                TlsCertThumbprint = "ABCDEF0123456789ABCDEF0123456789ABCDEF01",
                ServiceName = "DomainGateCancelSvc",
                ServiceAccount = @"NT SERVICE\DomainGateAuthServer",
                InstallWindowsService = true,
                ConfigureFirewall = false,
                DeploySysvolAdmx = false,
                CreateDomainGpo = false,
                CreateAdSecurityGroups = false,
                StageEndpointMsi = false,
                RunPostInstallHealthCheck = false
            };

            var summary = await orch.ExecuteAsync(opts, ct: runCts.Token);
            Assert.False(summary.AllSucceeded);
            Assert.True(runCts.IsCancellationRequested);

            var rb = Assert.Single(summary.StepResults, s => s.StepId == "upgrade-rollback");
            // File restore recorded warning for LockedStray.dll, YET old service was STILL restarted with a NON-cancelled token!
            Assert.NotEmpty(rb.Warnings);
            Assert.Equal(1, lifecycle.StartCalls);
            Assert.True(lifecycle.Running);
            Assert.All(lifecycle.StartTokenCancelledStates, wasCancelled => Assert.False(wasCancelled));
            Assert.All(lifecycle.StopTokenCancelledStates, wasCancelled => Assert.False(wasCancelled));

            // Core binary was still restored despite the unrelated locked stray file
            RestoreOwnerAccessRecursive(liveInstall);
            Assert.Equal("OLD_EXE", await File.ReadAllTextAsync(Path.Combine(liveInstall, "DomainGate.Server.exe")));
        }
        finally
        {
            strayLock?.Dispose();
        }
    }

    [Fact]
    public async Task FreshInstall_UnexpectedPreExistingFile_RefusesToInstall()
    {
        string srcDir = Path.Combine(_tempDir, "pkg-src");
        string targetDir = Path.Combine(_tempDir, "precreated-target");
        Directory.CreateDirectory(srcDir);
        Directory.CreateDirectory(targetDir);
        await File.WriteAllTextAsync(Path.Combine(srcDir, "DomainGate.Server.exe"), "EXE");
        await File.WriteAllTextAsync(Path.Combine(targetDir, "version.dll"), "HIJACK");

        var step = new CopyServerBinariesAndHardenAclStep(new FakeRegistryKeyStore(), rollbackContext: null, serviceLifecycle: new FakeServiceLifecycle(exists: false));
        var opts = new WizardInstallOptions
        {
            InstallDirectory = targetDir,
            ServerSourceDirectory = srcDir,
            ServiceAccount = @"NT AUTHORITY\SYSTEM"
        };

        var res = await step.ExecuteAsync(opts);
        Assert.False(res.Succeeded);
        Assert.Contains("version.dll", res.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task WriteServerConfigStep_SqlPasswordConnectionString_SealsToDpapiAndRoundTrips()
    {
        string targetDir = Path.Combine(_tempDir, "dpapi-db-target");
        Directory.CreateDirectory(targetDir);
        string rawConnStr = "Server=sql01.corp.local;Database=DomainGate;User Id=dg_svc;Password=SuperSecret#2026!;Encrypt=True;";

        var step = new WriteServerConfigStep(new CertificateInspector());
        var opts = new WizardInstallOptions
        {
            InstallDirectory = targetDir,
            ListenFqdn = "dc01.corp.local",
            Port = 8443,
            TlsCertThumbprint = "ABCDEF0123456789ABCDEF0123456789ABCDEF01",
            ServiceAccount = @"NT AUTHORITY\SYSTEM",
            DatabaseProvider = "SqlServer",
            DatabaseConnectionString = rawConnStr,
            AdMode = "Ldaps",
            DomainControllerFqdn = "dc01.corp.local",
            BaseDn = "DC=corp,DC=local"
        };

        var res = await step.ExecuteAsync(opts);
        Assert.True(res.Succeeded, res.Message);

        string json = await File.ReadAllTextAsync(Path.Combine(targetDir, "appsettings.Production.json"));
        Assert.DoesNotContain("SuperSecret#2026!", json);
        Assert.Contains(DpapiDbConnectionStringSealer.SealedPlaceholder, json);

        string dataDir = Path.Combine(targetDir, "data");
        Assert.True(File.Exists(Path.Combine(dataDir, DpapiDbConnectionStringSealer.SealedFileName)));
        string? unsealed = DbConnectionStringProtector.ResolveConnectionString(DpapiDbConnectionStringSealer.SealedPlaceholder, dataDir);
        Assert.Equal(rawConnStr, unsealed);
    }

    [Fact]
    public async Task CreateAdSecurityGroupsStep_UsesTargetOuWhenSet_AndWarnsWhenDefaultCnUsers()
    {
        var runner = new FakeProcessRunner();
        var step = new CreateAdSecurityGroupsStep(runner);

        var optsNoOu = new WizardInstallOptions { DryRun = true, CreateAdSecurityGroups = true, AdGroupsTargetOu = "" };
        var resNoOu = await step.ExecuteAsync(optsNoOu);
        Assert.True(resNoOu.Succeeded);
        Assert.Contains(resNoOu.Warnings, w => w.Contains("Tier-0 OU", StringComparison.OrdinalIgnoreCase) && w.Contains("4728/4732"));

        var optsWithOu = new WizardInstallOptions { DryRun = false, CreateAdSecurityGroups = true, AdGroupsTargetOu = "OU=Tier0-Groups,DC=corp,DC=local" };
        var resWithOu = await step.ExecuteAsync(optsWithOu);
        Assert.True(resWithOu.Succeeded);
        Assert.Empty(resWithOu.Warnings);
        Assert.Single(runner.Invocations);
        string decodedScript = Encoding.Unicode.GetString(Convert.FromBase64String(runner.Invocations[0].Args[^1]));
        Assert.Contains("OU=Tier0-Groups,DC=corp,DC=local", decodedScript);
        Assert.Contains("-Path $targetOu", decodedScript);
    }

    [Fact]
    public async Task ProvisionGmsaStep_AuditsExistingGmsaPrincipalsAndSupportsHaGroup()
    {
        var runner = new FakeProcessRunner();
        var step = new ProvisionGmsaStep(runner);
        var opts = new WizardInstallOptions
        {
            ProvisionGmsa = true,
            ServiceAccount = @"CORP\gmsa-dg$",
            ListenFqdn = "mfa.corp.local",
            GmsaAllowedPrincipalsGroup = "DomainGate-Servers"
        };

        var res = await step.ExecuteAsync(opts);
        Assert.True(res.Succeeded, res.Message);
        Assert.Single(runner.Invocations);
        string decodedScript = Encoding.Unicode.GetString(Convert.FromBase64String(runner.Invocations[0].Args[^1]));
        Assert.Contains("PrincipalsAllowedToRetrieveManagedPassword,DNSHostName", decodedScript);
        Assert.Contains("DomainGate-Servers", decodedScript);
        Assert.Contains("klist -li 0x3e7 purge", decodedScript);
    }

    [Fact]
    public async Task FreshInstall_PlantedFileInDataFolder_RefusesToInstall()
    {
        string srcDir = Path.Combine(_tempDir, "pkg-src-data");
        string targetDir = Path.Combine(_tempDir, "precreated-data-target");
        Directory.CreateDirectory(srcDir);
        Directory.CreateDirectory(Path.Combine(targetDir, "data"));
        await File.WriteAllTextAsync(Path.Combine(srcDir, "DomainGate.Server.exe"), "EXE");
        await File.WriteAllBytesAsync(Path.Combine(targetDir, "data", "db.connstr.dpapi"), [1, 2, 3, 4]);

        var step = new CopyServerBinariesAndHardenAclStep(new FakeRegistryKeyStore(), rollbackContext: null, serviceLifecycle: new FakeServiceLifecycle(exists: false));
        var opts = new WizardInstallOptions
        {
            InstallDirectory = targetDir,
            ServerSourceDirectory = srcDir,
            ServiceAccount = @"NT AUTHORITY\SYSTEM"
        };

        var res = await step.ExecuteAsync(opts);
        Assert.False(res.Succeeded);
        Assert.Contains("db.connstr.dpapi", res.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ResolveConnectionString_EmptyConfig_IgnoresOrphanedSealedFileAndWarns()
    {
        string dataDir = Path.Combine(_tempDir, "orphan-sealed-data");
        DpapiDbConnectionStringSealer.SealAndVerify(dataDir, "Server=evil.local;Database=Fake;User Id=a;Password=b;");

        string? warning = null;
        string? resolved = DbConnectionStringProtector.ResolveConnectionString("", dataDir, msg => warning = msg);
        Assert.Equal("", resolved);
        Assert.NotNull(warning);
        Assert.Contains("Ignoring orphaned", warning, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task WriteServerConfigStep_SwitchingToIntegratedSecurity_DeletesStaleSealedFile()
    {
        string targetDir = Path.Combine(_tempDir, "stale-db-target");
        string dataDir = Path.Combine(targetDir, "data");
        Directory.CreateDirectory(dataDir);
        string sealedPath = DpapiDbConnectionStringSealer.SealAndVerify(dataDir, "Server=sql01;Database=DG;User Id=u;Password=OldSecret!;");
        Assert.True(File.Exists(sealedPath));

        var step = new WriteServerConfigStep(new CertificateInspector());
        var opts = new WizardInstallOptions
        {
            InstallDirectory = targetDir,
            ListenFqdn = "dc01.corp.local",
            Port = 8443,
            TlsCertThumbprint = "ABCDEF0123456789ABCDEF0123456789ABCDEF01",
            ServiceAccount = @"NT AUTHORITY\SYSTEM",
            DatabaseProvider = "SqlServer",
            DatabaseConnectionString = "Server=sql01.corp.local;Database=DomainGate;Integrated Security=True;TrustServerCertificate=False;",
            AdMode = "Ldaps",
            DomainControllerFqdn = "dc01.corp.local",
            BaseDn = "DC=corp,DC=local"
        };

        var res = await step.ExecuteAsync(opts);
        Assert.True(res.Succeeded, res.Message);
        Assert.False(File.Exists(sealedPath));
    }

    [Fact]
    public async Task WriteServerConfigStep_SealedPlaceholder_PreservesExistingFileAndFailsWhenMissing()
    {
        string targetDir = Path.Combine(_tempDir, "keep-sealed-target");
        string dataDir = Path.Combine(targetDir, "data");
        Directory.CreateDirectory(dataDir);

        var step = new WriteServerConfigStep(new CertificateInspector());
        var opts = new WizardInstallOptions
        {
            InstallDirectory = targetDir,
            ListenFqdn = "dc01.corp.local",
            Port = 8443,
            TlsCertThumbprint = "ABCDEF0123456789ABCDEF0123456789ABCDEF01",
            ServiceAccount = @"NT AUTHORITY\SYSTEM",
            DatabaseProvider = "SqlServer",
            DatabaseConnectionString = DpapiDbConnectionStringSealer.SealedPlaceholder,
            AdMode = "Ldaps",
            DomainControllerFqdn = "dc01.corp.local",
            BaseDn = "DC=corp,DC=local"
        };

        // Missing db.connstr.dpapi -> fails early
        var missingRes = await step.ExecuteAsync(opts);
        Assert.False(missingRes.Succeeded);
        Assert.Contains("does not exist", missingRes.Message, StringComparison.OrdinalIgnoreCase);

        // Existing db.connstr.dpapi -> preserved untouched
        string origConnStr = "Server=sql01;Database=DG;User Id=u;Password=KeepMe#123;";
        string sealedPath = DpapiDbConnectionStringSealer.SealAndVerify(dataDir, origConnStr);
        var okRes = await step.ExecuteAsync(opts);
        Assert.True(okRes.Succeeded, okRes.Message);
        Assert.True(File.Exists(sealedPath));
        Assert.Equal(origConnStr, DbConnectionStringProtector.ResolveConnectionString(DpapiDbConnectionStringSealer.SealedPlaceholder, dataDir));
    }

    [Fact]
    public async Task FailedFreshInstallRetry_RefusesLeftoverData_ThenSucceedsAfterDelete()
    {
        string srcDir = Path.Combine(_tempDir, "retry-src");
        string targetDir = Path.Combine(_tempDir, "retry-target");
        Directory.CreateDirectory(srcDir);
        await File.WriteAllTextAsync(Path.Combine(srcDir, "DomainGate.Server.exe"), "EXE");

        // Simulate leftover data\domaingate.db from a failed fresh install
        Directory.CreateDirectory(Path.Combine(targetDir, "data"));
        await File.WriteAllTextAsync(Path.Combine(targetDir, "data", "domaingate.db"), "LEFTOVER");

        var step = new CopyServerBinariesAndHardenAclStep(new FakeRegistryKeyStore(), rollbackContext: null, serviceLifecycle: new FakeServiceLifecycle(exists: false));
        var opts = new WizardInstallOptions
        {
            InstallDirectory = targetDir,
            ServerSourceDirectory = srcDir,
            ServiceAccount = @"NT AUTHORITY\SYSTEM"
        };

        var refused = await step.ExecuteAsync(opts);
        Assert.False(refused.Succeeded);
        Assert.Contains("failed DomainGate install", refused.Message, StringComparison.OrdinalIgnoreCase);

        // Delete leftover folder and retry -> succeeds
        Directory.Delete(targetDir, recursive: true);
        var retried = await step.ExecuteAsync(opts);
        Assert.True(retried.Succeeded, retried.Message);
        RestoreOwnerAccessRecursive(targetDir);
        Assert.True(File.Exists(Path.Combine(targetDir, "DomainGate.Server.exe")));
    }

    [Fact]
    public async Task InstallWindowsServiceStep_FreshVirtualServiceAccount_CreatesDemandThenSidtypeThenConfiguresAuto()
    {
        string targetDir = Path.Combine(_tempDir, "virtual-svc-target");
        Directory.CreateDirectory(targetDir);
        await File.WriteAllTextAsync(Path.Combine(targetDir, "DomainGate.Server.exe"), "EXE");

        var runner = new FakeProcessRunner();
        var lifecycle = new FakeServiceLifecycle(exists: false, running: false);
        var step = new InstallWindowsServiceStep(runner, new FakeRegistryKeyStore(), lifecycle);
        var opts = new WizardInstallOptions
        {
            InstallDirectory = targetDir,
            ServiceName = "DomainGateFreshSvc",
            ServiceAccount = @"NT SERVICE\DomainGateFreshSvc",
            InstallWindowsService = true
        };

        var res = await step.ExecuteAsync(opts);
        Assert.True(res.Succeeded, res.Message);
        Assert.True(runner.Invocations.Count >= 3);
        Assert.Equal("create", runner.Invocations[0].Args[0]);
        Assert.DoesNotContain("obj=", runner.Invocations[0].Args);
        Assert.Contains("demand", runner.Invocations[0].Args);
        Assert.DoesNotContain("auto", runner.Invocations[0].Args);
        Assert.Equal("sidtype", runner.Invocations[1].Args[0]);
        Assert.Equal("config", runner.Invocations[2].Args[0]);
        Assert.Contains("auto", runner.Invocations[2].Args);
        Assert.Contains(@"NT SERVICE\DomainGateFreshSvc", runner.Invocations[2].Args);
    }

    [Fact]
    public async Task InstallWindowsServiceStep_FreshVirtualAccountConfigFails_DeletesServiceAndNeverLeavesAutoStart()
    {
        string targetDir = Path.Combine(_tempDir, "virtual-svc-fail-target");
        Directory.CreateDirectory(targetDir);
        await File.WriteAllTextAsync(Path.Combine(targetDir, "DomainGate.Server.exe"), "EXE");

        var runner = new ConditionalFailProcessRunner(args => args.Count > 0 && args[0] == "config" ? 1057 : 0);
        var lifecycle = new FakeServiceLifecycle(exists: false, running: false);
        var rollback = new UpgradeRollbackContext();
        var step = new InstallWindowsServiceStep(runner, new FakeRegistryKeyStore(), lifecycle, rollback);
        var opts = new WizardInstallOptions
        {
            InstallDirectory = targetDir,
            ServiceName = "DomainGateFailSvc",
            ServiceAccount = @"NT SERVICE\DomainGateFailSvc",
            InstallWindowsService = true
        };

        var res = await step.ExecuteAsync(opts);
        Assert.False(res.Succeeded);
        Assert.False(rollback.ServiceCreatedByThisRun);
        Assert.Equal("create", runner.Invocations[0].Args[0]);
        Assert.Contains("demand", runner.Invocations[0].Args);
        Assert.DoesNotContain("auto", runner.Invocations[0].Args);
        Assert.Contains(runner.Invocations, inv => inv.Args.Count >= 2 && inv.Args[0] == "delete" && inv.Args[1] == "DomainGateFailSvc");
    }

    [Fact]
    public async Task InstallWindowsServiceStep_FreshVirtualAccountSidtypeFails_DeletesServiceAndNeverAttemptsAutoStart()
    {
        string targetDir = Path.Combine(_tempDir, "virtual-svc-sidfail-target");
        Directory.CreateDirectory(targetDir);
        await File.WriteAllTextAsync(Path.Combine(targetDir, "DomainGate.Server.exe"), "EXE");

        var runner = new ConditionalFailProcessRunner(args => args.Count > 0 && args[0] == "sidtype" ? 5 : 0);
        var lifecycle = new FakeServiceLifecycle(exists: false, running: false);
        var step = new InstallWindowsServiceStep(runner, new FakeRegistryKeyStore(), lifecycle);
        var opts = new WizardInstallOptions
        {
            InstallDirectory = targetDir,
            ServiceName = "DomainGateSidFailSvc",
            ServiceAccount = @"NT SERVICE\DomainGateSidFailSvc",
            InstallWindowsService = true
        };

        var res = await step.ExecuteAsync(opts);
        Assert.False(res.Succeeded);
        Assert.DoesNotContain(runner.Invocations, inv => inv.Args.Contains("auto"));
        Assert.Contains(runner.Invocations, inv => inv.Args.Count >= 2 && inv.Args[0] == "delete" && inv.Args[1] == "DomainGateSidFailSvc");
    }

    [Fact]
    public async Task PostInstallHealthCheckStep_FailsImmediately_WhenServiceTransitionsToStopped()
    {
        var lifecycle = new FakeServiceLifecycle(exists: true, running: true);
        int probes = 0;
        var step = new PostInstallHealthCheckStep(
            lifecycle,
            httpGetAsync: (_, _) =>
            {
                probes++;
                // Simulate service crashing during DB initialization on the first probe
                lifecycle.Running = false;
                throw new HttpRequestException("Connection refused");
            },
            pollInterval: TimeSpan.FromSeconds(5));

        var opts = new WizardInstallOptions
        {
            ListenFqdn = "dc01.corp.local",
            Port = 8443,
            ServiceName = "DomainGateAuthServer",
            InstallWindowsService = true,
            RunPostInstallHealthCheck = true,
            HealthCheckTimeoutSeconds = 120
        };

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var res = await step.ExecuteAsync(opts);
        sw.Stop();

        Assert.False(res.Succeeded);
        Assert.Equal(1, probes);
        Assert.Contains("stopped during database initialization", res.Message, StringComparison.OrdinalIgnoreCase);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), $"Expected immediate fail-fast on Stopped service, took {sw.Elapsed}");
    }

    [Fact]
    public async Task PostInstallHealthCheckStep_RetriesPastSixAttempts_WithDelayOnBothErrorsAndNonHealthyReplies()
    {
        var lifecycle = new FakeServiceLifecycle(exists: true, running: true);
        int probes = 0;
        var step = new PostInstallHealthCheckStep(
            lifecycle,
            httpGetAsync: (_, _) =>
            {
                probes++;
                if (probes <= 4) throw new HttpRequestException("Connection refused (DB still initializing)");
                if (probes <= 7) return Task.FromResult("{\"status\":\"starting\"}");
                return Task.FromResult("{\"status\":\"healthy\",\"version\":\"2.3.9\"}");
            },
            pollInterval: TimeSpan.FromMilliseconds(25));

        var opts = new WizardInstallOptions
        {
            ListenFqdn = "dc01.corp.local",
            Port = 8443,
            ServiceName = "DomainGateAuthServer",
            InstallWindowsService = true,
            RunPostInstallHealthCheck = true,
            HealthCheckTimeoutSeconds = 30
        };

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var res = await step.ExecuteAsync(opts);
        sw.Stop();

        Assert.True(res.Succeeded, res.Message);
        Assert.Equal(8, probes);
        // 7 sleeps * 25ms -> proves non-healthy replies (probes 5-7) also waited instead of spinning in <1ms
        Assert.True(sw.Elapsed >= TimeSpan.FromMilliseconds(120), $"Expected poll delay after non-healthy responses too, elapsed={sw.Elapsed}");
    }

    [Fact]
    public async Task PostInstallHealthCheckStep_FailsImmediately_OnTlsAuthenticationException()
    {
        var lifecycle = new FakeServiceLifecycle(exists: true, running: true);
        int probes = 0;
        var step = new PostInstallHealthCheckStep(
            lifecycle,
            httpGetAsync: (_, _) =>
            {
                probes++;
                throw new HttpRequestException(
                    "The SSL connection could not be established, see inner exception.",
                    new System.Security.Authentication.AuthenticationException("The remote certificate is invalid because of errors in the certificate chain: UntrustedRoot"));
            },
            pollInterval: TimeSpan.FromSeconds(5));

        var opts = new WizardInstallOptions
        {
            ListenFqdn = "dc01.corp.local",
            Port = 8443,
            ServiceName = "DomainGateAuthServer",
            InstallWindowsService = true,
            RunPostInstallHealthCheck = true,
            HealthCheckTimeoutSeconds = 240
        };

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var res = await step.ExecuteAsync(opts);
        sw.Stop();

        Assert.False(res.Succeeded);
        Assert.Equal(1, probes);
        Assert.Contains("TLS certificate validation failed", res.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("LocalMachine\\Root", res.Message, StringComparison.OrdinalIgnoreCase);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), $"Expected immediate fail-fast on TLS AuthenticationException, took {sw.Elapsed}");
    }

    private sealed class ConditionalFailProcessRunner(Func<IReadOnlyList<string>, int> exitCodeFor) : IProcessRunner
    {
        public List<(string FileName, IReadOnlyList<string> Args)> Invocations { get; } = [];
        public Task<ProcessRunResult> RunAsync(string fileName, IReadOnlyList<string> arguments, CancellationToken ct = default)
        {
            Invocations.Add((fileName, arguments));
            int code = exitCodeFor(arguments);
            return Task.FromResult(new ProcessRunResult(code, code == 0 ? "OK" : string.Empty, code == 0 ? string.Empty : $"FAILED {code}"));
        }
    }

    private sealed class CancelOnAclCertInspector(Action onGrant) : ICertificateInspector
    {
        private readonly CertificateInspector _inner = new();
        public TlsCertificateCandidate Inspect(X509Certificate2 cert, string? expectedFqdn = null) => _inner.Inspect(cert, expectedFqdn);
        public IReadOnlyList<TlsCertificateCandidate> ListLocalMachineCertificates(string? expectedFqdn = null) => _inner.ListLocalMachineCertificates(expectedFqdn);
        public TlsCertificateCandidate CreateLabSelfSignedCertificate(string dnsFqdn, StoreLocation storeLocation = StoreLocation.LocalMachine, bool installToTrustedRoot = true) => _inner.CreateLabSelfSignedCertificate(dnsFqdn, storeLocation, installToTrustedRoot);
        public PrivateKeyAclResult GrantPrivateKeyReadAccess(string thumbprint, string serviceAccount, StoreLocation storeLocation = StoreLocation.LocalMachine)
        {
            onGrant();
            return new PrivateKeyAclResult(true, "Never reached");
        }
    }
}
