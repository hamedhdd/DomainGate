using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
using DomainGate.Infrastructure;
using DomainGate.Infrastructure.ActiveDirectory;
using DomainGate.Infrastructure.Persistence;
using DomainGate.Infrastructure.Services;
using DomainGate.Server.Endpoints;
using DomainGate.Server.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace DomainGate.Server.Tests;

/// <summary>
/// Exercises TlsCertificateLoader and a real ASP.NET Core Kestrel HTTPS listener over loopback TLS 1.2/1.3
/// to verify exact thumbprint binding (preventing Subject substring / longest-expiry certificate drift).
/// </summary>
public sealed class KestrelTlsThumbprintTests
{
    private static X509Certificate2 CreateEcdsaCert(string fqdn, DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest($"CN={fqdn}", ec, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(fqdn);
        san.AddDnsName("localhost");
        req.CertificateExtensions.Add(san.Build());
        using var ephemeral = req.CreateSelfSigned(notBefore, notAfter);
        byte[] pfx = ephemeral.Export(X509ContentType.Pfx);
        return X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.Exportable);
    }

    [Fact]
    public void SelectByThumbprint_Picks_Exact_Thumbprint_Over_LongerLived_Sibling_And_Rejects_Untrusted_When_Strict()
    {
        var now = DateTimeOffset.UtcNow;
        using var certA = CreateEcdsaCert("dc01.corp.local", now.AddHours(-1), now.AddDays(30));
        using var certB = CreateEcdsaCert("dc01.corp.local", now.AddHours(-1), now.AddDays(730)); // Same Subject, longer expiry!

        var collection = new X509Certificate2Collection { certB, certA };

        // 1. Strict chain validation (AllowInvalid=false) MUST reject untrusted self-signed cert with actionable message
        var ex = Assert.Throws<InvalidOperationException>(() =>
            TlsCertificateLoader.SelectByThumbprint(collection, certA.Thumbprint, allowInvalid: false, "LocalMachine\\My"));
        Assert.Contains("chain/validity", ex.Message, StringComparison.OrdinalIgnoreCase);

        // 2. When valid/allowed, MUST return exact certA (NOT longer-lived certB with identical Subject)
        var picked = TlsCertificateLoader.SelectByThumbprint(collection, certA.Thumbprint, allowInvalid: true, "LocalMachine\\My");
        Assert.Equal(certA.Thumbprint, picked.Thumbprint);
        Assert.NotEqual(certB.Thumbprint, picked.Thumbprint);
    }

    [Fact]
    public async Task RealKestrel_Serves_Exact_Selected_Thumbprint_Certificate_Over_Live_Tls()
    {
        var now = DateTimeOffset.UtcNow;
        using var certA = CreateEcdsaCert("dc01.corp.local", now.AddHours(-1), now.AddDays(30));
        using var certB = CreateEcdsaCert("dc01.corp.local", now.AddHours(-1), now.AddDays(730));

        var collection = new X509Certificate2Collection { certB, certA };
        var selected = TlsCertificateLoader.SelectByThumbprint(collection, certA.Thumbprint, allowInvalid: true);

        var tempRoot = Path.Combine(Path.GetTempPath(), "DomainGateKestrelTlsTest_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempRoot);

        var builder = WebApplication.CreateBuilder();
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Database:Provider"] = "Sqlite",
            ["Database:ConnectionString"] = $"Data Source={Path.Combine(tempRoot, "test.db")}",
            ["ActiveDirectory:Mode"] = "Local"
        });
        builder.WebHost.UseUrls(); // Ensure zero plaintext HTTP endpoint binds
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            kestrel.Listen(IPAddress.Loopback, 0, listen =>
            {
                listen.UseHttps(https =>
                {
                    https.ServerCertificate = selected;
                    https.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
                });
            });
        });
        builder.Services.AddDomainGateServices(builder.Configuration, tempRoot);

        await using var app = builder.Build();
        app.MapEndpointAuthRoutes();
        await app.StartAsync();

        try
        {
            var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses;
            string httpsAddress = Assert.Single(addresses);
            Assert.StartsWith("https://", httpsAddress, StringComparison.OrdinalIgnoreCase);

            string? observedThumbprint = null;
            using var handler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = (_, serverCert, _, _) =>
                {
                    observedThumbprint = serverCert?.Thumbprint?.ToUpperInvariant();
                    return string.Equals(observedThumbprint, certA.Thumbprint, StringComparison.OrdinalIgnoreCase);
                }
            };
            using var client = new HttpClient(handler);
            var response = await client.GetAsync($"{httpsAddress}/api/v1/health");
            string body = await response.Content.ReadAsStringAsync();

            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal(certA.Thumbprint.ToUpperInvariant(), observedThumbprint);
            Assert.Contains("\"healthy\"", body);
            Assert.Contains("\"product\":\"DomainGate\"", body);
        }
        finally
        {
            await app.StopAsync();
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Infrastructure_Wires_LdapKerberos_Mode_And_Rejects_PlainLdap()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "DomainGateAdModeTest_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        try
        {
            var cfg = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Database:Provider"] = "Sqlite",
                    ["Database:ConnectionString"] = $"Data Source={Path.Combine(tempDir, "admode.db")}",
                    ["ActiveDirectory:Mode"] = "LdapKerberos",
                    ["ActiveDirectory:DomainController"] = "dc01.abr.test",
                    ["ActiveDirectory:Port"] = "389",
                    ["ActiveDirectory:BaseDn"] = "DC=abr,DC=test",
                    ["ActiveDirectory:DefaultDomain"] = "ABR",
                    ["ActiveDirectory:DnsDomainName"] = "abr.test"
                })
                .Build();

            var services = new ServiceCollection();
            services.AddLogging();
            services.AddDomainGateServices(cfg, tempDir);
            using var sp = services.BuildServiceProvider();
            using var scope = sp.CreateScope();
            var adSvc = scope.ServiceProvider.GetRequiredService<IActiveDirectoryService>();
            Assert.IsType<LdapActiveDirectoryService>(adSvc);

            var badCfg = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ActiveDirectory:Mode"] = "PlainLdap"
                })
                .Build();
            var badServices = new ServiceCollection();
            Assert.Throws<InvalidOperationException>(() => { badServices.AddDomainGateServices(badCfg, tempDir); });
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void TryReadOptions_Defaults_To_DualStack_ListenAnyIP_And_Honors_Explicit_Address()
    {
        const string thumb = "993A6BD434B27A137885651187A1F85E4C8886AC";

        var dualStackCfg = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["DomainGate:Tls:CertificateThumbprint"] = thumb,
                ["DomainGate:Tls:ListenPort"] = "8443"
            })
            .Build();
        var dualOpts = TlsCertificateLoader.TryReadOptions(dualStackCfg);
        Assert.NotNull(dualOpts);
        Assert.Null(dualOpts!.ListenAddress);
        Assert.Equal(8443, dualOpts.ListenPort);

        var explicitCfg = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["DomainGate:Tls:CertificateThumbprint"] = thumb,
                ["DomainGate:Tls:ListenAddress"] = "127.0.0.1",
                ["DomainGate:Tls:ListenPort"] = "9443"
            })
            .Build();
        var explicitOpts = TlsCertificateLoader.TryReadOptions(explicitCfg);
        Assert.NotNull(explicitOpts);
        Assert.Equal(IPAddress.Loopback, explicitOpts!.ListenAddress);
        Assert.Equal(9443, explicitOpts.ListenPort);
    }

    [Fact]
    public async Task ManagedDomainCanonicalizer_And_Migration_Unify_DnsFqdn_And_NetBios_Without_CrossDomain_Leak()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "DomainGateAliasTest_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        try
        {
            var cfg = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Database:Provider"] = "Sqlite",
                    ["Database:ConnectionString"] = $"Data Source={Path.Combine(tempDir, "alias.db")}",
                    ["ActiveDirectory:Mode"] = "Local",
                    ["ActiveDirectory:DefaultDomain"] = "ABR",
                    ["ActiveDirectory:DnsDomainName"] = "abr.test"
                })
                .Build();

            var services = new ServiceCollection();
            services.AddLogging();
            services.AddDomainGateServices(cfg, tempDir);
            using var sp = services.BuildServiceProvider();

            var canonicalizer = sp.GetRequiredService<IDomainCanonicalizer>();
            Assert.Equal("ABR", canonicalizer.Canonicalize("abr"));
            Assert.Equal("ABR", canonicalizer.Canonicalize("ABR.TEST"));
            Assert.Equal("ABR", canonicalizer.Canonicalize("abr.test"));
            Assert.Equal("OTHER", canonicalizer.Canonicalize("other"));
            Assert.Equal("WORKSTATION", canonicalizer.Canonicalize("workstation"));

            // Simulate legacy rows saved under DNS FQDN "ABR.TEST" before upgrade
            using (var scope = sp.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
                await db.Database.EnsureCreatedAsync();

                var legacyUser = new UserAccount { Domain = "ABR.TEST", SamAccountName = "hamed2", DisplayName = "Hamed" };
                var legacyAdmin = new UserAccount { Domain = "ABR.TEST", SamAccountName = "administrator", DisplayName = "Admin", IsBreakGlass = true };
                db.Users.AddRange(legacyUser, legacyAdmin);
                await db.SaveChangesAsync();

                var enroll = scope.ServiceProvider.GetRequiredService<EnrollmentService>();
                var prov = await enroll.BeginTotpEnrollmentAsync(legacyUser.Id, "Phone", autoConfirm: true);
                Assert.False(string.IsNullOrWhiteSpace(prov.Base32Secret));

                // Run startup alias migration
                await DatabaseInitializer.NormalizeManagedDomainAliasesAsync(
                    db,
                    scope.ServiceProvider.GetRequiredService<ActiveDirectoryOptions>(),
                    NullLogger.Instance);

                // Verify migration moved both rows to canonical "ABR"
                var migratedUser = await db.Users.Include(u => u.TotpEnrollments).FirstAsync(u => u.SamAccountName == "hamed2");
                Assert.Equal("ABR", migratedUser.Domain);
                Assert.Contains(migratedUser.TotpEnrollments, t => t.IsActive && t.IsConfirmed);

                // EnsureUserAsync with DNS FQDN "abr.test" now returns the SAME canonical "ABR" user without creating a duplicate
                var ensured = await enroll.EnsureUserAsync("abr.test", "hamed2");
                Assert.Equal(migratedUser.Id, ensured.Id);
                Assert.Equal("ABR", ensured.Domain);

                // PolicyEngine + MfaOrchestrator accept BOTH "ABR" and "ABR.TEST" seamlessly, while rejecting foreign "OTHER"
                await DatabaseInitializer.InitializeAsync(sp, cfg, NullLogger.Instance);
                var policyEngine = scope.ServiceProvider.GetRequiredService<IPolicyEngine>();
                var polNetBios = await policyEngine.EvaluateAsync(new PolicyEvaluationRequest("ABR", "hamed2", "WIN-DC", "127.0.0.1", LogonScenario.RemoteDesktop, "c1"));
                var polFqdn = await policyEngine.EvaluateAsync(new PolicyEvaluationRequest("abr.test", "hamed2", "WIN-DC", "127.0.0.1", LogonScenario.RemoteDesktop, "c2"));
                var polAdmin = await policyEngine.EvaluateAsync(new PolicyEvaluationRequest("ABR", "administrator", "WIN-DC", "127.0.0.1", LogonScenario.RemoteDesktop, "c3"));
                var polForeign = await policyEngine.EvaluateAsync(new PolicyEvaluationRequest("OTHER", "hamed2", "WIN-DC", "127.0.0.1", LogonScenario.RemoteDesktop, "c4"));

                Assert.Equal(PolicyDecision.RequireMfa, polNetBios.Decision);
                Assert.Contains(MfaFactorType.Totp, polNetBios.AvailableFactors);
                Assert.Equal(PolicyDecision.RequireMfa, polFqdn.Decision);
                Assert.Equal(PolicyDecision.Bypass, polAdmin.Decision);
                Assert.Equal(PolicyDecision.Deny, polForeign.Decision);

                // Live TOTP verify with "ABR" + consume with "abr.test" (and vice versa) succeed because both canonicalize to "ABR"
                var totp = scope.ServiceProvider.GetRequiredService<ITotpAlgorithm>();
                var secret = totp.DecodeBase32(prov.Base32Secret);
                long step = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30;
                string code = totp.ComputeCode(secret, step);

                var orch = scope.ServiceProvider.GetRequiredService<MfaOrchestrator>();
                var ver = await orch.VerifyFactorAsync(new MfaVerificationRequest("ABR", "hamed2", MfaFactorType.Totp, code, "WIN-DC", "127.0.0.1", LogonScenario.RemoteDesktop, "c5"));
                Assert.True(ver.Succeeded);
                Assert.False(string.IsNullOrWhiteSpace(ver.DecisionToken));

                bool consumed = await orch.ConsumeDecisionTokenAsync(ver.DecisionToken!, "abr.test", "hamed2", "WIN-DC", LogonScenario.RemoteDesktop, "127.0.0.1", "c6");
                Assert.True(consumed);
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task LdapKerberos_Rejects_IpAddress_To_Prevent_Silent_Ntlm_Fallback()
    {
        var adSvc = new LdapActiveDirectoryService(
            new ActiveDirectoryOptions
            {
                Mode = "LdapKerberos",
                DomainController = "192.168.17.132",
                Port = 389,
                BaseDn = "DC=abr,DC=test",
                DefaultDomain = "ABR",
                DnsDomainName = "abr.test"
            },
            NullLogger<LdapActiveDirectoryService>.Instance);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => adSvc.ResolveUserAsync("ABR", "hamed2"));
        Assert.Contains("FQDN", ex.Message, StringComparison.OrdinalIgnoreCase);
    }
}
