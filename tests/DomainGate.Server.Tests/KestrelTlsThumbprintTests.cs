using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DomainGate.Core.Interfaces;
using DomainGate.Infrastructure;
using DomainGate.Infrastructure.ActiveDirectory;
using DomainGate.Server.Endpoints;
using DomainGate.Server.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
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
            Assert.Contains("\"1.3.9\"", body);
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
}
