using System.Security.Authentication;
using System.Text.Json.Serialization;
using DomainGate.Infrastructure;
using DomainGate.Server.Endpoints;
using DomainGate.Server.Security;
using Microsoft.AspNetCore.Server.Kestrel.Https;

var builder = WebApplication.CreateBuilder(args);

builder.Host.UseWindowsService(opt => opt.ServiceName = "DomainGateAuthServer");

var tlsOptions = TlsCertificateLoader.TryReadOptions(builder.Configuration);
if (tlsOptions is not null)
{
    // Prevent appsettings.json's dev "Urls": "http://127.0.0.1:8443" from binding plaintext HTTP alongside HTTPS
    builder.WebHost.UseUrls();
}

builder.WebHost.ConfigureKestrel(kestrel =>
{
    kestrel.AddServerHeader = false;
    kestrel.Limits.MaxRequestBodySize = 64 * 1024; // 64 KB hard limit against DoS
    kestrel.ConfigureHttpsDefaults(https =>
    {
        https.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
        https.ClientCertificateMode = ClientCertificateMode.AllowCertificate;
    });

    if (tlsOptions is not null)
    {
        var cert = TlsCertificateLoader.LoadByThumbprint(tlsOptions);
        void ConfigureHttpsListen(Microsoft.AspNetCore.Server.Kestrel.Core.ListenOptions listen)
        {
            listen.UseHttps(https =>
            {
                https.ServerCertificate = cert;
                https.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
                https.ClientCertificateMode = ClientCertificateMode.AllowCertificate;
            });
        }

        if (tlsOptions.ListenAddress is null)
        {
            // Dual-stack bind (IPv6 [::] + IPv4 0.0.0.0) prevents IPv6-first DNS fallback delays on Windows DCs.
            kestrel.ListenAnyIP(tlsOptions.ListenPort, ConfigureHttpsListen);
        }
        else
        {
            kestrel.Listen(tlsOptions.ListenAddress, tlsOptions.ListenPort, ConfigureHttpsListen);
        }
    }
});

builder.Services.ConfigureHttpJsonOptions(opt =>
{
    opt.SerializerOptions.Converters.Add(new JsonStringEnumConverter());
});

builder.Services.AddDomainGateServices(builder.Configuration, builder.Environment.ContentRootPath);
builder.Services.AddSingleton<AdminSessionStore>();

var app = builder.Build();

app.UseMiddleware<SecurityHeadersMiddleware>();
app.UseMiddleware<AdminNetworkAllowlistMiddleware>();
app.UseMiddleware<MachineAuthMiddleware>();
app.UseDefaultFiles();
app.UseStaticFiles();

await DatabaseInitializer.InitializeAsync(app.Services, app.Configuration, app.Logger);

app.MapEndpointAuthRoutes();
app.MapMobilePushRoutes();
app.MapSelfServiceRoutes();
app.MapAdminRoutes();

app.Run();

public partial class Program { }
