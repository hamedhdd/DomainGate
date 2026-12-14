using System.Security.Authentication;
using System.Text.Json.Serialization;
using DomainGate.Infrastructure;
using DomainGate.Server.Endpoints;
using DomainGate.Server.Security;
using Microsoft.AspNetCore.Server.Kestrel.Https;

var builder = WebApplication.CreateBuilder(args);

builder.Host.UseWindowsService(opt => opt.ServiceName = "DomainGateAuthServer");

builder.WebHost.ConfigureKestrel(kestrel =>
{
    kestrel.AddServerHeader = false;
    kestrel.Limits.MaxRequestBodySize = 64 * 1024; // 64 KB hard limit against DoS
    kestrel.ConfigureHttpsDefaults(https =>
    {
        https.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
        https.ClientCertificateMode = ClientCertificateMode.AllowCertificate;
    });
});

builder.Services.ConfigureHttpJsonOptions(opt =>
{
    opt.SerializerOptions.Converters.Add(new JsonStringEnumConverter());
});

builder.Services.AddDomainGateServices(builder.Configuration, builder.Environment.ContentRootPath);
builder.Services.AddSingleton<AdminSessionStore>();

var app = builder.Build();

app.UseMiddleware<SecurityHeadersMiddleware>();
app.UseMiddleware<MachineAuthMiddleware>();
app.UseDefaultFiles();
app.UseStaticFiles();

await DatabaseInitializer.InitializeAsync(app.Services, app.Configuration, app.Logger);

app.MapEndpointAuthRoutes();
app.MapMobilePushRoutes();
app.MapAdminRoutes();

app.Run();

public partial class Program { }
