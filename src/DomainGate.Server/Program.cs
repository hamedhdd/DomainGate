using System.Security.Authentication;
using System.Text.Json.Serialization;
using DomainGate.Core.Interfaces;
using DomainGate.Infrastructure;
using DomainGate.Infrastructure.Persistence;
using DomainGate.Server.Endpoints;
using DomainGate.Server.Relay;
using DomainGate.Server.Security;
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.AspNetCore.Server.Kestrel.Https;

// CLI mode: print idempotent schema upgrade SQL for DBAs without touching the DB or starting Kestrel.
int printSqlIdx = Array.FindIndex(args, a => string.Equals(a, "--print-schema-upgrade-sql", StringComparison.OrdinalIgnoreCase));
if (printSqlIdx >= 0)
{
    string? explicitProvider = printSqlIdx + 1 < args.Length && !args[printSqlIdx + 1].StartsWith('-')
        ? args[printSqlIdx + 1]
        : null;
    if (string.IsNullOrWhiteSpace(explicitProvider))
    {
        var cfg = new ConfigurationBuilder()
            .SetBasePath(AppContext.BaseDirectory)
            .AddJsonFile("appsettings.json", optional: true)
            .AddJsonFile("appsettings.Production.json", optional: true)
            .AddEnvironmentVariables()
            .Build();
        explicitProvider = cfg["Database:Provider"] ?? "Sqlite";
    }
    var providerKind = DatabaseSchemaUpgrader.ParseProvider(explicitProvider);
    Console.Write(DatabaseSchemaUpgrader.GenerateUpgradeScript(providerKind));
    return;
}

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

var relayOptions = builder.Configuration.GetSection(RelayClientOptions.SectionName).Get<RelayClientOptions>() ?? new RelayClientOptions();
if (string.IsNullOrWhiteSpace(relayOptions.TenantId))
    relayOptions.TenantId = "default";
builder.Services.AddSingleton(relayOptions);
builder.Services.AddSingleton<RelayRpcDispatcher>();
builder.Services.AddSingleton<RelayConnectorHostedService>();
builder.Services.AddSingleton<IPushWakeupNotifier>(sp => sp.GetRequiredService<RelayConnectorHostedService>());
builder.Services.AddHostedService<DatabaseInitializationHostedService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<RelayConnectorHostedService>());
builder.Services.AddHostedService<DataRetentionHostedService>();
// Register Negotiate strictly when machine auto-enrollment is explicitly enabled, with a non-Negotiate default
// so Kerberos/Negotiate is ONLY invoked on POST /api/v1/machines/auto-enroll (never on admin/auth/mobile routes).
if (bool.TryParse(builder.Configuration["DomainGate:EnableMachineAutoEnroll"], out bool autoEnrollEnabled) && autoEnrollEnabled)
{
    builder.Services.AddAuthentication(opt =>
    {
        opt.DefaultScheme = "NoOpDefault";
        opt.DefaultAuthenticateScheme = "NoOpDefault";
        opt.DefaultChallengeScheme = NegotiateDefaults.AuthenticationScheme;
    })
    .AddScheme<Microsoft.AspNetCore.Authentication.AuthenticationSchemeOptions, NoOpAuthenticationHandler>("NoOpDefault", null)
    .AddNegotiate();
}

var app = builder.Build();

var secOpts = app.Services.GetRequiredService<DomainGate.Core.Models.DomainGateSecurityOptions>();
if (secOpts.AllowPrivilegedWebAppAuthenticators && !secOpts.PwaHostedSeparately)
{
    app.Logger.LogWarning(
        "DomainGate:Security:AllowPrivilegedWebAppAuthenticators is enabled, but DomainGate:Relay:PwaOrigin is not configured on a separate host from DomainGate:Relay:Url. " +
        "Privileged AD accounts will remain blocked from web-app authenticators until the PWA is hosted separately from the Relay.");
}

if (autoEnrollEnabled)
{
    app.Use(async (ctx, next) =>
    {
        if (ctx.Features.Get<Microsoft.AspNetCore.Connections.Features.IConnectionItemsFeature>() is null)
            ctx.Features.Set<Microsoft.AspNetCore.Connections.Features.IConnectionItemsFeature>(new InMemoryConnectionItemsFeature());
        await next();
    });
    app.UseAuthentication();
}

app.UseMiddleware<SecurityHeadersMiddleware>();
app.UseMiddleware<AdminNetworkAllowlistMiddleware>();
app.UseMiddleware<SelfServiceNetworkAllowlistMiddleware>();
app.UseMiddleware<MachineAuthMiddleware>();
app.UseDefaultFiles();
app.UseStaticFiles();

app.MapEndpointAuthRoutes();
if (!relayOptions.EffectiveDisableDirectMobileRoutes)
{
    app.MapMobilePushRoutes();
}
app.MapSelfServiceRoutes();
app.MapAdminRoutes();

app.Run();

public partial class Program { }

/// <summary>
/// Runs DatabaseInitializer.InitializeAsync during IHostedLifecycleService.StartingAsync,
/// which executes AFTER WindowsServiceLifetime connects to the Service Control Manager
/// (preventing Event ID 7009 boot timeouts on busy Domain Controllers) and strictly BEFORE
/// Kestrel opens its listening socket or any other IHostedService starts.
/// </summary>
internal sealed class DatabaseInitializationHostedService(
    IServiceProvider services,
    IConfiguration configuration,
    ILogger<DatabaseInitializationHostedService> logger) : IHostedLifecycleService
{
    public Task StartingAsync(CancellationToken cancellationToken) =>
        DatabaseStartupRetry.ExecuteAsync(
            ct => DatabaseInitializer.InitializeAsync(services, configuration, logger, ct),
            logger,
            cancellationToken);

    public Task StartAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public Task StartedAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public Task StoppingAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public Task StoppedAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}

internal sealed class NoOpAuthenticationHandler(
    Microsoft.Extensions.Options.IOptionsMonitor<Microsoft.AspNetCore.Authentication.AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    System.Text.Encodings.Web.UrlEncoder encoder)
    : Microsoft.AspNetCore.Authentication.AuthenticationHandler<Microsoft.AspNetCore.Authentication.AuthenticationSchemeOptions>(options, logger, encoder)
{
    protected override Task<Microsoft.AspNetCore.Authentication.AuthenticateResult> HandleAuthenticateAsync() =>
        Task.FromResult(Microsoft.AspNetCore.Authentication.AuthenticateResult.NoResult());
}

internal sealed class InMemoryConnectionItemsFeature : Microsoft.AspNetCore.Connections.Features.IConnectionItemsFeature
{
    public IDictionary<object, object?> Items { get; set; } = new NullableItemDictionary();

    private sealed class NullableItemDictionary : Dictionary<object, object?>, IDictionary<object, object?>
    {
        object? IDictionary<object, object?>.this[object key]
        {
            get => TryGetValue(key, out var val) ? val : null;
            set => base[key] = value;
        }
    }
}
