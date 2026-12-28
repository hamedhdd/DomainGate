using DomainGate.Core.Crypto;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Services;
using DomainGate.Infrastructure.ActiveDirectory;
using DomainGate.Infrastructure.Crypto;
using DomainGate.Infrastructure.Logging;
using DomainGate.Infrastructure.Persistence;
using DomainGate.Infrastructure.Security;
using DomainGate.Infrastructure.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace DomainGate.Infrastructure;

public static class InfrastructureServiceCollectionExtensions
{
    public static IServiceCollection AddDomainGateServices(this IServiceCollection services, IConfiguration configuration, string contentRootPath)
    {
        var dataDir = Path.Combine(contentRootPath, "data");
        var envKey = configuration["DomainGate:MasterKeyBase64"] ?? Environment.GetEnvironmentVariable("DOMAINGATE_MASTER_KEY_B64");
        var (vaultKey, tokenSigningKey, tokenHashKey) = MasterKeyProvider.LoadOrProvisionAllKeys(dataDir, envKey);

        services.AddSingleton<ISecretProtector>(_ => new AesGcmSecretProtector(vaultKey));
        services.AddSingleton<ITokenHasher>(_ => new HmacTokenHasher(tokenHashKey));
        services.AddScoped<IConsumedTokenStore, EfConsumedTokenStore>();
        services.AddScoped<IDecisionTokenService>(sp => new HmacDecisionTokenService(
            tokenSigningKey,
            sp.GetRequiredService<IConsumedTokenStore>(),
            TimeSpan.FromSeconds(90)));
        services.AddSingleton<IPasswordHasher, Argon2PasswordHasher>();
        services.AddSingleton<ITotpAlgorithm, TotpAlgorithm>();
        services.AddSingleton<IPushSignatureVerifier, PushSignatureVerifier>();
        services.AddSingleton<IWebAuthnAssertionVerifier, WebAuthnAssertionVerifier>();
        services.AddSingleton<IWebAuthnRegistrationVerifier, WebAuthnRegistrationVerifier>();
        services.AddSingleton<IRateLimiter, EfRateLimiter>();
        services.AddSingleton<IUserMachineFailureTracker, EfUserMachineFailureTracker>();

        var spraySec = configuration.GetSection("DomainGate:MachineSpray");
        services.AddSingleton(new DomainGate.Core.Models.MachineSprayOptions
        {
            DistinctUserThreshold = int.TryParse(spraySec["DistinctUserThreshold"], out int dt) && dt > 0 ? dt : 15,
            WindowMinutes = int.TryParse(spraySec["WindowMinutes"], out int wm) && wm > 0 ? wm : 10,
            QuarantineOnSpray = !bool.TryParse(spraySec["QuarantineOnSpray"], out bool qos) || qos,
            ExemptMachines = spraySec.GetSection("ExemptMachines").GetChildren()
                .Select(c => c.Value)
                .Where(v => !string.IsNullOrWhiteSpace(v))
                .Select(v => v!.Trim().ToUpperInvariant())
                .ToArray()
        });
        services.AddSingleton<IPkinitCertificateIssuer, UnconfiguredPkinitCertificateIssuer>();
        services.AddSingleton<ISmsNotificationProvider, UnconfiguredSmsNotificationProvider>();

        var monSec = configuration.GetSection("DomainGate:Monitoring");
        services.AddSingleton(new MonitoringOptions
        {
            EventLogEnabled = bool.TryParse(monSec["EventLogEnabled"], out bool elOn) && elOn,
            EventLogSource = string.IsNullOrWhiteSpace(monSec["EventLogSource"]) ? "DomainGate" : monSec["EventLogSource"]!.Trim(),
            SyslogHost = monSec["SyslogHost"],
            SyslogPort = int.TryParse(monSec["SyslogPort"], out int sp) ? sp : 514,
            SyslogProtocol = string.IsNullOrWhiteSpace(monSec["SyslogProtocol"]) ? "Udp" : monSec["SyslogProtocol"]!.Trim()
        });
        services.AddSingleton<IAuditSink, WindowsEventLogAuditSink>();
        services.AddSingleton<IAuditSink, SyslogAuditSink>();

        var dbProvider = (configuration["Database:Provider"] ?? "Sqlite").Trim();
        var connStr = DbConnectionStringProtector.ResolveConnectionString(
            configuration["Database:ConnectionString"],
            dataDir,
            msg => Console.Error.WriteLine($"[DomainGate] WARNING: {msg}"));
        if (string.IsNullOrWhiteSpace(connStr))
        {
            Directory.CreateDirectory(dataDir);
            connStr = $"Data Source={Path.Combine(dataDir, "domaingate.db")}";
        }

        services.AddDbContext<DomainGateDbContext>(opt =>
        {
            switch (dbProvider.ToLowerInvariant())
            {
                case "sqlserver":
                    opt.UseSqlServer(connStr);
                    break;
                case "postgres":
                case "postgresql":
                    opt.UseNpgsql(connStr);
                    break;
                default:
                    opt.UseSqlite(connStr);
                    break;
            }
        });

        var adSec = configuration.GetSection("ActiveDirectory");
        var adOptions = new ActiveDirectoryOptions
        {
            Mode = adSec["Mode"] ?? "Local",
            DomainController = adSec["DomainController"] ?? string.Empty,
            Port = int.TryParse(adSec["Port"], out int p) ? p : 636,
            BaseDn = adSec["BaseDn"] ?? string.Empty,
            DefaultDomain = adSec["DefaultDomain"] ?? "CORP",
            DnsDomainName = adSec["DnsDomainName"] ?? "corp.local",
            BindUsername = adSec["BindUsername"],
            BindPassword = adSec["BindPassword"],
            UseKerberosServiceAccount = !bool.TryParse(adSec["UseKerberosServiceAccount"], out bool useKerb) || useKerb,
            ExtraPrivilegedGroups = adSec.GetSection("ExtraPrivilegedGroups").GetChildren()
                .Select(c => c.Value)
                .Where(v => !string.IsNullOrWhiteSpace(v))
                .Select(v => v!.Trim())
                .ToArray()
        };
        var adAdminSec = configuration.GetSection("DomainGate:AdAdminAuth");
        var adAdminOpts = new AdAdminAuthOptions
        {
            Enabled = bool.TryParse(adAdminSec["Enabled"], out bool adAdminEnabled) && adAdminEnabled,
            SuperAdminGroup = adAdminSec["SuperAdminGroup"],
            OperatorGroup = adAdminSec["OperatorGroup"],
            AuditorGroup = adAdminSec["AuditorGroup"]
        };

        // SECURITY: Automatically include any mapped AD Admin Console groups in ExtraPrivilegedGroups
        // so Operators can never issue login invites or modify factors for console-privileged AD accounts.
        if (adAdminOpts.Enabled)
        {
            var merged = new HashSet<string>(adOptions.ExtraPrivilegedGroups, StringComparer.OrdinalIgnoreCase);
            if (!string.IsNullOrWhiteSpace(adAdminOpts.SuperAdminGroup)) merged.Add(adAdminOpts.SuperAdminGroup.Trim());
            if (!string.IsNullOrWhiteSpace(adAdminOpts.OperatorGroup)) merged.Add(adAdminOpts.OperatorGroup.Trim());
            if (!string.IsNullOrWhiteSpace(adAdminOpts.AuditorGroup)) merged.Add(adAdminOpts.AuditorGroup.Trim());
            adOptions.ExtraPrivilegedGroups = merged.ToArray();
        }

        services.AddSingleton(adOptions);
        services.AddSingleton(adAdminOpts);

        bool allowPrivWebApp = bool.TryParse(
            configuration["DomainGate:Security:AllowPrivilegedWebAppAuthenticators"], out bool apwa) && apwa;
        bool allowInsecureRelay = bool.TryParse(
            configuration["DomainGate:Relay:AllowInsecureHttpForDevelopment"], out bool aih) && aih;
        bool pwaHostedSeparately = IsSeparatePwaOrigin(
            configuration["DomainGate:Relay:Url"],
            configuration["DomainGate:Relay:PwaOrigin"],
            allowInsecureRelay);
        var securityOptions = new DomainGate.Core.Models.DomainGateSecurityOptions
        {
            AllowPrivilegedWebAppAuthenticators = allowPrivWebApp,
            PwaHostedSeparately = pwaHostedSeparately
        };
        services.AddSingleton(securityOptions);

        services.AddSingleton(new RelayKeyStore(dataDir));
        services.AddSingleton<IDomainCanonicalizer, ActiveDirectoryDomainCanonicalizer>();

        if (adOptions.Mode.Equals("Ldaps", StringComparison.OrdinalIgnoreCase)
            || adOptions.Mode.Equals("LdapKerberos", StringComparison.OrdinalIgnoreCase))
        {
            services.AddScoped<IActiveDirectoryService, LdapActiveDirectoryService>();
        }
        else if (adOptions.Mode.Equals("Local", StringComparison.OrdinalIgnoreCase))
        {
            services.AddScoped<IActiveDirectoryService, LocalDirectoryService>();
        }
        else
        {
            throw new InvalidOperationException($"Unsupported ActiveDirectory:Mode '{adOptions.Mode}'. Use 'Ldaps', 'LdapKerberos', or 'Local'.");
        }

        services.AddScoped<IUserRepository, UserRepository>();
        services.AddScoped<IPushChallengeRepository, PushChallengeRepository>();
        services.AddScoped<IMachineRepository, MachineRepository>();
        services.AddScoped<IPolicyRepository, PolicyRepository>();
        services.AddScoped<ITrustedMachineSessionRepository, TrustedMachineSessionRepository>();
        services.AddScoped<IAuditRepository, AuditRepository>();
        services.AddScoped<IAuditLogger, CompositeAuditLogger>();

        services.AddScoped<IMfaFactorProvider, TotpFactorProvider>();
        services.AddScoped<IMfaFactorProvider, RecoveryCodeFactorProvider>();
        services.AddScoped<IPolicyEngine>(sp => new PolicyEngine(
            sp.GetRequiredService<IUserRepository>(),
            sp.GetRequiredService<IPolicyRepository>(),
            sp.GetRequiredService<IActiveDirectoryService>(),
            sp.GetRequiredService<IAuditLogger>(),
            sp.GetRequiredService<IDomainCanonicalizer>(),
            sp.GetRequiredService<ITrustedMachineSessionRepository>(),
            adOptions.ExtraPrivilegedGroups,
            sp.GetRequiredService<DomainGate.Core.Models.DomainGateSecurityOptions>()));
        services.AddScoped<MfaOrchestrator>();
        services.AddScoped<EnrollmentService>();
        services.AddScoped<MachineRegistrationService>();

        return services;
    }

    public static bool IsSeparatePwaOrigin(string? relayUrl, string? pwaOrigin, bool allowInsecureHttpForDevelopment = false)
    {
        if (string.IsNullOrWhiteSpace(relayUrl) || string.IsNullOrWhiteSpace(pwaOrigin))
            return false;

        if (!Uri.TryCreate(relayUrl.Trim(), UriKind.Absolute, out var rUri) ||
            !Uri.TryCreate(pwaOrigin.Trim(), UriKind.Absolute, out var pUri))
            return false;

        bool validRelayScheme = rUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase)
            || (allowInsecureHttpForDevelopment && rUri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase));
        bool validPwaScheme = pUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase)
            || (allowInsecureHttpForDevelopment && pUri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase));

        if (!validRelayScheme || !validPwaScheme)
            return false;

        return !string.Equals(pUri.Host, rUri.Host, StringComparison.OrdinalIgnoreCase);
    }
}
