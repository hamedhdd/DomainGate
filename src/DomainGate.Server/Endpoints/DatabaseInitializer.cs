using System.Security.Cryptography;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace DomainGate.Server.Endpoints;

public static class DatabaseInitializer
{
    public static async Task InitializeAsync(IServiceProvider services, IConfiguration configuration, ILogger logger)
    {
        using var scope = services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DomainGateDbContext>();
        var hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();

        await db.Database.EnsureCreatedAsync();

        if (db.Database.IsSqlite())
        {
            await db.Database.ExecuteSqlRawAsync("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;");
        }

        if (!await db.PolicyRules.AnyAsync())
        {
            db.PolicyRules.Add(new DomainPolicyRule
            {
                Name = "Default Domain MFA",
                Priority = 100,
                TargetAdGroup = "*",
                RequireForLogon = true,
                RequireForUnlock = true,
                RequireForRdp = true,
                RequireForUac = true,
                AllowUnenrolledGrace = false,
                BypassBreakGlass = true,
                FailBehavior = FailBehavior.FailClosed,
                IsEnabled = true
            });
            await db.SaveChangesAsync();
            logger.LogInformation("Seeded default fail-closed domain MFA policy rule.");
        }

        if (!await db.AdminAccounts.AnyAsync())
        {
            string username = (configuration["DomainGate:BootstrapAdminUser"] ?? "admin").Trim().ToLowerInvariant();
            string? configuredPassword = configuration["DomainGate:BootstrapAdminPassword"]
                ?? Environment.GetEnvironmentVariable("DOMAINGATE_ADMIN_PASSWORD");

            bool generated = string.IsNullOrWhiteSpace(configuredPassword);
            string password = generated
                ? "DG-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant()
                : configuredPassword!;

            db.AdminAccounts.Add(new AdminAccount
            {
                Username = username,
                PasswordHash = hasher.Hash(password),
                Role = "SuperAdmin",
                IsActive = true
            });
            await db.SaveChangesAsync();

            if (generated)
            {
                string bootstrapPath = Path.Combine(AppContext.BaseDirectory, "data", "initial-admin-password.txt");
                Directory.CreateDirectory(Path.GetDirectoryName(bootstrapPath)!);
                await File.WriteAllTextAsync(bootstrapPath, $"Username: {username}{Environment.NewLine}InitialPassword: {password}{Environment.NewLine}Delete this file after logging in and changing the password.{Environment.NewLine}");
                logger.LogWarning("Provisioned initial admin account '{Username}'. One-time password written to '{Path}'. Delete after first login.", username, bootstrapPath);
            }
            else
            {
                logger.LogInformation("Provisioned initial admin account '{Username}' from environment/configuration.", username);
            }
        }
    }
}
