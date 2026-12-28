using DomainGate.Core.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace DomainGate.Infrastructure.Persistence;

public sealed class DomainGateDbContext : DbContext
{
    public DomainGateDbContext(DbContextOptions<DomainGateDbContext> options) : base(options) { }

    public DbSet<UserAccount> Users => Set<UserAccount>();
    public DbSet<TotpEnrollment> TotpEnrollments => Set<TotpEnrollment>();
    public DbSet<PushDevice> PushDevices => Set<PushDevice>();
    public DbSet<PushChallenge> PushChallenges => Set<PushChallenge>();
    public DbSet<RecoveryCode> RecoveryCodes => Set<RecoveryCode>();
    public DbSet<RegisteredMachine> RegisteredMachines => Set<RegisteredMachine>();
    public DbSet<DomainPolicyRule> PolicyRules => Set<DomainPolicyRule>();
    public DbSet<AuditEvent> AuditEvents => Set<AuditEvent>();
    public DbSet<ConsumedDecisionToken> ConsumedDecisionTokens => Set<ConsumedDecisionToken>();
    public DbSet<TrustedMachineSession> TrustedMachineSessions => Set<TrustedMachineSession>();
    public DbSet<AdminAccount> AdminAccounts => Set<AdminAccount>();
    public DbSet<AdminSession> AdminSessions => Set<AdminSession>();
    public DbSet<SelfServiceSession> SelfServiceSessions => Set<SelfServiceSession>();
    public DbSet<RateLimitEvent> RateLimitEvents => Set<RateLimitEvent>();
    public DbSet<RateLimitCounter> RateLimitCounters => Set<RateLimitCounter>();
    public DbSet<UserMachineLockout> UserMachineLockouts => Set<UserMachineLockout>();
    public DbSet<RelayIdentityKey> RelayIdentityKeys => Set<RelayIdentityKey>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<UserAccount>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).ValueGeneratedNever();
            e.Property(x => x.Domain).HasMaxLength(64).IsRequired();
            e.Property(x => x.SamAccountName).HasMaxLength(128).IsRequired();
            e.Property(x => x.UserPrincipalName).HasMaxLength(256);
            e.Property(x => x.DisplayName).HasMaxLength(256);
            e.HasIndex(x => new { x.Domain, x.SamAccountName }).IsUnique();
        });

        modelBuilder.Entity<TotpEnrollment>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).ValueGeneratedNever();
            e.Property(x => x.Label).HasMaxLength(128).IsRequired();
            e.Property(x => x.HashAlgorithm).HasMaxLength(16).IsRequired();
            e.HasOne(x => x.User)
                .WithMany(u => u.TotpEnrollments)
                .HasForeignKey(x => x.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<PushDevice>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).ValueGeneratedNever();
            e.Property(x => x.DeviceName).HasMaxLength(128).IsRequired();
            e.Property(x => x.PublicKeySpkiPem).HasMaxLength(2048).IsRequired();
            e.Property(x => x.EncryptionPublicKeySpkiPem).HasMaxLength(2048);
            e.Property(x => x.RelayRoutingId).HasMaxLength(64).IsRequired();
            e.Property(x => x.Platform).HasMaxLength(32).IsRequired();
            e.Property(x => x.WebAuthnCredentialId).HasMaxLength(256);
            e.Property(x => x.WebAuthnRpId).HasMaxLength(256);
            e.Property(x => x.WebAuthnOrigin).HasMaxLength(256);
            e.Property(x => x.ApprovalStatus).HasMaxLength(32).IsRequired();
            e.Property(x => x.ApprovedByAdmin).HasMaxLength(128);
            e.Property(x => x.SigningKeyFingerprint).HasMaxLength(64);
            e.HasOne(x => x.User)
                .WithMany(u => u.PushDevices)
                .HasForeignKey(x => x.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<PushChallenge>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).ValueGeneratedNever();
            e.Property(x => x.MachineName).HasMaxLength(128).IsRequired();
            e.Property(x => x.ClientIp).HasMaxLength(64);
            e.Property(x => x.MatchNumber).HasMaxLength(8).IsRequired();
            e.Property(x => x.MatchNumberChoicesCsv).HasMaxLength(32);
            e.Property(x => x.ChallengeNonce).HasMaxLength(128).IsRequired();
            e.Property(x => x.CorrelationId).HasMaxLength(64);
            e.HasIndex(x => new { x.UserId, x.Status, x.ExpiresAtUtc });
            e.HasOne(x => x.User)
                .WithMany()
                .HasForeignKey(x => x.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<RecoveryCode>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).ValueGeneratedNever();
            e.Property(x => x.CodeHash).HasMaxLength(512).IsRequired();
            e.HasOne(x => x.User)
                .WithMany(u => u.RecoveryCodes)
                .HasForeignKey(x => x.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<RegisteredMachine>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).ValueGeneratedNever();
            e.Property(x => x.MachineName).HasMaxLength(128).IsRequired();
            e.Property(x => x.Domain).HasMaxLength(64).IsRequired();
            e.Property(x => x.ApiKeyPrefix).HasMaxLength(24).IsRequired();
            e.Property(x => x.ClientCertThumbprint).HasMaxLength(128);
            e.HasIndex(x => new { x.Domain, x.MachineName }).IsUnique();
            e.HasIndex(x => x.ApiKeyPrefix).IsUnique();
            e.HasIndex(x => x.ClientCertThumbprint);
        });

        modelBuilder.Entity<DomainPolicyRule>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).ValueGeneratedNever();
            e.Property(x => x.Name).HasMaxLength(128).IsRequired();
            e.Property(x => x.TargetAdGroup).HasMaxLength(256).IsRequired();
            e.Property(x => x.TargetOuDn).HasMaxLength(512);
            e.HasIndex(x => new { x.IsEnabled, x.Priority });
        });

        modelBuilder.Entity<AuditEvent>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.CorrelationId).HasMaxLength(64);
            e.Property(x => x.EventType).HasMaxLength(64).IsRequired();
            e.Property(x => x.Outcome).HasMaxLength(64).IsRequired();
            e.Property(x => x.Domain).HasMaxLength(64);
            e.Property(x => x.Username).HasMaxLength(128);
            e.Property(x => x.MachineName).HasMaxLength(128);
            e.Property(x => x.ClientIp).HasMaxLength(64);
            e.Property(x => x.FactorUsed).HasMaxLength(32);
            e.Property(x => x.Detail).HasMaxLength(512);
            e.HasIndex(x => x.TimestampUtc);
            e.HasIndex(x => new { x.Username, x.TimestampUtc });
        });

        modelBuilder.Entity<ConsumedDecisionToken>(e =>
        {
            e.HasKey(x => x.Nonce);
            e.Property(x => x.Nonce).HasMaxLength(64).ValueGeneratedNever();
            e.HasIndex(x => x.ExpiresAtUtc);
        });

        modelBuilder.Entity<TrustedMachineSession>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).ValueGeneratedNever();
            e.Property(x => x.MachineName).HasMaxLength(128).IsRequired();
            e.HasIndex(x => new { x.UserId, x.MachineName }).IsUnique();
            e.HasIndex(x => x.TrustedUntilUtc);
            e.HasOne(x => x.User)
                .WithMany()
                .HasForeignKey(x => x.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<AdminAccount>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).ValueGeneratedNever();
            e.Property(x => x.Username).HasMaxLength(128).IsRequired();
            e.HasIndex(x => x.Username).IsUnique();
        });

        modelBuilder.Entity<AdminSession>(e =>
        {
            e.HasKey(x => x.TokenHash);
            e.Property(x => x.TokenHash).HasMaxLength(128).ValueGeneratedNever();
            e.Property(x => x.Username).HasMaxLength(128).IsRequired();
            e.Property(x => x.Role).HasMaxLength(32).IsRequired();
            e.HasIndex(x => x.AdminId);
            e.HasIndex(x => x.ExpiresAtUtc);
        });

        modelBuilder.Entity<SelfServiceSession>(e =>
        {
            e.HasKey(x => x.TokenHash);
            e.Property(x => x.TokenHash).HasMaxLength(128).ValueGeneratedNever();
            e.Property(x => x.Domain).HasMaxLength(64).IsRequired();
            e.Property(x => x.SamAccountName).HasMaxLength(128).IsRequired();
            e.HasIndex(x => x.UserId);
            e.HasIndex(x => x.ExpiresAtUtc);
        });

        modelBuilder.Entity<RateLimitEvent>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).ValueGeneratedNever();
            e.Property(x => x.BucketKey).HasMaxLength(256).IsRequired();
            e.HasIndex(x => new { x.BucketKey, x.TimestampUtc });
            e.HasIndex(x => x.ExpiresAtUtc);
        });

        modelBuilder.Entity<RateLimitCounter>(e =>
        {
            e.HasKey(x => x.CounterKey);
            e.Property(x => x.CounterKey).HasMaxLength(300).ValueGeneratedNever();
            e.HasIndex(x => x.ExpiresAtUtc);
        });

        modelBuilder.Entity<UserMachineLockout>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).ValueGeneratedNever();
            e.Property(x => x.MachineName).HasMaxLength(128).IsRequired();
            e.HasIndex(x => new { x.UserId, x.MachineName }).IsUnique();
        });

        modelBuilder.Entity<RelayIdentityKey>(e =>
        {
            e.HasKey(x => x.KeyName);
            e.Property(x => x.KeyName).HasMaxLength(64).ValueGeneratedNever();
            e.Property(x => x.EncryptedPkcs8Base64).HasMaxLength(4096).IsRequired();
            e.Property(x => x.NonceBase64).HasMaxLength(64).IsRequired();
            e.Property(x => x.TagBase64).HasMaxLength(64).IsRequired();
            e.Property(x => x.PublicKeySpkiPem).HasMaxLength(2048).IsRequired();
        });

        // SQLite does not support native DateTimeOffset comparisons/ordering; store UTC timestamps as Unix ms integers on SQLite.
        if (Database.ProviderName == "Microsoft.EntityFrameworkCore.Sqlite")
        {
            var dtoConverter = new ValueConverter<DateTimeOffset, long>(
                v => v.ToUnixTimeMilliseconds(),
                v => DateTimeOffset.FromUnixTimeMilliseconds(v));
            var nullableDtoConverter = new ValueConverter<DateTimeOffset?, long?>(
                v => v.HasValue ? v.Value.ToUnixTimeMilliseconds() : null,
                v => v.HasValue ? DateTimeOffset.FromUnixTimeMilliseconds(v.Value) : null);

            foreach (var entityType in modelBuilder.Model.GetEntityTypes())
            {
                foreach (var prop in entityType.GetProperties())
                {
                    if (prop.ClrType == typeof(DateTimeOffset))
                        prop.SetValueConverter(dtoConverter);
                    else if (prop.ClrType == typeof(DateTimeOffset?))
                        prop.SetValueConverter(nullableDtoConverter);
                }
            }
        }
    }
}
