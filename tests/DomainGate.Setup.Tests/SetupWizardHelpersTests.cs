using DomainGate.Setup.Core.Models;
using DomainGate.Setup.Core.Services;
using Xunit;

namespace DomainGate.Setup.Tests;

public sealed class SetupWizardHelpersTests
{
    [Fact]
    public void MaskSecrets_RedactsDbPasswordsAndHaKey()
    {
        string haKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        string raw = $"Connecting with Server=sql01;Password=SuperSecret!99;Pwd=OtherPass; and key {haKey}";
        string masked = SetupWizardHelpers.MaskSecrets(raw, haKey);

        Assert.DoesNotContain("SuperSecret!99", masked);
        Assert.DoesNotContain("OtherPass", masked);
        Assert.DoesNotContain(haKey, masked);
        Assert.Contains("Password=***REDACTED***", masked);
        Assert.Contains("***REDACTED_HA_KEY***", masked);
    }

    [Fact]
    public void ValidateStep_RejectsInvalidInputsAcrossSteps1To3()
    {
        var bad = new WizardInstallOptions
        {
            InstallDirectory = "",
            AdMode = "Ldaps",
            DomainControllerFqdn = "bad host!",
            LdapsPort = 70000,
            BaseDn = "invalid-dn",
            NetBiosDomain = "",
            ListenFqdn = "bad host!",
            Port = 0,
            CreateLabSelfSignedCert = false,
            TlsCertThumbprint = "",
            AdminAllowedCidrs = "10.0.0.0/99",
            DatabaseProvider = "SqlServer",
            DatabaseConnectionString = "",
            InstallWindowsService = true,
            ServiceAccount = @"CORP\gmsa-waytoolongname123$",
            ProvisionGmsa = true,
            BootstrapAdminUser = ""
        };

        Assert.True(SetupWizardHelpers.ValidateStep(1, bad).Count >= 4);
        Assert.True(SetupWizardHelpers.ValidateStep(2, bad).Count >= 5);
        Assert.True(SetupWizardHelpers.ValidateStep(3, bad).Count >= 2);
    }

    [Fact]
    public void ExportAndLoadAnswerFile_StripsSecretsAndLoadsHaKeyFromFile()
    {
        var opt = new WizardInstallOptions
        {
            ListenFqdn = "mfa.corp.local",
            Port = 8443,
            CreateLabSelfSignedCert = true,
            DatabaseProvider = "SqlServer",
            DatabaseConnectionString = "Server=sql01;Database=DomainGate;User Id=dg;Password=LeakMeNot!123;",
            HaMasterKeyBase64 = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            ServiceAccount = @"CORP\gmsa-domaingate$",
            ProvisionGmsa = true
        };

        string json = SetupWizardHelpers.ExportSanitizedAnswerFileJson(opt);
        Assert.DoesNotContain("LeakMeNot!123", json);
        Assert.DoesNotContain("BBBBBBBBBBBBBBBB", json);

        string tempDir = Path.Combine(Path.GetTempPath(), "DG_AnswerTest_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        try
        {
            string ansPath = Path.Combine(tempDir, "answers.json");
            string keyPath = Path.Combine(tempDir, "ha.key");
            File.WriteAllText(ansPath, json);
            File.WriteAllText(keyPath, "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=");

            var loaded = SetupWizardHelpers.LoadAnswerFile(ansPath, keyPath);
            Assert.Equal("mfa.corp.local", loaded.ListenFqdn);
            Assert.Equal("CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=", loaded.HaMasterKeyBase64);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void DefaultSqlServerConnectionString_UsesIntegratedSecurityAndNoPassword()
    {
        string cs = SetupWizardHelpers.DefaultSqlServerConnectionString("dc01.corp.local");
        Assert.Contains("Integrated Security=True", cs);
        Assert.False(SetupWizardHelpers.HasPlaintextDbPassword(cs));
    }

    [Fact]
    public void ValidateStep_RejectsRedactedDbPassword_AndAcceptsOverrides()
    {
        var opt = new WizardInstallOptions
        {
            ListenFqdn = "node2.corp.local",
            Port = 8443,
            CreateLabSelfSignedCert = true,
            DatabaseProvider = "SqlServer",
            DatabaseConnectionString = "Server=sql01;Database=DomainGate;Password=***REDACTED***;"
        };

        var errs = SetupWizardHelpers.ValidateStep(2, opt);
        Assert.Contains(errs, e => e.Contains("***REDACTED***") && e.Contains("--db-connstr-file"));

        string tempDir = Path.Combine(Path.GetTempPath(), "DG_OverrideTest_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        try
        {
            string ansPath = Path.Combine(tempDir, "answers.json");
            string dbPath = Path.Combine(tempDir, "db.txt");
            File.WriteAllText(ansPath, SetupWizardHelpers.ExportSanitizedAnswerFileJson(opt));
            File.WriteAllText(dbPath, "Server=sql01;Database=DomainGate;Integrated Security=True;Encrypt=True;");

            var loaded = SetupWizardHelpers.LoadAnswerFile(ansPath, dbConnStrFilePath: dbPath, tlsThumbprintOverride: "aa:bb:cc:dd");
            Assert.Equal("Server=sql01;Database=DomainGate;Integrated Security=True;Encrypt=True;", loaded.DatabaseConnectionString);
            Assert.Equal("AABBCCDD", loaded.TlsCertThumbprint);
            Assert.False(loaded.CreateLabSelfSignedCert);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }
}
