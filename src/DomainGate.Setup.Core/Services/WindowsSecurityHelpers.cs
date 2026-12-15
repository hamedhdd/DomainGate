using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace DomainGate.Setup.Core.Services;

/// <summary>
/// Resolves Windows service accounts (including gMSAs and deterministic NT SERVICE\&lt;name&gt; virtual accounts)
/// to SecurityIdentifiers even prior to Windows Service registration.
/// </summary>
public static class ServiceAccountSidResolver
{
    public static bool IsSystemAccount(string? serviceAccount) =>
        string.IsNullOrWhiteSpace(serviceAccount)
        || serviceAccount.Trim().Equals("LocalSystem", StringComparison.OrdinalIgnoreCase)
        || serviceAccount.Trim().Equals(@"NT AUTHORITY\SYSTEM", StringComparison.OrdinalIgnoreCase);

    public static bool IsSharedNetworkService(string? serviceAccount) =>
        !string.IsNullOrWhiteSpace(serviceAccount)
        && (serviceAccount.Trim().Equals(@"NT AUTHORITY\NetworkService", StringComparison.OrdinalIgnoreCase)
            || serviceAccount.Trim().Equals(@"NT AUTHORITY\NETWORK SERVICE", StringComparison.OrdinalIgnoreCase)
            || serviceAccount.Trim().Equals("NetworkService", StringComparison.OrdinalIgnoreCase));

    public static bool IsPasswordlessServiceAccount(string? serviceAccount)
    {
        if (string.IsNullOrWhiteSpace(serviceAccount)) return true;
        string s = serviceAccount.Trim();
        return IsSystemAccount(s)
            || IsSharedNetworkService(s)
            || s.Equals(@"NT AUTHORITY\LocalService", StringComparison.OrdinalIgnoreCase)
            || s.StartsWith(@"NT SERVICE\", StringComparison.OrdinalIgnoreCase)
            || s.EndsWith('$'); // Group Managed Service Account (gMSA)
    }

    /// <summary>
    /// Computes the deterministic Windows Service SID (S-1-5-80-...) for NT SERVICE\&lt;ServiceName&gt;
    /// using the documented SHA-1 over uppercase UTF-16LE service name algorithm (matches sc.exe showsid).
    /// </summary>
    public static SecurityIdentifier ComputeVirtualServiceSid(string serviceName)
    {
        if (string.IsNullOrWhiteSpace(serviceName))
            throw new ArgumentException("Service name is required.", nameof(serviceName));

        byte[] utf16Upper = Encoding.Unicode.GetBytes(serviceName.Trim().ToUpperInvariant());
        byte[] sha1 = SHA1.HashData(utf16Upper);
        var parts = new uint[5];
        for (int i = 0; i < 5; i++)
            parts[i] = BitConverter.ToUInt32(sha1, i * 4);

        return new SecurityIdentifier($"S-1-5-80-{parts[0]}-{parts[1]}-{parts[2]}-{parts[3]}-{parts[4]}");
    }

    public static SecurityIdentifier? TryResolve(string? serviceAccount)
    {
        if (string.IsNullOrWhiteSpace(serviceAccount))
            return new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);

        string trimmed = serviceAccount.Trim();
        if (IsSystemAccount(trimmed))
            return new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);

        if (trimmed.StartsWith(@"NT SERVICE\", StringComparison.OrdinalIgnoreCase))
        {
            string svcName = trimmed[@"NT SERVICE\".Length..].Trim();
            if (!string.IsNullOrWhiteSpace(svcName))
                return ComputeVirtualServiceSid(svcName);
        }

        try
        {
            return (SecurityIdentifier)new NTAccount(trimmed).Translate(typeof(SecurityIdentifier));
        }
        catch (IdentityNotMappedException)
        {
            return null;
        }
        catch (SystemException)
        {
            return null;
        }
    }
}

/// <summary>
/// Hardens NTFS permissions on both the DomainGate install root (preventing DLL hijacking / config tampering
/// from inherited C:\ Authenticated Users / Users ACEs) and the sensitive data\ vault folder.
/// </summary>
public static class NtfsAclHardener
{
    public static void HardenInstallDirectory(string installDir, string serviceAccount, List<string> warnings)
    {
        ApplyProtectedAcl(installDir, serviceAccount, FileSystemRights.ReadAndExecute, "ReadAndExecute", warnings);
    }

    public static void HardenDataDirectory(string dataDir, string serviceAccount, List<string> warnings)
    {
        ApplyProtectedAcl(dataDir, serviceAccount, FileSystemRights.Modify, "Modify", warnings);
    }

    private static void ApplyProtectedAcl(
        string directoryPath,
        string serviceAccount,
        FileSystemRights serviceRights,
        string serviceRightsLabel,
        List<string> warnings)
    {
        if (!Directory.Exists(directoryPath))
            Directory.CreateDirectory(directoryPath);
        var dirInfo = new DirectoryInfo(directoryPath);
        var sec = dirInfo.GetAccessControl();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        foreach (FileSystemAccessRule rule in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            sec.RemoveAccessRule(rule);

        var flags = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        sec.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl, flags, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl, flags, PropagationFlags.None, AccessControlType.Allow));

        if (!ServiceAccountSidResolver.IsSystemAccount(serviceAccount))
        {
            var sid = ServiceAccountSidResolver.TryResolve(serviceAccount);
            if (sid is not null)
            {
                sec.AddAccessRule(new FileSystemAccessRule(
                    sid, serviceRights, flags, PropagationFlags.None, AccessControlType.Allow));
            }
            else
            {
                warnings.Add($"Could not resolve service account '{serviceAccount}' to a Windows SID; grant {serviceRightsLabel} on '{directoryPath}' manually after provisioning the gMSA.");
            }
        }

        dirInfo.SetAccessControl(sec);
    }
}

/// <summary>
/// Seals a 32-byte HA cluster master key directly into ACL-protected data\master.key.dpapi
/// using the exact DPAPI LocalMachine entropy expected by MasterKeyProvider (never plaintext registry Environment).
/// </summary>
public static class DpapiMasterKeySealer
{
    // Must match DomainGate.Infrastructure.Crypto.MasterKeyProvider.DpapiEntropy byte-for-byte
    private static readonly byte[] DpapiEntropy = Encoding.UTF8.GetBytes("DomainGate.MasterKey.v1");

    public static string SealToDataDirectory(string dataDirectory, string masterKeyBase64)
    {
        if (string.IsNullOrWhiteSpace(masterKeyBase64))
            throw new ArgumentException("Master key Base64 value is required.", nameof(masterKeyBase64));

        byte[] rawKey;
        try
        {
            rawKey = Convert.FromBase64String(masterKeyBase64.Trim());
        }
        catch (FormatException ex)
        {
            throw new ArgumentException("HA cluster master key must be valid Base64.", nameof(masterKeyBase64), ex);
        }

        try
        {
            if (rawKey.Length != 32)
                throw new ArgumentException("HA cluster master key must decode to exactly 32 bytes (256-bit).", nameof(masterKeyBase64));

            Directory.CreateDirectory(dataDirectory);
            byte[] protectedBytes = ProtectedData.Protect(rawKey, DpapiEntropy, DataProtectionScope.LocalMachine);
            string keyFilePath = Path.Combine(dataDirectory, "master.key.dpapi");
            File.WriteAllBytes(keyFilePath, protectedBytes);
            return keyFilePath;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rawKey);
        }
    }
}
