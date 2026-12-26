using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

using System.ServiceProcess;
using DomainGate.Setup.Core.Interfaces;
using Microsoft.Win32;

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
        ApplyProtectedAcl(installDir, serviceAccount, FileSystemRights.ReadAndExecute, "ReadAndExecute", warnings, skipSubdirectoryName: "data");
    }

    public static void HardenDataDirectory(string dataDir, string serviceAccount, List<string> warnings)
    {
        ApplyProtectedAcl(dataDir, serviceAccount, FileSystemRights.Modify, "Modify", warnings, skipSubdirectoryName: null);
    }

    private static void ApplyProtectedAcl(
        string directoryPath,
        string serviceAccount,
        FileSystemRights serviceRights,
        string serviceRightsLabel,
        List<string> warnings,
        string? skipSubdirectoryName)
    {
        if (!Directory.Exists(directoryPath))
            Directory.CreateDirectory(directoryPath);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        bool isElevated = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);

        var dirInfo = new DirectoryInfo(directoryPath);
        var sec = dirInfo.GetAccessControl();
        if (isElevated)
        {
            sec.SetOwner(adminsSid);
        }
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        foreach (FileSystemAccessRule rule in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            sec.RemoveAccessRule(rule);

        var flags = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        sec.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl, flags, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(
            adminsSid,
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

        // Reset ownership and strip explicit ACLs on all child files/subdirectories so pre-created items
        // cannot retain non-admin ownership or custom ACEs and instead inherit cleanly from the hardened root.
        ResetChildrenToInherit(dirInfo, adminsSid, isElevated, skipSubdirectoryName, warnings);
    }

    private static void ResetChildrenToInherit(
        DirectoryInfo parent,
        SecurityIdentifier adminsSid,
        bool isElevated,
        string? skipSubdirectoryName,
        List<string> warnings)
    {
        try
        {
            foreach (var file in parent.EnumerateFiles())
            {
                try
                {
                    var fSec = file.GetAccessControl();
                    if (isElevated)
                        fSec.SetOwner(adminsSid);
                    fSec.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);
                    foreach (FileSystemAccessRule rule in fSec.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier)))
                        fSec.RemoveAccessRule(rule);
                    file.SetAccessControl(fSec);
                }
                catch (Exception ex)
                {
                    warnings.Add($"Could not reset owner/ACL inheritance on '{file.FullName}': {ex.Message}");
                }
            }

            foreach (var sub in parent.EnumerateDirectories())
            {
                if (!string.IsNullOrWhiteSpace(skipSubdirectoryName)
                    && sub.Name.Equals(skipSubdirectoryName, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                try
                {
                    var dSec = sub.GetAccessControl();
                    if (isElevated)
                        dSec.SetOwner(adminsSid);
                    dSec.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);
                    foreach (FileSystemAccessRule rule in dSec.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier)))
                        dSec.RemoveAccessRule(rule);
                    sub.SetAccessControl(dSec);
                }
                catch (Exception ex)
                {
                    warnings.Add($"Could not reset owner/ACL inheritance on '{sub.FullName}': {ex.Message}");
                }

                ResetChildrenToInherit(sub, adminsSid, isElevated, skipSubdirectoryName: null, warnings);
            }
        }
        catch (Exception ex)
        {
            warnings.Add($"Could not enumerate children under '{parent.FullName}' for ACL inheritance reset: {ex.Message}");
        }
    }
}

/// <summary>
/// Reads and removes legacy plaintext DOMAINGATE_MASTER_KEY_B64 entries from a Windows Service's
/// Registry Environment value (HKLM\SYSTEM\CurrentControlSet\Services\&lt;ServiceName&gt;).
/// </summary>
public sealed class WindowsServiceRegistryKeyStore : IServiceRegistryKeyStore
{
    private const string Prefix = "DOMAINGATE_MASTER_KEY_B64=";

    public string? TryReadLegacyMasterKey(string serviceName)
    {
        try
        {
            using var svcKey = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{serviceName}", writable: false);
            if (svcKey?.GetValue("Environment") is string[] lines)
            {
                foreach (string line in lines)
                {
                    if (line.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
                        return line[Prefix.Length..].Trim();
                }
            }
        }
        catch
        {
            // Service key absent or inaccessible
        }
        return null;
    }

    public bool RemoveLegacyMasterKey(string serviceName)
    {
        using var svcKey = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{serviceName}", writable: true);
        if (svcKey?.GetValue("Environment") is not string[] existing || existing.Length == 0)
            return false;

        var filtered = existing
            .Where(line => !line.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
            .ToArray();

        if (filtered.Length == existing.Length)
            return false;

        if (filtered.Length == 0)
            svcKey.DeleteValue("Environment", throwOnMissingValue: false);
        else
            svcKey.SetValue("Environment", filtered, RegistryValueKind.MultiString);

        return true;
    }
}

/// <summary>
/// Inspects and stops Windows Services via ServiceController, waiting until the process fully stops
/// and releases executable/DLL file handles before upgrade binaries are copied.
/// </summary>
public sealed class WindowsServiceLifecycle(IProcessRunner runner) : IWindowsServiceLifecycle
{
    public bool ServiceExists(string serviceName) =>
        ServiceController.GetServices().Any(s => s.ServiceName.Equals(serviceName, StringComparison.OrdinalIgnoreCase));

    public bool IsServiceRunning(string serviceName)
    {
        try
        {
            using var sc = new ServiceController(serviceName);
            return sc.Status is ServiceControllerStatus.Running
                or ServiceControllerStatus.StartPending
                or ServiceControllerStatus.ContinuePending
                or ServiceControllerStatus.Paused
                or ServiceControllerStatus.PausePending;
        }
        catch
        {
            return false;
        }
    }

    public bool IsServiceStopped(string serviceName)
    {
        try
        {
            using var sc = new ServiceController(serviceName);
            return sc.Status == ServiceControllerStatus.Stopped;
        }
        catch
        {
            return false;
        }
    }

    public ServiceConfigSnapshot? CaptureSnapshot(string serviceName)
    {
        try
        {
            using var svcKey = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{serviceName}", writable: false);
            if (svcKey is null)
                return null;

            string? account = svcKey.GetValue("ObjectName")?.ToString();
            string? binPath = svcKey.GetValue("ImagePath")?.ToString();
            int? sidType = svcKey.GetValue("ServiceSidType") is int st ? st : null;
            int? startVal = svcKey.GetValue("Start") is int sv ? sv : null;
            int delayedVal = svcKey.GetValue("DelayedAutostart") is int dv ? dv : 0;
            string? startType = startVal switch
            {
                2 when delayedVal == 1 => "delayed-auto",
                2 => "auto",
                3 => "demand",
                4 => "disabled",
                _ => null
            };
            return new ServiceConfigSnapshot(serviceName, account, binPath, sidType, startType);
        }
        catch
        {
            return null;
        }
    }

    public async Task<bool> StopAndWaitAsync(string serviceName, TimeSpan timeout, CancellationToken ct = default)
    {
        if (!ServiceExists(serviceName))
            return true;

        if (!IsServiceRunning(serviceName))
            return true;

        await runner.RunAsync("sc.exe", ["stop", serviceName], ct);

        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using var sc = new ServiceController(serviceName);
                sc.Refresh();
                if (sc.Status == ServiceControllerStatus.Stopped)
                {
                    // Brief grace window for kernel image section handles on .exe/.dll to release
                    await Task.Delay(350, ct);
                    return true;
                }
            }
            catch
            {
                return true;
            }
            await Task.Delay(250, ct);
        }

        return false;
    }

    public async Task<bool> StartAndVerifyRunningAsync(string serviceName, TimeSpan timeout, CancellationToken ct = default)
    {
        var startRes = await runner.RunAsync("sc.exe", ["start", serviceName], ct);
        if (startRes.ExitCode != 0 && !startRes.StandardOutput.Contains("1056")) // 1056 = already running
            return false;

        var deadline = DateTimeOffset.UtcNow + timeout;
        bool sawRunning = false;
        while (DateTimeOffset.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using var sc = new ServiceController(serviceName);
                sc.Refresh();
                if (sc.Status == ServiceControllerStatus.Running)
                {
                    sawRunning = true;
                    // Stability check: ensure the newly started process stays running and doesn't crash immediately on boot
                    await Task.Delay(1200, ct);
                    sc.Refresh();
                    return sc.Status == ServiceControllerStatus.Running;
                }
                if (sc.Status == ServiceControllerStatus.Stopped)
                {
                    // Crashed during startup before reaching Running
                    return false;
                }
            }
            catch
            {
                return false;
            }
            await Task.Delay(250, ct);
        }

        return sawRunning;
    }
}

public enum MasterKeyActionStatus
{
    None,
    Created,
    MatchedExisting,
    Overwritten,
    MigratedAndScrubbed,
    VerifiedMatchAndScrubbed,
    ForceScrubbed,
    Conflict,
    InvalidKey
}

public sealed record MasterKeyOperationResult(
    bool Succeeded,
    MasterKeyActionStatus Status,
    string Message,
    string? KeyFilePath = null);

/// <summary>
/// Safely seals, verifies, and migrates 32-byte HA cluster master keys in ACL-protected data\master.key.dpapi
/// using the exact DPAPI LocalMachine entropy expected by MasterKeyProvider (never silently overwriting an existing key
/// or deleting a legacy v1.3.0 Registry key before migrating/verifying it).
/// </summary>
public static class DpapiMasterKeySealer
{
    // Must match DomainGate.Infrastructure.Crypto.MasterKeyProvider.DpapiEntropy byte-for-byte
    private static readonly byte[] DpapiEntropy = Encoding.UTF8.GetBytes("DomainGate.MasterKey.v1");

    public static string GetKeyFilePath(string dataDirectory) =>
        Path.Combine(dataDirectory, "master.key.dpapi");

    public static bool TryDecodeMasterKey(string? base64, out byte[] rawKey)
    {
        rawKey = [];
        if (string.IsNullOrWhiteSpace(base64)) return false;
        try
        {
            byte[] decoded = Convert.FromBase64String(base64.Trim());
            if (decoded.Length != 32)
            {
                CryptographicOperations.ZeroMemory(decoded);
                return false;
            }
            rawKey = decoded;
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public static byte[]? TryUnprotectExistingKey(string dataDirectory)
    {
        string keyFile = GetKeyFilePath(dataDirectory);
        if (!File.Exists(keyFile)) return null;
        byte[] stored = File.ReadAllBytes(keyFile);
        return ProtectedData.Unprotect(stored, DpapiEntropy, DataProtectionScope.LocalMachine);
    }

    /// <summary>
    /// Runs ALL read-only master key checks (supplied HA key vs existing master.key.dpapi vs legacy v1.3.0 Registry key)
    /// BEFORE stopping a running DomainGateAuthServer service so any conflict aborts with zero downtime.
    /// </summary>
    public static MasterKeyOperationResult ValidateReadOnly(
        string dataDirectory,
        string serviceName,
        string? suppliedHaMasterKeyBase64,
        IServiceRegistryKeyStore registryKeyStore,
        bool forceOverwrite = false)
    {
        byte[]? suppliedKey = null;
        byte[]? fileKey = null;
        byte[]? legacyKey = null;
        try
        {
            if (!string.IsNullOrWhiteSpace(suppliedHaMasterKeyBase64))
            {
                if (!TryDecodeMasterKey(suppliedHaMasterKeyBase64, out suppliedKey))
                {
                    return new MasterKeyOperationResult(false, MasterKeyActionStatus.InvalidKey,
                        "HA cluster master key must be valid Base64 decoding to exactly 32 bytes (256-bit).");
                }
            }

            string? legacyB64 = registryKeyStore.TryReadLegacyMasterKey(serviceName);
            if (!string.IsNullOrWhiteSpace(legacyB64))
            {
                if (!TryDecodeMasterKey(legacyB64, out legacyKey))
                {
                    if (!forceOverwrite)
                    {
                        return new MasterKeyOperationResult(false, MasterKeyActionStatus.Conflict,
                            "Found a malformed legacy DOMAINGATE_MASTER_KEY_B64 entry in the service Registry; refusing to proceed without ForceOverwriteMasterKey.");
                    }
                }
            }

            string keyFile = GetKeyFilePath(dataDirectory);
            if (File.Exists(keyFile))
            {
                try
                {
                    fileKey = TryUnprotectExistingKey(dataDirectory);
                }
                catch (CryptographicException ex)
                {
                    if (!forceOverwrite && (suppliedKey is not null || legacyKey is not null))
                    {
                        return new MasterKeyOperationResult(false, MasterKeyActionStatus.Conflict,
                            $"Existing '{keyFile}' could not be decrypted via DPAPI ({ex.Message}). Refusing to overwrite or remove legacy Registry key without ForceOverwriteMasterKey.",
                            keyFile);
                    }
                }
            }

            if (fileKey is not null && suppliedKey is not null && !CryptographicOperations.FixedTimeEquals(fileKey, suppliedKey) && !forceOverwrite)
            {
                return new MasterKeyOperationResult(false, MasterKeyActionStatus.Conflict,
                    $"Refusing to overwrite '{keyFile}': it already contains a DIFFERENT master key. Overwriting it would make all existing TOTP seeds and machine HMAC keys unreadable. Leave the HA key blank to keep the existing key, provide the matching key, or explicitly enable ForceOverwriteMasterKey.",
                    keyFile);
            }

            if (fileKey is null && legacyKey is not null && suppliedKey is not null && !CryptographicOperations.FixedTimeEquals(legacyKey, suppliedKey) && !forceOverwrite)
            {
                return new MasterKeyOperationResult(false, MasterKeyActionStatus.Conflict,
                    "Refusing to write a new HA master key: this node has an active legacy v1.3.0 DOMAINGATE_MASTER_KEY_B64 in the service Registry with a DIFFERENT key. Leave the HA key blank to migrate it safely into data\\master.key.dpapi, provide the matching key, or explicitly enable ForceOverwriteMasterKey.",
                    keyFile);
            }

            if (fileKey is not null && legacyKey is not null && !CryptographicOperations.FixedTimeEquals(fileKey, legacyKey) && !forceOverwrite)
            {
                return new MasterKeyOperationResult(false, MasterKeyActionStatus.Conflict,
                    $"Key mismatch: '{keyFile}' and legacy service Registry DOMAINGATE_MASTER_KEY_B64 contain DIFFERENT master keys. Aborted before stopping the service to prevent domain-wide MFA lockout.",
                    keyFile);
            }

            return new MasterKeyOperationResult(true, MasterKeyActionStatus.None, "Read-only master key preflight passed.", keyFile);
        }
        finally
        {
            if (suppliedKey is not null) CryptographicOperations.ZeroMemory(suppliedKey);
            if (fileKey is not null) CryptographicOperations.ZeroMemory(fileKey);
            if (legacyKey is not null) CryptographicOperations.ZeroMemory(legacyKey);
        }
    }

    /// <summary>
    /// Backward-compatible strict seal that refuses to overwrite an existing differing key unless forceOverwrite=true.
    /// </summary>
    public static string SealToDataDirectory(string dataDirectory, string masterKeyBase64, bool forceOverwrite = false)
    {
        var res = SealOrVerify(dataDirectory, masterKeyBase64, forceOverwrite);
        if (!res.Succeeded)
            throw new InvalidOperationException(res.Message);
        return res.KeyFilePath!;
    }

    /// <summary>
    /// Seals masterKeyBase64 into data\master.key.dpapi if absent, returns MatchedExisting if identical to an existing
    /// key (idempotent re-run), or refuses with Conflict if an existing master.key.dpapi or legacy Registry key holds a
    /// different 32-byte key and forceOverwrite is false.
    /// </summary>
    public static MasterKeyOperationResult SealOrVerify(
        string dataDirectory,
        string masterKeyBase64,
        bool forceOverwrite = false,
        string? legacyRegistryKeyBase64 = null)
    {
        if (!TryDecodeMasterKey(masterKeyBase64, out byte[] suppliedKey))
        {
            return new MasterKeyOperationResult(false, MasterKeyActionStatus.InvalidKey,
                "HA cluster master key must be valid Base64 decoding to exactly 32 bytes (256-bit).");
        }

        byte[]? existingFileKey = null;
        byte[]? legacyRegKey = null;
        try
        {
            string keyFile = GetKeyFilePath(dataDirectory);

            if (File.Exists(keyFile))
            {
                try
                {
                    existingFileKey = TryUnprotectExistingKey(dataDirectory);
                }
                catch (CryptographicException ex)
                {
                    if (!forceOverwrite)
                    {
                        return new MasterKeyOperationResult(false, MasterKeyActionStatus.Conflict,
                            $"Existing '{keyFile}' could not be decrypted via DPAPI ({ex.Message}). Refusing to overwrite without ForceOverwriteMasterKey to prevent losing existing TOTP/HMAC secrets.",
                            keyFile);
                    }
                }

                if (existingFileKey is not null && CryptographicOperations.FixedTimeEquals(existingFileKey, suppliedKey))
                {
                    return new MasterKeyOperationResult(true, MasterKeyActionStatus.MatchedExisting,
                        $"Existing '{keyFile}' already holds the same HA cluster master key; preserved unchanged.", keyFile);
                }

                if (!forceOverwrite)
                {
                    return new MasterKeyOperationResult(false, MasterKeyActionStatus.Conflict,
                        $"Refusing to overwrite '{keyFile}': it already contains a DIFFERENT master key. Overwriting it would make all existing TOTP seeds and machine HMAC keys unreadable and lock out MFA sign-ins. Leave the HA master key field blank to keep the existing key, provide the matching key, or explicitly enable ForceOverwriteMasterKey if intentionally resetting this node.",
                        keyFile);
                }

                WriteProtectedKeyAndVerify(dataDirectory, keyFile, suppliedKey);
                return new MasterKeyOperationResult(true, MasterKeyActionStatus.Overwritten,
                    $"Force-overwrote '{keyFile}' with the newly supplied HA cluster master key. Any previously encrypted TOTP seeds or machine HMAC keys must be re-enrolled.",
                    keyFile);
            }

            // master.key.dpapi does not exist yet — guard against replacing an active legacy v1.3.0 Registry key with a different key!
            if (!string.IsNullOrWhiteSpace(legacyRegistryKeyBase64) && TryDecodeMasterKey(legacyRegistryKeyBase64, out legacyRegKey))
            {
                if (!CryptographicOperations.FixedTimeEquals(legacyRegKey, suppliedKey) && !forceOverwrite)
                {
                    return new MasterKeyOperationResult(false, MasterKeyActionStatus.Conflict,
                        "Refusing to write a new HA master key: this node has an active legacy v1.3.0 DOMAINGATE_MASTER_KEY_B64 in the Windows Service registry with a DIFFERENT key. Leave the HA key blank to migrate the existing v1.3.0 key safely into data\\master.key.dpapi, supply the matching key, or explicitly enable ForceOverwriteMasterKey.",
                        keyFile);
                }
            }

            WriteProtectedKeyAndVerify(dataDirectory, keyFile, suppliedKey);
            return new MasterKeyOperationResult(true, MasterKeyActionStatus.Created,
                $"Sealed HA cluster master key with Windows DPAPI into '{keyFile}'. Back up the Base64 HA key offline for peer HA nodes.",
                keyFile);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(suppliedKey);
            if (existingFileKey is not null) CryptographicOperations.ZeroMemory(existingFileKey);
            if (legacyRegKey is not null) CryptographicOperations.ZeroMemory(legacyRegKey);
        }
    }

    /// <summary>
    /// Safely migrates and removes a legacy v1.3.0 plaintext DOMAINGATE_MASTER_KEY_B64 from the service Registry:
    /// - If data\master.key.dpapi does not exist yet: seals the legacy key into data\master.key.dpapi, verifies it reads back identically, and ONLY THEN deletes the Registry value.
    /// - If data\master.key.dpapi already exists: deletes the Registry value ONLY when both keys match (constant-time), or when forceOverwrite=true; otherwise preserves the Registry value and fails before restarting the service.
    /// </summary>
    public static MasterKeyOperationResult MigrateAndScrubLegacyRegistryKey(
        string dataDirectory,
        string serviceName,
        IServiceRegistryKeyStore registryKeyStore,
        bool forceOverwrite = false)
    {
        string? legacyB64 = registryKeyStore.TryReadLegacyMasterKey(serviceName);
        if (string.IsNullOrWhiteSpace(legacyB64))
        {
            return new MasterKeyOperationResult(true, MasterKeyActionStatus.None, "No legacy plaintext registry master key found.");
        }

        if (!TryDecodeMasterKey(legacyB64, out byte[] legacyKey))
        {
            if (!forceOverwrite)
            {
                return new MasterKeyOperationResult(false, MasterKeyActionStatus.Conflict,
                    "Found a malformed legacy DOMAINGATE_MASTER_KEY_B64 entry in the service Registry; refusing to delete it automatically without ForceOverwriteMasterKey.");
            }

            registryKeyStore.RemoveLegacyMasterKey(serviceName);
            return new MasterKeyOperationResult(true, MasterKeyActionStatus.ForceScrubbed,
                "Removed malformed legacy DOMAINGATE_MASTER_KEY_B64 from service Registry (ForceOverwriteMasterKey).");
        }

        byte[]? existingFileKey = null;
        try
        {
            string keyFile = GetKeyFilePath(dataDirectory);
            if (!File.Exists(keyFile))
            {
                // Migrate legacy v1.3.0 plaintext registry key into DPAPI-sealed data\master.key.dpapi BEFORE deleting registry entry
                WriteProtectedKeyAndVerify(dataDirectory, keyFile, legacyKey);
                registryKeyStore.RemoveLegacyMasterKey(serviceName);
                return new MasterKeyOperationResult(true, MasterKeyActionStatus.MigratedAndScrubbed,
                    $"Migrated legacy v1.3.0 DOMAINGATE_MASTER_KEY_B64 into DPAPI-sealed '{keyFile}', verified roundtrip, and scrubbed plaintext value from service Registry.",
                    keyFile);
            }

            try
            {
                existingFileKey = TryUnprotectExistingKey(dataDirectory);
            }
            catch (CryptographicException ex)
            {
                if (!forceOverwrite)
                {
                    return new MasterKeyOperationResult(false, MasterKeyActionStatus.Conflict,
                        $"Could not decrypt existing '{keyFile}' ({ex.Message}) to verify against legacy Registry DOMAINGATE_MASTER_KEY_B64. Preserved Registry entry and aborted to prevent MFA lockout.",
                        keyFile);
                }
            }

            if (existingFileKey is not null && CryptographicOperations.FixedTimeEquals(existingFileKey, legacyKey))
            {
                registryKeyStore.RemoveLegacyMasterKey(serviceName);
                return new MasterKeyOperationResult(true, MasterKeyActionStatus.VerifiedMatchAndScrubbed,
                    $"Verified '{keyFile}' matches legacy Registry DOMAINGATE_MASTER_KEY_B64 and scrubbed plaintext Registry entry.",
                    keyFile);
            }

            if (!forceOverwrite)
            {
                return new MasterKeyOperationResult(false, MasterKeyActionStatus.Conflict,
                    $"Key mismatch: '{keyFile}' and legacy service Registry DOMAINGATE_MASTER_KEY_B64 contain DIFFERENT master keys. Preserved both and aborted before service restart to prevent domain-wide MFA lockout.",
                    keyFile);
            }

            registryKeyStore.RemoveLegacyMasterKey(serviceName);
            return new MasterKeyOperationResult(true, MasterKeyActionStatus.ForceScrubbed,
                $"Removed legacy Registry DOMAINGATE_MASTER_KEY_B64 after explicit ForceOverwriteMasterKey replacement in '{keyFile}'.",
                keyFile);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(legacyKey);
            if (existingFileKey is not null) CryptographicOperations.ZeroMemory(existingFileKey);
        }
    }

    private static void WriteProtectedKeyAndVerify(string dataDirectory, string keyFile, byte[] rawKey)
    {
        if (!Directory.Exists(dataDirectory))
            Directory.CreateDirectory(dataDirectory);

        byte[] protectedBytes = ProtectedData.Protect(rawKey, DpapiEntropy, DataProtectionScope.LocalMachine);
        string tempFile = keyFile + ".tmp";
        try
        {
            File.WriteAllBytes(tempFile, protectedBytes);

            // Verify the sealed file decrypts cleanly back to the exact 32-byte key before atomic replace
            byte[] verifyBytes = ProtectedData.Unprotect(File.ReadAllBytes(tempFile), DpapiEntropy, DataProtectionScope.LocalMachine);
            try
            {
                if (!CryptographicOperations.FixedTimeEquals(verifyBytes, rawKey))
                    throw new CryptographicException("DPAPI verification check failed after sealing master key.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(verifyBytes);
            }

            File.Move(tempFile, keyFile, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(tempFile)) File.Delete(tempFile); } catch { }
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(protectedBytes);
        }
    }
}

/// <summary>
/// Seals SQL-auth database connection strings containing Password=/Pwd= using Windows DPAPI (LocalMachine)
/// with dedicated purpose-separated entropy into data\db.connstr.dpapi so appsettings.Production.json never
/// carries plaintext database passwords in backups or support bundles.
/// </summary>
public static class DpapiDbConnectionStringSealer
{
    public const string SealedPlaceholder = "__SEALED_DPAPI__";
    public const string SealedFileName = "db.connstr.dpapi";
    private static readonly byte[] DpapiEntropy = Encoding.UTF8.GetBytes("DomainGate.DbConnectionString.v1");

    public static bool ContainsPlaintextPassword(string? connectionString)
    {
        if (string.IsNullOrWhiteSpace(connectionString))
            return false;
        return System.Text.RegularExpressions.Regex.IsMatch(
            connectionString,
            @"(?:^|;)\s*(?:Password|Pwd)\s*=",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase);
    }

    public static string SealAndVerify(string dataDirectory, string connectionString)
    {
        if (!Directory.Exists(dataDirectory))
            Directory.CreateDirectory(dataDirectory);

        string targetFile = Path.Combine(dataDirectory, SealedFileName);
        string tempFile = targetFile + ".tmp";
        byte[] plainBytes = Encoding.UTF8.GetBytes(connectionString);
        byte[] protectedBytes = ProtectedData.Protect(plainBytes, DpapiEntropy, DataProtectionScope.LocalMachine);
        try
        {
            File.WriteAllBytes(tempFile, protectedBytes);
            byte[] verifyBytes = ProtectedData.Unprotect(File.ReadAllBytes(tempFile), DpapiEntropy, DataProtectionScope.LocalMachine);
            try
            {
                if (!CryptographicOperations.FixedTimeEquals(verifyBytes, plainBytes))
                    throw new CryptographicException("DPAPI verification check failed after sealing database connection string.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(verifyBytes);
            }

            File.Move(tempFile, targetFile, overwrite: true);
            return targetFile;
        }
        catch
        {
            try { if (File.Exists(tempFile)) File.Delete(tempFile); } catch { }
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
            CryptographicOperations.ZeroMemory(protectedBytes);
        }
    }
}
