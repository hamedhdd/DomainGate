namespace DomainGate.Core.Services;

/// <summary>
/// Reserved synthetic machine names used by internal portal flows that real Windows endpoints
/// must never be permitted to register or auto-enroll under.
/// </summary>
public static class ReservedMachineNames
{
    public const string SelfService = "SELF-SERVICE";

    public static bool IsReserved(string? normalizedMachineName) =>
        string.Equals(normalizedMachineName?.Trim(), SelfService, StringComparison.OrdinalIgnoreCase);
}
