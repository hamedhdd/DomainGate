using System.ComponentModel;
using System.Data.Common;
using System.Net.Sockets;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace DomainGate.Infrastructure.Persistence;

/// <summary>
/// Retries database startup initialization ONLY on transient connectivity/boot errors
/// (unreachable host, TCP/socket/DNS failure, server still starting up).
/// Permanent schema, DDL permission, authentication, and missing-database errors fail immediately.
/// </summary>
public static class DatabaseStartupRetry
{
    public static readonly TimeSpan DefaultMaxWindow = TimeSpan.FromMinutes(3);
    private static readonly TimeSpan[] DefaultBackoffSchedule =
    [
        TimeSpan.FromSeconds(2),
        TimeSpan.FromSeconds(5),
        TimeSpan.FromSeconds(10),
        TimeSpan.FromSeconds(15),
        TimeSpan.FromSeconds(20),
        TimeSpan.FromSeconds(30)
    ];

    // SQL Server error numbers representing transient network/connectivity/startup unavailability.
    // Never includes login failures (18456), permission errors (229/262/297/1088),
    // schema errors (207/208), or missing-database errors (4060).
    private static readonly HashSet<int> TransientSqlServerErrorNumbers =
    [
        -2,     // Client timeout
        -1,     // Network-related or instance-specific error
        2,      // Named Pipes / TCP host not found
        53,     // Network path not found / server unreachable
        64,     // Transport-level error
        121,    // Semaphore timeout period expired
        233,    // No process on the other end of the pipe
        10051,  // Network is unreachable
        10053,  // Software caused connection abort
        10054,  // Connection reset by peer
        10060,  // Connection timed out
        10061,  // Connection refused
        11001,  // Host not found (DNS not ready yet at boot)
        17142,  // SQL Server service paused
        40197,  // Service error processing request
        40501,  // Service is currently busy
        40613,  // Database is not currently available
        49918,
        49919,
        49920
    ];

    private static readonly HashSet<int> TransientWin32NetworkErrorCodes =
    [
        2, 53, 64, 121, 258, 1225, 10051, 10053, 10054, 10060, 10061, 11001
    ];

    public static bool IsTransientConnectionFailure(Exception ex)
    {
        if (ex is OperationCanceledException)
            return false;

        // Walk the entire exception chain (including wrappers like InvalidOperationException from
        // VerifyAllDbSetsAsync) so transient SqlException/PostgresException/NpgsqlException/DbException
        // inner errors are retried, while bare InvalidOperationException or permanent SQLSTATE/error numbers return false.
        for (Exception? cur = ex; cur is not null; cur = cur.InnerException)
        {
            switch (cur)
            {
                case PostgresException pgEx:
                    // Server replied with an explicit SQLSTATE: retry only startup/shutdown/connection classes,
                    // never permission (42501), schema (42P01/42703), auth (28P01/28000), or missing DB (3D000).
                    return pgEx.SqlState is "57P03" or "57P01" or "57P02" or "53300"
                        || (pgEx.SqlState is not null && pgEx.SqlState.StartsWith("08", StringComparison.Ordinal));

                case NpgsqlException npgEx:
                    // Non-PostgresException NpgsqlException represents client/transport connectivity failures.
                    return npgEx.IsTransient || HasNetworkCauseInChain(npgEx);

                case SqlException sqlEx:
                    return TransientSqlServerErrorNumbers.Contains(sqlEx.Number) || HasNetworkCauseInChain(sqlEx);

                case SocketException:
                case TimeoutException:
                    return true;

                case Win32Exception w32 when TransientWin32NetworkErrorCodes.Contains(w32.NativeErrorCode):
                    return true;

                case DbException dbEx when dbEx.IsTransient:
                    return true;
            }
        }

        return false;
    }

    private static bool HasNetworkCauseInChain(Exception ex)
    {
        for (Exception? cur = ex; cur is not null; cur = cur.InnerException)
        {
            if (cur is SocketException or TimeoutException or IOException)
                return true;
            if (cur is Win32Exception w32 && TransientWin32NetworkErrorCodes.Contains(w32.NativeErrorCode))
                return true;
        }
        return false;
    }

    public static async Task ExecuteAsync(
        Func<CancellationToken, Task> initializeAction,
        ILogger logger,
        CancellationToken ct,
        TimeSpan? maxWindow = null,
        TimeSpan[]? backoffSchedule = null)
    {
        var window = maxWindow ?? DefaultMaxWindow;
        var schedule = backoffSchedule is { Length: > 0 } ? backoffSchedule : DefaultBackoffSchedule;
        var startedUtc = DateTimeOffset.UtcNow;
        int attempt = 0;

        while (true)
        {
            ct.ThrowIfCancellationRequested();
            attempt++;
            try
            {
                await initializeAction(ct);
                if (attempt > 1)
                {
                    logger.LogInformation(
                        "Database initialization succeeded on attempt {Attempt} after {ElapsedSeconds:F1}s.",
                        attempt, (DateTimeOffset.UtcNow - startedUtc).TotalSeconds);
                }
                return;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (IsTransientConnectionFailure(ex))
            {
                var elapsed = DateTimeOffset.UtcNow - startedUtc;
                var remaining = window - elapsed;
                if (remaining <= TimeSpan.Zero)
                {
                    logger.LogError(ex,
                        "Database remained unreachable after {Attempts} attempts over {ElapsedSeconds:F1}s; aborting startup.",
                        attempt, elapsed.TotalSeconds);
                    throw;
                }

                var delay = schedule[Math.Min(attempt - 1, schedule.Length - 1)];
                if (delay > remaining)
                    delay = remaining;

                logger.LogWarning(
                    "Database not yet reachable at startup (attempt {Attempt}, {ExceptionType}: {Message}). Retrying in {DelaySeconds:F1}s (remaining window: {RemainingSeconds:F0}s).",
                    attempt, ex.GetType().Name, ex.Message, delay.TotalSeconds, remaining.TotalSeconds);

                await Task.Delay(delay, ct);
            }
        }
    }
}
