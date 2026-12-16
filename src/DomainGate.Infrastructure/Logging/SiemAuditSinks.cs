using System.Diagnostics;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Text;
using System.Threading.Channels;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Core.Services;
using Microsoft.Extensions.Logging;

namespace DomainGate.Infrastructure.Logging;

public sealed class MonitoringOptions
{
    public bool EventLogEnabled { get; set; }
    public string EventLogSource { get; set; } = "DomainGate";
    public string? SyslogHost { get; set; }
    public int SyslogPort { get; set; } = 514;
    public string SyslogProtocol { get; set; } = "Udp"; // Udp | Tcp
}

/// <summary>
/// Default unconfigured SMS notification provider (ready for future SMS panel API integration).
/// </summary>
public sealed class UnconfiguredSmsNotificationProvider : ISmsNotificationProvider
{
    public bool IsConfigured => false;
    public Task<bool> SendOtpAsync(string phoneNumber, string code, CancellationToken ct = default) =>
        Task.FromResult(false);
}

/// <summary>
/// Writes structured DomainGate audit events to the Windows Application Event Log
/// with stable Event IDs (1001-4001) for Windows Event Forwarding, Sentinel, Splunk, or Wazuh.
/// </summary>
public sealed class WindowsEventLogAuditSink(MonitoringOptions options, ILogger<WindowsEventLogAuditSink> logger) : IAuditSink
{
    public Task EmitAsync(AuditEventEntry entry, DateTimeOffset timestampUtc, CancellationToken ct = default)
    {
        if (!options.EventLogEnabled || !OperatingSystem.IsWindows())
            return Task.CompletedTask;

        try
        {
            WriteWindowsEvent(entry);
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Windows Event Log write skipped (ensure EventLog source '{Source}' is registered as Administrator).", options.EventLogSource);
        }
        return Task.CompletedTask;
    }

    [SupportedOSPlatform("windows")]
    private void WriteWindowsEvent(AuditEventEntry entry)
    {
        string source = string.IsNullOrWhiteSpace(options.EventLogSource) ? "DomainGate" : options.EventLogSource.Trim();
        int eventId = MapEventId(entry.EventType, entry.Outcome);
        var level = MapEntryType(entry.EventType, entry.Outcome);

        string msg =
            $"EventType={LogSanitizer.Sanitize(entry.EventType, 64)} " +
            $"Outcome={LogSanitizer.Sanitize(entry.Outcome, 64)} " +
            $"CorrelationId={LogSanitizer.Sanitize(entry.CorrelationId, 64)} " +
            $"User={LogSanitizer.NormalizeDomain(entry.Domain)}\\{LogSanitizer.NormalizeUsername(entry.Username)} " +
            $"Machine={LogSanitizer.Sanitize(entry.MachineName, 128)} " +
            $"Ip={LogSanitizer.Sanitize(entry.ClientIp, 64)} " +
            $"Scenario={entry.Scenario} " +
            $"Factor={LogSanitizer.Sanitize(entry.FactorUsed ?? "-", 32)} " +
            $"Detail={LogSanitizer.Sanitize(entry.Detail, 512)}";

        EventLog.WriteEntry(source, msg, level, eventId);
    }

    public static int MapEventId(string eventType, string outcome)
    {
        if (eventType.StartsWith("SecurityAlert_", StringComparison.OrdinalIgnoreCase)) return 2001;
        if (outcome.Equals("LockedOut", StringComparison.OrdinalIgnoreCase)) return 1003;
        if (eventType.Equals("MfaVerify", StringComparison.OrdinalIgnoreCase) || eventType.Equals("PushRespond", StringComparison.OrdinalIgnoreCase))
            return outcome is "Succeeded" or "Approved" ? 1001 : 1002;
        if (eventType.StartsWith("Policy", StringComparison.OrdinalIgnoreCase) || eventType.StartsWith("Machine", StringComparison.OrdinalIgnoreCase))
            return 4001;
        return 3001;
    }

    [SupportedOSPlatform("windows")]
    private static EventLogEntryType MapEntryType(string eventType, string outcome)
    {
        if (eventType.StartsWith("SecurityAlert_", StringComparison.OrdinalIgnoreCase) ||
            outcome is "LockedOut" or "Rejected" or "Failed" or "Denied" or "InvalidSignature")
            return EventLogEntryType.Warning;
        return EventLogEntryType.Information;
    }
}

/// <summary>
/// Non-blocking asynchronous RFC 5424 Syslog emitter (UDP or TCP) backed by a bounded channel
/// so SIEM network outages or slow collectors never block Windows/RDP authentication.
/// </summary>
public sealed class SyslogAuditSink : IAuditSink, IDisposable
{
    private readonly MonitoringOptions _options;
    private readonly ILogger<SyslogAuditSink> _logger;
    private readonly Channel<string>? _channel;
    private readonly CancellationTokenSource? _cts;
    private readonly Task? _worker;
    private readonly string _hostName = Environment.MachineName;

    public SyslogAuditSink(MonitoringOptions options, ILogger<SyslogAuditSink> logger)
    {
        _options = options;
        _logger = logger;

        if (!string.IsNullOrWhiteSpace(options.SyslogHost) && options.SyslogPort is >= 1 and <= 65535)
        {
            _channel = Channel.CreateBounded<string>(new BoundedChannelOptions(2048)
            {
                FullMode = BoundedChannelFullMode.DropOldest,
                SingleReader = true,
                SingleWriter = false
            });
            _cts = new CancellationTokenSource();
            _worker = Task.Run(() => PumpAsync(_cts.Token));
        }
    }

    public Task EmitAsync(AuditEventEntry entry, DateTimeOffset timestampUtc, CancellationToken ct = default)
    {
        if (_channel is null) return Task.CompletedTask;
        string packet = FormatRfc5424(entry, timestampUtc, _hostName);
        _channel.Writer.TryWrite(packet);
        return Task.CompletedTask;
    }

    public static string FormatRfc5424(AuditEventEntry entry, DateTimeOffset timestampUtc, string hostName)
    {
        // Facility 10 (security/authpriv) * 8 + Severity (4=Warning for alerts/failures, 6=Info)
        int severity = entry.EventType.StartsWith("SecurityAlert_", StringComparison.OrdinalIgnoreCase) ||
            entry.Outcome is "LockedOut" or "Rejected" or "Failed" or "Denied" ? 4 : 6;
        int pri = (10 * 8) + severity;

        static string SdEscape(string? val) =>
            LogSanitizer.Sanitize(val ?? "-", 256).Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("]", "\\]");

        string corr = string.IsNullOrWhiteSpace(entry.CorrelationId) ? "-" : LogSanitizer.Sanitize(entry.CorrelationId, 64).Replace(' ', '_');
        string sd =
            $"[domaingate@32473 eventType=\"{SdEscape(entry.EventType)}\" outcome=\"{SdEscape(entry.Outcome)}\" " +
            $"domain=\"{SdEscape(entry.Domain)}\" user=\"{SdEscape(entry.Username)}\" " +
            $"machine=\"{SdEscape(entry.MachineName)}\" ip=\"{SdEscape(entry.ClientIp)}\" scenario=\"{entry.Scenario}\"]";

        return $"<{pri}>1 {timestampUtc:yyyy-MM-ddTHH:mm:ss.fffZ} {hostName} DomainGate - {corr} {sd} {LogSanitizer.Sanitize(entry.Detail, 512)}";
    }

    private async Task PumpAsync(CancellationToken ct)
    {
        bool useTcp = _options.SyslogProtocol.Equals("Tcp", StringComparison.OrdinalIgnoreCase);
        using var udp = useTcp ? null : new UdpClient();

        await foreach (var msg in _channel!.Reader.ReadAllAsync(ct))
        {
            try
            {
                byte[] bytes = Encoding.UTF8.GetBytes(useTcp ? (msg + "\n") : msg);
                if (useTcp)
                {
                    using var tcp = new TcpClient();
                    using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    timeoutCts.CancelAfter(TimeSpan.FromSeconds(3));
                    await tcp.ConnectAsync(_options.SyslogHost!, _options.SyslogPort, timeoutCts.Token);
                    await tcp.GetStream().WriteAsync(bytes, timeoutCts.Token);
                }
                else
                {
                    await udp!.SendAsync(bytes, bytes.Length, _options.SyslogHost!, _options.SyslogPort);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Syslog emit to {Host}:{Port} failed (non-fatal).", _options.SyslogHost, _options.SyslogPort);
            }
        }
    }

    public void Dispose()
    {
        if (_cts is not null)
        {
            _cts.Cancel();
            _channel?.Writer.TryComplete();
            try { _worker?.Wait(TimeSpan.FromSeconds(1)); } catch { }
            _cts.Dispose();
        }
    }
}
