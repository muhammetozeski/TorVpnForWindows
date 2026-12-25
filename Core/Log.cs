using TorVpnForWindows.Localization;

namespace TorVpnForWindows.Core;

/// <summary>Identifies which process produced a diagnostic log entry.</summary>
public enum LogSource
{
    /// <summary>The host WPF application and its supervision/networking services.</summary>
    App,

    /// <summary>The <c>tor.exe</c> daemon or its <c>lyrebird.exe</c> pluggable transport.</summary>
    Tor,

    /// <summary>The <c>sing-box.exe</c> Wintun routing engine.</summary>
    SingBox
}

/// <summary>Immutable log record stored in the bounded UI buffer and written to disk.</summary>
/// <param name="Timestamp">Local wall-clock timestamp when the record was captured.</param>
/// <param name="Source">Originating application or helper process.</param>
/// <param name="Message">Formatted single- or multi-line diagnostic text.</param>
public sealed record LogEntry(DateTime Timestamp, LogSource Source, string Message)
{
    /// <summary>Preformatted fixed-column string rendered in the Log tab list.</summary>
    public string Display => $"{Timestamp:HH:mm:ss}  [{Source,-7}]  {Message}";
}

/// <summary>
/// Central diagnostic log sink for the application and its helper processes, providing repeat-burst
/// collapsing, a bounded in-memory ring buffer for the UI, and size-rotated UTF-8 file persistence.
/// </summary>
[ShowInUISection(AdvancedSection.ProcessesAndLogging, Order = 33)]
public static partial class Logger
{
    const bool IsLogEnabled = true;
    const int WritesBetweenSizeChecks = 500;
    const string RolledFileSuffix = ".1";

    /// <summary>Maximum number of recent log entries kept in memory for the Log tab.</summary>
    [ShowInUI(Min = 100, Max = 50000, UnitKey = nameof(Strings.AdvUnitLines), Order = 1)]
    public static int MaxInMemory = 2000;

    /// <summary>Maximum byte size of <c>app.log</c> before rotating it to <c>app.log.1</c>.</summary>
    [ShowInUI(Min = 262144, Max = 104857600, UnitKey = nameof(Strings.AdvUnitBytes), Order = 2)]
    public static long MaxFileBytes = 4 * 1024 * 1024;

    /// <summary>Number of consecutive identical messages allowed before collapsing subsequent repeats.</summary>
    [ShowInUI(Min = 2, Max = 1000, Order = 3)]
    public static int RepeatsBeforeCollapsing = 10;

    /// <summary>Minimum interval between running repeat-count summary lines during an active log flood.</summary>
    [ShowInUI(Min = 1, Max = 120, Order = 4)]
    public static TimeSpan RepeatSummaryInterval = TimeSpan.FromSeconds(5);

    static readonly ConcurrentQueue<LogEntry> Buffer = new();
    static readonly Lock FileGate = new();
    static readonly Lock RepeatGate = new();

    static bool FileReady;
    static int WritesSinceSizeCheck;
    static string? LastRepeatKey;
    static string? LastRepeatText;
    static LogSource LastRepeatSource;
    static int RepeatCount;
    static DateTime RepeatFirstAt;
    static DateTime RepeatLastAt;
    static DateTime LastSummaryAt = DateTime.MinValue;

    /// <summary>Raised synchronously for each non-suppressed log entry so open UI views can append it.</summary>
    public static event Action<LogEntry>? Entry;

    /// <summary>Returns a point-in-time array copy of the in-memory ring buffer.</summary>
    /// <returns>Currently buffered log entries ordered from oldest to newest.</returns>
    public static IReadOnlyList<LogEntry> Snapshot() => [.. Buffer];

    /// <summary>Formats an object, string, or collection together with an optional exception and writes it to the log.</summary>
    /// <param name="message">Text, structured value, or <see cref="IEnumerable"/> collection to record.</param>
    /// <param name="exception">Optional exception whose full chain and stack trace are appended.</param>
    /// <param name="source">Originating component or child process stream.</param>
    /// <param name="isRun">Caller class logging switch; <c>false</c> skips formatting and output.</param>
    public static void Log(object? message, Exception? exception = null, LogSource source = LogSource.App, bool isRun = true)
    {
        if (!isRun || !IsLogEnabled)
        {
            return;
        }

        string text = message switch
        {
            null => string.Empty,
            string value => value,
            IEnumerable values => string.Join(
                Environment.NewLine,
                values.Cast<object?>().Select(static value => value?.ToString() ?? "null")),
            _ => message.ToString() ?? string.Empty
        };

        Write(source, exception is null ? text : $"{text}: {exception}");
    }

    /// <summary>Appends a non-empty message for <paramref name="source"/> after applying repeat-burst suppression.</summary>
    /// <param name="source">Originating stream identifier.</param>
    /// <param name="message">Raw message text.</param>
    public static void Write(LogSource source, string message)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return;
        }

        string text = message.TrimEnd();
        if (ShouldSuppressAsRepeat(source, text, out string? summary))
        {
            if (summary is null)
            {
                return;
            }

            text = summary;
        }

        var entry = new LogEntry(DateTime.Now, source, text);
        Buffer.Enqueue(entry);
        while (Buffer.Count > MaxInMemory && Buffer.TryDequeue(out _))
        {
        }

        AppendToFile(entry);

        try
        {
            Entry?.Invoke(entry);
        }
        catch (Exception exception)
        {
            ReportLogFailure("A log subscriber failed", exception);
        }
    }

    /// <summary>Flushes any pending collapsed repeat count to disk prior to process shutdown.</summary>
    public static void Flush()
    {
        try
        {
            lock (RepeatGate)
            {
                FlushPendingRepeat();
                LastRepeatKey = null;
            }
        }
        catch (Exception exception)
        {
            Debug.WriteLine($"Flushing the log failed: {exception.Message}");
        }
    }

    /// <summary>Formats a collapsed repeat summary line spanning <paramref name="firstTimestamp"/> to <paramref name="lastTimestamp"/>.</summary>
    static string RepeatSummary(string text, int count, DateTime firstTimestamp, DateTime lastTimestamp) =>
        $"{text}   [repeated {count} times from {firstTimestamp:yyyy.MM.dd HH.mm.ss} to {lastTimestamp:yyyy.MM.dd HH.mm.ss}]";

    /// <summary>
    /// Determines whether <paramref name="text"/> is part of a consecutive repeat burst after
    /// normalizing variable digit runs (timestamps, ports, connection IDs).
    /// </summary>
    static bool ShouldSuppressAsRepeat(LogSource source, string text, out string? summary)
    {
        summary = null;
        DateTime now = DateTime.Now;
        string repeatKey = $"{source}|{DigitRun().Replace(text, "#")}";

        lock (RepeatGate)
        {
            if (repeatKey != LastRepeatKey)
            {
                FlushPendingRepeat();
                LastRepeatKey = repeatKey;
                LastRepeatText = text;
                LastRepeatSource = source;
                RepeatCount = 1;
                RepeatFirstAt = now;
                RepeatLastAt = now;
                LastSummaryAt = DateTime.MinValue;
                return false;
            }

            RepeatCount++;
            RepeatLastAt = now;

            if (RepeatCount <= RepeatsBeforeCollapsing)
            {
                return false;
            }

            if (now - LastSummaryAt < RepeatSummaryInterval)
            {
                return true;
            }

            LastSummaryAt = now;
            summary = RepeatSummary(text, RepeatCount, RepeatFirstAt, RepeatLastAt);
            return true;
        }
    }

    /// <summary>Writes the closing repeat count for a burst that has just ended (caller holds <see cref="RepeatGate"/>).</summary>
    static void FlushPendingRepeat()
    {
        if (RepeatCount <= RepeatsBeforeCollapsing || LastRepeatText is null)
        {
            return;
        }

        AppendToFile(new LogEntry(
            RepeatLastAt,
            LastRepeatSource,
            RepeatSummary(LastRepeatText, RepeatCount, RepeatFirstAt, RepeatLastAt)));

        RepeatCount = 0;
        LastRepeatText = null;
    }

    /// <summary>Appends <paramref name="entry"/> to <see cref="AppPaths.AppLogFile"/> and checks periodic size rotation.</summary>
    static void AppendToFile(LogEntry entry)
    {
        try
        {
            lock (FileGate)
            {
                if (!FileReady)
                {
                    Directory.CreateDirectory(AppPaths.LogDir);
                    RollIfTooLarge();
                    FileReady = true;
                }

                if (++WritesSinceSizeCheck >= WritesBetweenSizeChecks)
                {
                    WritesSinceSizeCheck = 0;
                    RollIfTooLarge();
                }

                File.AppendAllText(
                    AppPaths.AppLogFile,
                    $"{entry.Timestamp:yyyy-MM-dd HH:mm:ss.fff} [{entry.Source}] {entry.Message}{Environment.NewLine}",
                    Encoding.UTF8);
            }
        }
        catch (Exception exception)
        {
            ReportLogFailure($"Could not append to {AppPaths.AppLogFile}", exception);
        }
    }

    /// <summary>Rotates <see cref="AppPaths.AppLogFile"/> to <c>app.log.1</c> when its size reaches <see cref="MaxFileBytes"/>.</summary>
    static void RollIfTooLarge()
    {
        try
        {
            var file = new FileInfo(AppPaths.AppLogFile);
            if (!file.Exists || file.Length < MaxFileBytes)
            {
                return;
            }

            string previousPath = AppPaths.AppLogFile + RolledFileSuffix;
            if (File.Exists(previousPath))
            {
                File.Delete(previousPath);
            }

            file.MoveTo(previousPath);
        }
        catch (Exception exception)
        {
            ReportLogFailure($"Could not rotate {AppPaths.AppLogFile}", exception);
        }
    }

    /// <summary>Writes logger sink failures directly to <see cref="AppPaths.EmergencyLogFile"/> without recursion.</summary>
    static void ReportLogFailure(string message, Exception exception)
    {
        string text = $"{DateTime.Now:O} {message}: {exception}{Environment.NewLine}";
        try
        {
            Directory.CreateDirectory(AppPaths.LogDir);
            File.AppendAllText(AppPaths.EmergencyLogFile, text, Encoding.UTF8);
        }
        catch
        {
            try
            {
                Console.Error.WriteLine(text);
            }
            catch
            {
                // Never allow a logging failure to escape into application logic.
            }
        }
    }

    [GeneratedRegex(@"\d+")]
    private static partial Regex DigitRun();
}
