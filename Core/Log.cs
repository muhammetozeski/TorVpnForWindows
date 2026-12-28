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
    static long LastSummaryTicks;
    [ThreadStatic]
    static bool IsNotifyingSubscribers;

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
        if (ShouldSuppressAsRepeat(source, text, out string? summary, out LogEntry? closingPreviousBurst))
        {
            if (summary is null)
            {
                return;
            }

            text = summary;
        }

        if (closingPreviousBurst is not null)
        {
            PublishEntry(closingPreviousBurst);
        }

        PublishEntry(new LogEntry(DateTime.Now, source, text));
    }

    /// <summary>Flushes any pending collapsed repeat count to disk and the UI buffer prior to shutdown.</summary>
    public static void Flush()
    {
        LogEntry? closingEntry = null;
        try
        {
            lock (RepeatGate)
            {
                closingEntry = TakePendingRepeatEntry();
                LastRepeatKey = null;
            }

            if (closingEntry is not null)
            {
                PublishEntry(closingEntry);
            }
        }
        catch (Exception exception)
        {
            Debug.WriteLine($"Flushing the log failed: {exception.Message}");
        }
    }

    /// <summary>Formats a collapsed repeat summary line spanning <paramref name="firstTimestamp"/> to <paramref name="lastTimestamp"/>.</summary>
    /// <param name="text">Representative message text of the collapsed burst.</param>
    /// <param name="count">Total consecutive occurrences observed so far.</param>
    /// <param name="firstTimestamp">Wall-clock timestamp of the first occurrence.</param>
    /// <param name="lastTimestamp">Wall-clock timestamp of the latest occurrence.</param>
    /// <returns>Formatted single-line repeat summary.</returns>
    static string RepeatSummary(string text, int count, DateTime firstTimestamp, DateTime lastTimestamp) =>
        $"{text}   [repeated {count} times from {firstTimestamp:yyyy.MM.dd HH.mm.ss} to {lastTimestamp:yyyy.MM.dd HH.mm.ss}]";

    /// <summary>
    /// Determines whether <paramref name="text"/> is part of a consecutive repeat burst after
    /// normalizing variable digit runs (timestamps, ports, connection IDs).
    /// </summary>
    /// <param name="source">Originating log stream.</param>
    /// <param name="text">Trimmed log message.</param>
    /// <param name="summary">Periodic running repeat summary when the summary interval elapses; otherwise <c>null</c>.</param>
    /// <param name="closingPreviousBurst">Closing repeat summary for the preceding burst when a different message arrives.</param>
    /// <returns><c>true</c> when <paramref name="text"/> is suppressed (or replaced by <paramref name="summary"/>); otherwise <c>false</c>.</returns>
    static bool ShouldSuppressAsRepeat(
        LogSource source,
        string text,
        out string? summary,
        out LogEntry? closingPreviousBurst)
    {
        summary = null;
        closingPreviousBurst = null;
        DateTime now = DateTime.Now;
        long nowTicks = Environment.TickCount64;
        string repeatKey = $"{source}|{DigitRun().Replace(text, "#")}";

        lock (RepeatGate)
        {
            if (repeatKey != LastRepeatKey)
            {
                closingPreviousBurst = TakePendingRepeatEntry();
                LastRepeatKey = repeatKey;
                LastRepeatText = text;
                LastRepeatSource = source;
                RepeatCount = 1;
                RepeatFirstAt = now;
                RepeatLastAt = now;
                LastSummaryTicks = 0;
                return false;
            }

            RepeatCount++;
            RepeatLastAt = now;

            if (RepeatCount <= RepeatsBeforeCollapsing)
            {
                return false;
            }

            double intervalMs = Math.Max(0, RepeatSummaryInterval.TotalMilliseconds);
            if (LastSummaryTicks != 0 && nowTicks - LastSummaryTicks < intervalMs)
            {
                return true;
            }

            LastSummaryTicks = nowTicks;
            summary = RepeatSummary(text, RepeatCount, RepeatFirstAt, RepeatLastAt);
            return true;
        }
    }

    /// <summary>Extracts and resets the closing repeat-count entry for a burst that has just ended (caller holds <see cref="RepeatGate"/>).</summary>
    /// <returns>Closing <see cref="LogEntry"/> if repeats were suppressed; otherwise <c>null</c>.</returns>
    static LogEntry? TakePendingRepeatEntry()
    {
        if (RepeatCount <= RepeatsBeforeCollapsing || LastRepeatText is null)
        {
            RepeatCount = 0;
            LastRepeatText = null;
            return null;
        }

        var closingEntry = new LogEntry(
            RepeatLastAt,
            LastRepeatSource,
            RepeatSummary(LastRepeatText, RepeatCount, RepeatFirstAt, RepeatLastAt));

        RepeatCount = 0;
        LastRepeatText = null;
        return closingEntry;
    }

    /// <summary>Enqueues <paramref name="entry"/> in the bounded UI buffer, appends it to disk, and notifies UI subscribers.</summary>
    /// <param name="entry">Log record to publish.</param>
    static void PublishEntry(LogEntry entry)
    {
        Buffer.Enqueue(entry);
        while (Buffer.Count > MaxInMemory && Buffer.TryDequeue(out _))
        {
        }

        AppendToFile(entry);

        if (IsNotifyingSubscribers)
        {
            ReportLogFailure("Suppressed synchronous recursive log subscriber notification", new InvalidOperationException(entry.Message));
            return;
        }

        IsNotifyingSubscribers = true;
        try
        {
            Entry?.Invoke(entry);
        }
        catch (Exception exception)
        {
            ReportLogFailure("A log subscriber failed", exception);
        }
        finally
        {
            IsNotifyingSubscribers = false;
        }
    }

    /// <summary>Appends <paramref name="entry"/> to <see cref="AppPaths.AppLogFile"/> and checks periodic size rotation.</summary>
    /// <param name="entry">Formatted log record to persist.</param>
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
            AtomicFile.ClearReadOnlyIfPresent(previousPath);
            File.Move(AppPaths.AppLogFile, previousPath, overwrite: true);
        }
        catch (Exception exception)
        {
            ReportLogFailure($"Could not rotate {AppPaths.AppLogFile}", exception);
        }
    }

    /// <summary>Writes logger sink failures directly to <see cref="AppPaths.EmergencyLogFile"/> without recursion.</summary>
    /// <param name="message">Context explaining which logging stage failed.</param>
    /// <param name="exception">Underlying I/O or subscriber exception.</param>
    internal static void ReportLogFailure(string message, Exception exception)
    {
        string text = $"{DateTime.Now:O} {message}: {exception}{Environment.NewLine}";
        try
        {
            lock (ExceptionBoundary.EmergencyLogLock)
            {
                Directory.CreateDirectory(AppPaths.LogDir);
                File.AppendAllText(AppPaths.EmergencyLogFile, text, Encoding.UTF8);
            }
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

    /// <summary>Compiled pattern matching contiguous ASCII digit runs for log repeat-burst normalization.</summary>
    /// <returns>Compiled digit-run regular expression.</returns>
    [GeneratedRegex(@"\d+")]
    private static partial Regex DigitRun();
}
