using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace TorVpnForWindows.Core;

public sealed record TorReply(int Code, IReadOnlyList<string> Lines)
{
    public bool IsOk => Code is >= 200 and < 300;

    public string Text => string.Join(Environment.NewLine, Lines);
}

public sealed record BootstrapStatus(int Progress, string Tag, string Summary);

/// <summary>
/// Speaks Tor's control protocol over the loopback control port. Used for bootstrap progress,
/// byte counters, country lookups against Tor's own GeoIP data, and requesting a new circuit.
/// </summary>
public sealed partial class TorControlClient : IAsyncDisposable
{
    const bool IsLogEnabled = true;

    [ShowInUI(Min = 10, Max = 1000, Order = 1)]
    public static int CookiePollAttempts = 100;

    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 20, Max = 2000, Order = 2)]
    public static TimeSpan CookiePollInterval = TimeSpan.FromMilliseconds(100);

    [ShowInUI(Min = 2, Max = 120, Order = 3)]
    public static TimeSpan CommandTimeout = TimeSpan.FromSeconds(20);

    [ShowInUI(Min = 0.5, Max = 30, Order = 4)]
    public static TimeSpan ReaderStopTimeout = TimeSpan.FromSeconds(2);
    private readonly SemaphoreSlim _commandGate = new(1, 1);
    private readonly Queue<TaskCompletionSource<TorReply>> _pending = new();
    private readonly Lock _pendingGate = new();

    private TcpClient? _client;
    private NetworkStream? _stream;
    private StreamWriter? _writer;
    private CancellationTokenSource? _readerCts;
    private Task? _readerTask;
    private volatile bool _closed;

    public bool IsConnected => Volatile.Read(ref _disposed) == 0 && !_closed && _client?.Connected == true;

    public event Action<BootstrapStatus>? BootstrapChanged;
    public event Action<string>? NoticeReceived;
    public event Action? Disconnected;

    public async Task ConnectAsync(int controlPort, string cookieFilePath, CancellationToken cancellationToken)
    {
        var cookie = await ReadCookieAsync(cookieFilePath, cancellationToken).ConfigureAwait(false);

        for (var authAttempt = 0; authAttempt < 2; authAttempt++)
        {
            try
            {
                _closed = false;
                _client = new TcpClient();
                await _client.ConnectAsync(IPAddress.Loopback, controlPort, cancellationToken).ConfigureAwait(false);

                _stream = _client.GetStream();
                _writer = new StreamWriter(_stream, new UTF8Encoding(false), bufferSize: 1024, leaveOpen: true) { AutoFlush = true, NewLine = "\r\n" };

                // The reader lives as long as this client, not as long as the connect call.
                _readerCts = new CancellationTokenSource();
                _readerTask = Task.Run(() => ReadLoopAsync(_readerCts.Token), CancellationToken.None);

                var hex = Convert.ToHexString(cookie);
                var auth = await SendAsync($"AUTHENTICATE {hex}", cancellationToken).ConfigureAwait(false);
                if (!auth.IsOk)
                {
                    if (authAttempt == 0)
                    {
                        await CloseSocketForRetryAsync().ConfigureAwait(false);
                        await Task.Delay(CookiePollInterval, cancellationToken).ConfigureAwait(false);
                        cookie = await ReadCookieAsync(cookieFilePath, cancellationToken).ConfigureAwait(false);
                        continue;
                    }

                    throw new InvalidOperationException($"Tor rejected the control cookie: {auth.Code} {auth.Text}");
                }

                // Standard output already receives notice/warn/err once via torrc; subscribing only to
                // STATUS_CLIENT here avoids interleaving duplicate log lines and breaking repeat collapsing.
                var events = await SendAsync("SETEVENTS STATUS_CLIENT", cancellationToken).ConfigureAwait(false);
                if (!events.IsOk)
                {
                    Log($"SETEVENTS was refused: {events.Code} {events.Text}", isRun: IsLogEnabled);
                }

                Log($"Control port authenticated on 127.0.0.1:{controlPort}", isRun: IsLogEnabled);
                return;
            }
            catch
            {
                await DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }
    }

    private async Task CloseSocketForRetryAsync()
    {
        var readerTask = _readerTask;
        try
        {
            if (_readerCts is not null)
            {
                try { await _readerCts.CancelAsync().ConfigureAwait(false); } catch { }
            }

            // Dispose the socket/stream BEFORE awaiting _readerTask so any blocked ReadLineAsync
            // unblocks immediately, then wait for ReadLoopAsync's finally block to finish before
            // resetting _closed = false for the retry attempt.
            _writer?.Dispose();
            _writer = null;
            _stream?.Dispose();
            _stream = null;
            _client?.Dispose();
            _client = null;

            if (readerTask is not null)
            {
                try { await readerTask.WaitAsync(ReaderStopTimeout).ConfigureAwait(false); } catch { }
            }
        }
        finally
        {
            _readerCts?.Dispose();
            _readerCts = null;
            _readerTask = null;
            lock (_pendingGate)
            {
                _pending.Clear();
                _closed = false;
            }
        }
    }

    private static async Task<byte[]> ReadCookieAsync(string path, CancellationToken cancellationToken)
    {
        // Tor writes the cookie as it finishes starting up, so the file can lag the port opening.
        var maxAttempts = Math.Max(1, CookiePollAttempts);
        for (var attempt = 0; attempt < maxAttempts; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            try
            {
                if (File.Exists(path))
                {
                    await using var stream = new FileStream(
                        path,
                        FileMode.Open,
                        FileAccess.Read,
                        FileShare.ReadWrite | FileShare.Delete);
                    if (stream.Length == 32)
                    {
                        var bytes = new byte[32];
                        await stream.ReadExactlyAsync(bytes, cancellationToken).ConfigureAwait(false);
                        return bytes;
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or EndOfStreamException)
            {
                // Tor or a real-time scanner still has the file locked or half-written; try again shortly.
            }

            await Task.Delay(CookiePollInterval, cancellationToken).ConfigureAwait(false);
        }

        throw new FileNotFoundException($"Tor did not create its control cookie at {path}.", path);
    }

    public async Task<TorReply> SendAsync(string command, CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0 || _closed || _writer is null)
        {
            throw new IOException("The control connection is not open.");
        }

        var gateAcquired = false;
        try
        {
            await _commandGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            gateAcquired = true;
        }
        catch (ObjectDisposedException)
        {
            throw new IOException("The control connection is closed.");
        }

        try
        {
            var writer = _writer;
            if (Volatile.Read(ref _disposed) != 0 || writer is null)
            {
                throw new IOException("The control connection is closed.");
            }

            var tcs = new TaskCompletionSource<TorReply>(TaskCreationOptions.RunContinuationsAsynchronously);

            lock (_pendingGate)
            {
                if (_closed || Volatile.Read(ref _disposed) != 0)
                {
                    throw new IOException("The control connection is closed.");
                }

                _pending.Enqueue(tcs);
            }

            var effectiveTimeout = TimeSpan.FromMilliseconds(Math.Clamp(CommandTimeout.TotalMilliseconds, 2000, 120000));
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(effectiveTimeout);

            try
            {
                await writer.WriteLineAsync(command.AsMemory(), timeout.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                FailAllPending(new IOException("The control command was canceled while writing."));
                throw;
            }
            catch (Exception writeEx)
            {
                var ioError = new IOException("Writing to the Tor control connection failed.", writeEx);
                FailAllPending(ioError);
                throw ioError;
            }

            // An abandoned entry deliberately stays in the queue so a late reply dequeues it and keeps
            // replies aligned. Distinguish CommandTimeout (TimeoutException) from caller cancellation!
            using var registration = timeout.Token.Register(() =>
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    tcs.TrySetCanceled(cancellationToken);
                }
                else
                {
                    tcs.TrySetException(new TimeoutException(
                        $"Tor control command '{command.Split(' ')[0]}' timed out after {effectiveTimeout.TotalSeconds:0.#}s."));
                }
            });

            return await tcs.Task.ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
            throw new IOException("The control connection is closed.");
        }
        finally
        {
            if (gateAcquired)
            {
                try
                {
                    _commandGate.Release();
                }
                catch (ObjectDisposedException)
                {
                    // Disposed during concurrent shutdown.
                }
            }
        }
    }

    /// <summary>Returns the value of a single-key GETINFO, or null when Tor does not know it.</summary>
    public async Task<string?> GetInfoAsync(string key, CancellationToken cancellationToken = default)
    {
        try
        {
            var reply = await SendAsync($"GETINFO {key}", cancellationToken).ConfigureAwait(false);
            if (!reply.IsOk)
            {
                return null;
            }

            foreach (var line in reply.Lines)
            {
                var prefix = key + "=";
                if (line.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    return line[prefix.Length..];
                }
            }

            return null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            Log($"GETINFO {key} failed", ex, isRun: IsLogEnabled);
            return null;
        }
    }

    /// <summary>
    /// The value of a GETINFO key that Tor answers with a block of lines, such as circuit-status, one
    /// entry per line. Empty when Tor does not know the key or has nothing for it.
    /// </summary>
    public async Task<IReadOnlyList<string>> GetInfoLinesAsync(string key, CancellationToken cancellationToken = default)
    {
        try
        {
            var reply = await SendAsync($"GETINFO {key}", cancellationToken).ConfigureAwait(false);
            if (!reply.IsOk)
            {
                return [];
            }

            var prefix = key + "=";
            var start = -1;

            for (var i = 0; i < reply.Lines.Count; i++)
            {
                if (reply.Lines[i].StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    start = i;
                    break;
                }
            }

            if (start < 0)
            {
                return [];
            }

            var lines = new List<string>();

            // A short value comes on the key's own line; a block starts on the next one.
            var inline = reply.Lines[start][prefix.Length..];
            if (inline.Length > 0)
            {
                lines.Add(inline);
            }

            // The last line is the closing "250 OK".
            for (var i = start + 1; i < reply.Lines.Count - 1; i++)
            {
                lines.Add(reply.Lines[i]);
            }

            return lines;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            Log($"GETINFO {key} failed", ex, isRun: IsLogEnabled);
            return [];
        }
    }

    public async Task<long> GetTrafficAsync(bool read, CancellationToken cancellationToken = default)
    {
        var value = await GetInfoAsync(read ? "traffic/read" : "traffic/written", cancellationToken).ConfigureAwait(false);
        return long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var bytes) ? bytes : 0;
    }

    /// <summary>Two-letter country code for an address, resolved from Tor's bundled GeoIP database.</summary>
    public async Task<string?> LookupCountryAsync(string ipAddress, CancellationToken cancellationToken = default)
    {
        var value = await GetInfoAsync($"ip-to-country/{ipAddress}", cancellationToken).ConfigureAwait(false);

        if (string.IsNullOrWhiteSpace(value) || value.Equals("??", StringComparison.Ordinal))
        {
            return null;
        }

        return value.Trim();
    }

    public async Task<bool> NewIdentityAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var reply = await SendAsync("SIGNAL NEWNYM", cancellationToken).ConfigureAwait(false);
            return reply.IsOk;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            Log("SIGNAL NEWNYM failed", ex, isRun: IsLogEnabled);
            return false;
        }
    }

    private async Task ReadLoopAsync(CancellationToken cancellationToken)
    {
        if (_stream is null)
        {
            return;
        }

        using var reader = new StreamReader(_stream, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: false, bufferSize: 1024, leaveOpen: true);
        var responseBuffer = new List<string>();
        var eventBuffer = new List<string>();
        var activeIsEvent = false;
        var responseInData = false;
        var eventInData = false;
        var code = 0;

        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                var line = await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false);
                if (line is null)
                {
                    break;
                }

                // Inside a data block (the "250+key=" form) every line is data until a line holding
                // a single dot, whatever it starts with. Circuit lines start with the circuit's
                // number, and "123 BUILT ..." used to be read as a final status line, which ended the
                // reply in the middle of its data and shifted every reply after it.
                if (activeIsEvent ? eventInData : responseInData)
                {
                    if (line == ".")
                    {
                        if (activeIsEvent) eventInData = false; else responseInData = false;
                        continue;
                    }

                    // A data line that really starts with a dot is sent with a second one.
                    var targetDataBuffer = activeIsEvent ? eventBuffer : responseBuffer;
                    targetDataBuffer.Add(line.StartsWith("..", StringComparison.Ordinal) ? line[1..] : line);
                    continue;
                }

                if (line.Length < 4 ||
                    !int.TryParse(line.AsSpan(0, 3), NumberStyles.None, CultureInfo.InvariantCulture, out var lineCode) ||
                    line[3] is not (' ' or '-' or '+'))
                {
                    (activeIsEvent ? eventBuffer : responseBuffer).Add(line);
                    continue;
                }

                code = lineCode;
                activeIsEvent = code == 650;
                var buffer = activeIsEvent ? eventBuffer : responseBuffer;
                var separator = line[3];
                var payload = line.Length > 4 ? line[4..] : string.Empty;

                if (separator == '+')
                {
                    buffer.Add(payload);
                    if (activeIsEvent) eventInData = true; else responseInData = true;
                    continue;
                }

                if (separator == '-')
                {
                    buffer.Add(payload);
                    continue;
                }

                // A space in the fourth position marks the final line of the reply.
                buffer.Add(payload);
                var reply = new TorReply(code, buffer.ToArray());
                buffer.Clear();
                activeIsEvent = false;

                if (code == 650)
                {
                    DispatchAsyncEvent(reply);
                }
                else
                {
                    CompleteNextPending(reply);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }
        catch (Exception ex)
        {
            Log("The control connection read loop stopped", ex, isRun: IsLogEnabled);
        }
        finally
        {
            FailAllPending(new IOException("The control connection closed."));

            try
            {
                Disconnected?.Invoke();
            }
            catch (Exception ex)
            {
                Log("A Disconnected handler threw", ex, isRun: IsLogEnabled);
            }
        }
    }

    private void DispatchAsyncEvent(TorReply reply)
    {
        foreach (var line in reply.Lines)
        {
            if (line.Contains("BOOTSTRAP", StringComparison.Ordinal))
            {
                var match = BootstrapPattern().Match(line);
                if (match.Success)
                {
                    var progress = int.Parse(match.Groups["progress"].Value, CultureInfo.InvariantCulture);
                    var tag = match.Groups["tag"].Success ? match.Groups["tag"].Value : string.Empty;
                    var summary = match.Groups["summary"].Success ? match.Groups["summary"].Value : string.Empty;

                    try
                    {
                        BootstrapChanged?.Invoke(new BootstrapStatus(progress, tag, summary));
                    }
                    catch (Exception ex)
                    {
                        Log("A BootstrapChanged handler threw", ex, isRun: IsLogEnabled);
                    }
                }
            }

            try
            {
                NoticeReceived?.Invoke(line);
            }
            catch (Exception ex)
            {
                Log("A NoticeReceived handler threw", ex, isRun: IsLogEnabled);
            }
        }
    }

    private void CompleteNextPending(TorReply reply)
    {
        TaskCompletionSource<TorReply>? tcs = null;

        lock (_pendingGate)
        {
            if (_pending.Count > 0)
            {
                tcs = _pending.Dequeue();
            }
        }

        tcs?.TrySetResult(reply);
    }

    private void FailAllPending(Exception exception)
    {
        lock (_pendingGate)
        {
            _closed = true;
            while (_pending.Count > 0)
            {
                _pending.Dequeue().TrySetException(exception);
            }
        }
    }

    private int _disposed;

    public async ValueTask DisposeAsync()
    {
        // Teardown can arrive from the connect path and from a process-exit handler at the same
        // time; only the first caller does the work.
        if (Interlocked.Exchange(ref _disposed, 1) == 1)
        {
            return;
        }

        FailAllPending(new IOException("The control connection is closing."));

        try
        {
            if (_readerCts is not null)
            {
                await _readerCts.CancelAsync().ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            Log("Cancelling the control reader failed", ex, isRun: IsLogEnabled);
        }

        try
        {
            if (_readerTask is not null)
            {
                await _readerTask.WaitAsync(ReaderStopTimeout).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is TimeoutException or OperationCanceledException)
        {
            // The reader is blocked on a dead socket; disposing the stream below releases it.
        }
        catch (Exception ex)
        {
            Log("Waiting for the control reader failed", ex, isRun: IsLogEnabled);
        }

        _writer?.Dispose();
        _stream?.Dispose();
        _client?.Dispose();
        _readerCts?.Dispose();
        _commandGate.Dispose();
    }

    [GeneratedRegex(
        """BOOTSTRAP\s+PROGRESS=(?<progress>\d+)(?:\s+TAG=(?<tag>\S+))?(?:\s+SUMMARY="(?<summary>[^"]*)")?""",
        RegexOptions.ExplicitCapture)]
    private static partial Regex BootstrapPattern();
}
