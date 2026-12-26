namespace TorVpnForWindows.Core;

/// <summary>Represents one complete Tor control-protocol reply frame.</summary>
/// <param name="Code">Three-digit numeric Tor reply status code.</param>
/// <param name="Lines">Ordered payload lines belonging to the reply.</param>
public sealed record TorReply(int Code, IReadOnlyList<string> Lines)
{
    /// <summary>Whether <see cref="Code"/> indicates success (<c>200..299</c>).</summary>
    public readonly bool IsOk = Code is >= 200 and < 300;

    /// <summary>All payload lines joined with platform newlines.</summary>
    public string Text => string.Join(Environment.NewLine, Lines);
}

/// <summary>Represents one Tor bootstrap progress update parsed from <c>STATUS_CLIENT</c> or <c>GETINFO</c>.</summary>
/// <param name="Progress">Bootstrap completion percentage (<c>0..100</c>).</param>
/// <param name="Tag">Tor bootstrap phase tag (for example <c>conn_pt</c> or <c>done</c>).</param>
/// <param name="Summary">Human-readable Tor bootstrap summary text.</param>
public sealed record BootstrapStatus(int Progress, string Tag, string Summary);

/// <summary>
/// Speaks Tor's loopback control protocol to authenticate via cookie, stream <c>STATUS_CLIENT</c>
/// bootstrap events, query circuits/descriptors/GeoIP/traffic, and issue <c>NEWNYM</c> or <c>HALT</c> signals.
/// </summary>
[ShowInUISection(AdvancedSection.TorAndBridges, Order = 11)]
public sealed partial class TorControlClient : IAsyncDisposable
{
    const bool IsLogEnabled = true;
    const int MaxAuthAttempts = 2;
    const int ControlCookieLengthBytes = 32;
    const int StreamBufferSize = 1024;
    const int AsyncEventReplyCode = 650;
    const double MinCommandTimeoutMilliseconds = 2000;
    const double MaxCommandTimeoutMilliseconds = 120000;
    const string ProtocolLineEnding = "\r\n";
    const string CommandAuthenticate = "AUTHENTICATE";
    const string CommandSetEventsStatusClient = "SETEVENTS STATUS_CLIENT";
    const string CommandGetInfo = "GETINFO";
    const string CommandSignalNewNym = "SIGNAL NEWNYM";
    const string CommandSignalHalt = "SIGNAL HALT";
    const string InfoBootstrapPhase = "status/bootstrap-phase";
    const string InfoCircuitEstablished = "status/circuit-established";
    const string InfoCircuitStatus = "circuit-status";
    const string InfoTrafficRead = "traffic/read";
    const string InfoTrafficWritten = "traffic/written";
    const string InfoNetworkStatusPrefix = "ns/id/";
    const string InfoDescriptorPrefix = "desc/id/";
    const string InfoIpToCountryPrefix = "ip-to-country/";
    const string UnknownCountryCode = "??";

    /// <summary>Maximum number of polling iterations while waiting for Tor to write its 32-byte control cookie.</summary>
    [ShowInUI(Min = 10, Max = 1000, Order = 1)]
    public static int CookiePollAttempts = 100;

    /// <summary>Delay between cookie-file polling attempts and authentication cookie-rotation retries.</summary>
    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 20, Max = 2000, Order = 2)]
    public static TimeSpan CookiePollInterval = TimeSpan.FromMilliseconds(100);

    /// <summary>Per-command response timeout enforced on control-port commands.</summary>
    [ShowInUI(Min = 2, Max = 120, Order = 3)]
    public static TimeSpan CommandTimeout = TimeSpan.FromSeconds(20);

    /// <summary>Maximum time waited for the background socket reader loop to unwind during shutdown.</summary>
    [ShowInUI(Min = 0.5, Max = 30, Order = 4)]
    public static TimeSpan ReaderStopTimeout = TimeSpan.FromSeconds(2);

    readonly SemaphoreSlim CommandGate = new(1, 1);
    readonly Queue<TaskCompletionSource<TorReply>> PendingReplies = new();
    readonly Lock PendingGate = new();

    TcpClient? Client;
    NetworkStream? Stream;
    StreamWriter? Writer;
    CancellationTokenSource? ReaderCancellation;
    Task? ReaderTask;
    volatile bool Closed;
    int ConnectionGeneration;
    int Disposed;

    /// <summary>Whether the control socket is currently open, authenticated, and not disposed.</summary>
    public bool IsConnected => Volatile.Read(ref Disposed) == 0 && !Closed && Client?.Connected == true;

    /// <summary>Raised when Tor emits a <c>BOOTSTRAP</c> status event.</summary>
    public event Action<BootstrapStatus>? BootstrapChanged;

    /// <summary>Raised for every <c>650</c> asynchronous status line emitted by Tor.</summary>
    public event Action<string>? NoticeReceived;

    /// <summary>Raised once when the control reader loop terminates.</summary>
    public event Action? Disconnected;

    /// <summary>
    /// Connects to Tor's loopback control port, authenticates using the 32-byte cookie file (retrying
    /// once on <c>515</c> or immediate socket-close rotation races), and subscribes to <c>STATUS_CLIENT</c>.
    /// </summary>
    /// <param name="controlPort">Local loopback control port opened by Tor.</param>
    /// <param name="cookieFilePath">Path to Tor's <c>control_auth_cookie</c> file.</param>
    /// <param name="cancellationToken">Cancellation token aborting connection or cookie polling.</param>
    public async Task ConnectAsync(int controlPort, string cookieFilePath, CancellationToken cancellationToken)
    {
        Stopwatch stopwatch = Stopwatch.StartNew();
        try
        {
            byte[] cookie = await ReadCookieAsync(cookieFilePath, cancellationToken).ConfigureAwait(false);

            for (int authAttempt = 0; authAttempt < MaxAuthAttempts; authAttempt++)
            {
                bool canRetryRotation = authAttempt == 0 && !cancellationToken.IsCancellationRequested;
                try
                {
                    Closed = false;
                    Client = new TcpClient();
                    await Client.ConnectAsync(IPAddress.Loopback, controlPort, cancellationToken)
                        .AsTask()
                        .WaitAsync(cancellationToken)
                        .ConfigureAwait(false);

                    NetworkStream activeStream = Client.GetStream();
                    Stream = activeStream;
                    Writer = new StreamWriter(activeStream, new UTF8Encoding(false), bufferSize: StreamBufferSize, leaveOpen: true)
                    {
                        AutoFlush = true,
                        NewLine = ProtocolLineEnding
                    };

                    int generation = Interlocked.Increment(ref ConnectionGeneration);
                    ReaderCancellation = new CancellationTokenSource();
                    CancellationToken readerToken = ReaderCancellation.Token;
                    ReaderTask = Task.Run(() => ReadLoopAsync(activeStream, generation, readerToken), CancellationToken.None);

                    string hexCookie = Convert.ToHexString(cookie);
                    TorReply authReply;
                    try
                    {
                        authReply = await SendAsync($"{CommandAuthenticate} {hexCookie}", cancellationToken).ConfigureAwait(false);
                    }
                    catch (Exception authException) when (canRetryRotation && authException is IOException or SocketException)
                    {
                        // Tor often sends 515 and immediately closes the TCP socket when a rotated cookie
                        // replaces an outdated one; reset only this socket and reload the fresh cookie.
                        Log(
                            $"Tor control connection closed during initial cookie authentication ({authException.GetType().Name}); reloading cookie and retrying",
                            isRun: IsLogEnabled);
                        await CloseSocketForRetryAsync().ConfigureAwait(false);
                        await Task.Delay(CookiePollInterval, cancellationToken).ConfigureAwait(false);
                        cookie = await ReadCookieAsync(cookieFilePath, cancellationToken).ConfigureAwait(false);
                        continue;
                    }

                    if (!authReply.IsOk)
                    {
                        if (canRetryRotation)
                        {
                            await CloseSocketForRetryAsync().ConfigureAwait(false);
                            await Task.Delay(CookiePollInterval, cancellationToken).ConfigureAwait(false);
                            cookie = await ReadCookieAsync(cookieFilePath, cancellationToken).ConfigureAwait(false);
                            continue;
                        }

                        throw new InvalidOperationException($"Tor rejected the control cookie: {authReply.Code} {authReply.Text}");
                    }

                    TorReply eventsReply = await SendAsync(CommandSetEventsStatusClient, cancellationToken).ConfigureAwait(false);
                    if (!eventsReply.IsOk)
                    {
                        Log($"SETEVENTS was refused: {eventsReply.Code} {eventsReply.Text}", isRun: IsLogEnabled);
                    }

                    Log($"Control port authenticated on {AppConstants.LoopbackIpv4}:{controlPort}", isRun: IsLogEnabled);
                    return;
                }
                catch
                {
                    await DisposeAsync().ConfigureAwait(false);
                    throw;
                }
            }
        }
        finally
        {
            stopwatch.Stop();
            Log(
                $"TorControlClient.ConnectAsync finished; connected={IsConnected}; elapsedMs={stopwatch.Elapsed.TotalMilliseconds:F1}",
                isRun: IsLogEnabled);
        }
    }

    /// <summary>Sends a single serialized Tor control command and awaits its framed reply.</summary>
    /// <param name="command">Raw control protocol command line without trailing CRLF.</param>
    /// <param name="cancellationToken">Optional cancellation token aborting the wait.</param>
    /// <returns>Complete <see cref="TorReply"/> frame returned by Tor.</returns>
    public async Task<TorReply> SendAsync(string command, CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref Disposed) != 0 || Closed || Writer is null)
        {
            throw new IOException("The control connection is not open.");
        }

        bool gateAcquired = false;
        try
        {
            await CommandGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            gateAcquired = true;
        }
        catch (ObjectDisposedException)
        {
            throw new IOException("The control connection is closed.");
        }

        try
        {
            StreamWriter? writer = Writer;
            if (Volatile.Read(ref Disposed) != 0 || writer is null)
            {
                throw new IOException("The control connection is closed.");
            }

            var replySource = new TaskCompletionSource<TorReply>(TaskCreationOptions.RunContinuationsAsynchronously);

            lock (PendingGate)
            {
                if (Closed || Volatile.Read(ref Disposed) != 0)
                {
                    throw new IOException("The control connection is closed.");
                }

                PendingReplies.Enqueue(replySource);
            }

            TimeSpan effectiveTimeout = TimeSpan.FromMilliseconds(
                Math.Clamp(CommandTimeout.TotalMilliseconds, MinCommandTimeoutMilliseconds, MaxCommandTimeoutMilliseconds));
            using CancellationTokenSource timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutSource.CancelAfter(effectiveTimeout);

            try
            {
                await writer.WriteLineAsync(command.AsMemory(), timeoutSource.Token)
                    .WaitAsync(timeoutSource.Token)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                FailAllPending(new IOException("The control command was canceled while writing."));
                throw;
            }
            catch (Exception writeException)
            {
                var ioError = new IOException("Writing to the Tor control connection failed.", writeException);
                FailAllPending(ioError);
                throw ioError;
            }

            using CancellationTokenRegistration registration = timeoutSource.Token.Register(() =>
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    replySource.TrySetCanceled(cancellationToken);
                }
                else
                {
                    var timeoutError = new TimeoutException(
                        $"Tor control command '{command.Split(' ')[0]}' timed out after {effectiveTimeout.TotalSeconds:0.#}s.");
                    FailAllPending(timeoutError);
                    try
                    {
                        Stream?.Dispose();
                        Client?.Dispose();
                    }
                    catch
                    {
                        // Closing stalled transport stream on command timeout.
                    }

                    replySource.TrySetException(timeoutError);
                }
            });

            return await replySource.Task.ConfigureAwait(false);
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
                    CommandGate.Release();
                }
                catch (ObjectDisposedException)
                {
                    // Disposed during concurrent shutdown.
                }
            }
        }
    }

    #region Typed Control Queries And Signals

    /// <summary>Queries Tor's single-line <c>GETINFO</c> value for <paramref name="key"/>.</summary>
    /// <param name="key">Tor <c>GETINFO</c> key name.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Associated value text, or <c>null</c> if unavailable or rejected.</returns>
    public async Task<string?> GetInfoAsync(string key, CancellationToken cancellationToken = default)
    {
        try
        {
            TorReply reply = await SendAsync($"{CommandGetInfo} {key}", cancellationToken).ConfigureAwait(false);
            if (!reply.IsOk)
            {
                return null;
            }

            string prefix = key + "=";
            foreach (string line in reply.Lines)
            {
                if (line.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    return line[prefix.Length..];
                }
            }

            return null;
        }
        catch (Exception exception) when (exception is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            Log($"GETINFO {key} failed", exception, isRun: IsLogEnabled);
            return null;
        }
    }

    /// <summary>Queries a multiline <c>GETINFO</c> block such as <c>circuit-status</c> or relay descriptors.</summary>
    /// <param name="key">Tor <c>GETINFO</c> key name.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Reply lines excluding the closing <c>250 OK</c>, or empty when unavailable.</returns>
    public async Task<IReadOnlyList<string>> GetInfoLinesAsync(string key, CancellationToken cancellationToken = default)
    {
        try
        {
            TorReply reply = await SendAsync($"{CommandGetInfo} {key}", cancellationToken).ConfigureAwait(false);
            if (!reply.IsOk)
            {
                return [];
            }

            string prefix = key + "=";
            int startIndex = -1;
            for (int index = 0; index < reply.Lines.Count; index++)
            {
                if (reply.Lines[index].StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    startIndex = index;
                    break;
                }
            }

            if (startIndex < 0)
            {
                return [];
            }

            List<string> lines = [];
            string inlineValue = reply.Lines[startIndex][prefix.Length..];
            if (inlineValue.Length > 0)
            {
                lines.Add(inlineValue);
            }

            int exclusiveEnd = reply.Lines.Count > startIndex + 1 &&
                               reply.Lines[^1].Equals("OK", StringComparison.Ordinal)
                ? reply.Lines.Count - 1
                : reply.Lines.Count;
            for (int index = startIndex + 1; index < exclusiveEnd; index++)
            {
                lines.Add(reply.Lines[index]);
            }

            return lines;
        }
        catch (Exception exception) when (exception is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            Log($"GETINFO {key} failed", exception, isRun: IsLogEnabled);
            return [];
        }
    }

    /// <summary>Queries Tor's current <c>status/bootstrap-phase</c> line.</summary>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Bootstrap phase text, or <c>null</c> if unavailable.</returns>
    public Task<string?> GetBootstrapPhaseAsync(CancellationToken cancellationToken = default) =>
        GetInfoAsync(InfoBootstrapPhase, cancellationToken);

    /// <summary>Checks whether Tor currently reports at least one usable general-purpose circuit.</summary>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns><c>true</c> when <c>status/circuit-established</c> equals <c>"1"</c>.</returns>
    public async Task<bool> IsCircuitEstablishedAsync(CancellationToken cancellationToken = default) =>
        await GetInfoAsync(InfoCircuitEstablished, cancellationToken).ConfigureAwait(false) == "1";

    /// <summary>Queries Tor's <c>circuit-status</c> lines.</summary>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Active circuit descriptions.</returns>
    public Task<IReadOnlyList<string>> GetCircuitStatusLinesAsync(CancellationToken cancellationToken = default) =>
        GetInfoLinesAsync(InfoCircuitStatus, cancellationToken);

    /// <summary>Queries Tor's consensus network-status entry for <paramref name="fingerprint"/>.</summary>
    /// <param name="fingerprint">40-character hexadecimal relay identity fingerprint.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Network-status lines for the relay, or empty if unknown.</returns>
    public Task<IReadOnlyList<string>> GetNetworkStatusLinesAsync(string fingerprint, CancellationToken cancellationToken = default) =>
        GetInfoLinesAsync(InfoNetworkStatusPrefix + fingerprint, cancellationToken);

    /// <summary>Queries Tor's cached relay or bridge descriptor for <paramref name="fingerprint"/>.</summary>
    /// <param name="fingerprint">40-character hexadecimal relay or bridge identity fingerprint.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Descriptor lines, or empty if unavailable.</returns>
    public Task<IReadOnlyList<string>> GetDescriptorLinesAsync(string fingerprint, CancellationToken cancellationToken = default) =>
        GetInfoLinesAsync(InfoDescriptorPrefix + fingerprint, cancellationToken);

    /// <summary>Reads cumulative Tor protocol bytes read or written, returning <c>null</c> if unavailable.</summary>
    /// <param name="read"><c>true</c> for received bytes; <c>false</c> for transmitted bytes.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Cumulative byte counter, or <c>null</c> when parsing failed.</returns>
    public async Task<long?> TryGetTrafficBytesAsync(bool read, CancellationToken cancellationToken = default)
    {
        string? value = await GetInfoAsync(read ? InfoTrafficRead : InfoTrafficWritten, cancellationToken).ConfigureAwait(false);
        return long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long bytes)
            ? bytes
            : null;
    }

    /// <summary>Reads cumulative Tor protocol bytes read or written, defaulting to <c>0</c> if unavailable.</summary>
    /// <param name="read"><c>true</c> for received bytes; <c>false</c> for transmitted bytes.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Cumulative byte counter.</returns>
    public async Task<long> GetTrafficAsync(bool read, CancellationToken cancellationToken = default) =>
        await TryGetTrafficBytesAsync(read, cancellationToken).ConfigureAwait(false) ?? 0;

    /// <summary>Resolves the two-letter ISO country code for <paramref name="ipAddress"/> using Tor's local GeoIP database.</summary>
    /// <param name="ipAddress">IPv4 or IPv6 address literal.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Two-letter country code, or <c>null</c> when unknown.</returns>
    public async Task<string?> LookupCountryAsync(string ipAddress, CancellationToken cancellationToken = default)
    {
        string? value = await GetInfoAsync(InfoIpToCountryPrefix + ipAddress, cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(value) || value.Equals(UnknownCountryCode, StringComparison.Ordinal))
        {
            return null;
        }

        return value.Trim();
    }

    /// <summary>Requests fresh Tor circuits via <c>SIGNAL NEWNYM</c>.</summary>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns><c>true</c> when Tor accepted the signal.</returns>
    public async Task<bool> NewIdentityAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            TorReply reply = await SendAsync(CommandSignalNewNym, cancellationToken).ConfigureAwait(false);
            return reply.IsOk;
        }
        catch (Exception exception) when (exception is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            Log("SIGNAL NEWNYM failed", exception, isRun: IsLogEnabled);
            return false;
        }
    }

    /// <summary>Requests a clean cooperative Tor shutdown via <c>SIGNAL HALT</c>.</summary>
    /// <param name="cancellationToken">Optional cancellation token bounding the handshake wait.</param>
    /// <returns><c>true</c> when Tor acknowledged <c>SIGNAL HALT</c>.</returns>
    public async Task<bool> SignalHaltAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            TorReply reply = await SendAsync(CommandSignalHalt, cancellationToken).ConfigureAwait(false);
            return reply.IsOk;
        }
        catch (Exception exception) when (exception is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            Log($"SIGNAL HALT did not go through ({exception.GetType().Name}), terminating instead", isRun: IsLogEnabled);
            return false;
        }
    }

    #endregion

    /// <summary>Stops the background reader loop and disposes all sockets, streams, and synchronization primitives.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref Disposed, 1) == 1)
        {
            return;
        }

        FailAllPending(new IOException("The control connection is closing."));

        try
        {
            if (ReaderCancellation is not null)
            {
                await ReaderCancellation.CancelAsync().ConfigureAwait(false);
            }
        }
        catch (Exception exception)
        {
            Log("Cancelling the control reader failed", exception, isRun: IsLogEnabled);
        }

        Writer?.Dispose();
        Stream?.Dispose();
        Client?.Dispose();

        try
        {
            if (ReaderTask is not null)
            {
                await ReaderTask.WaitAsync(ReaderStopTimeout).ConfigureAwait(false);
            }
        }
        catch (Exception exception) when (exception is TimeoutException or OperationCanceledException)
        {
            // Socket was already closed above; proceed with final disposal.
        }
        catch (Exception exception)
        {
            Log("Waiting for the control reader failed", exception, isRun: IsLogEnabled);
        }

        ReaderCancellation?.Dispose();
        CommandGate.Dispose();
    }

    #region Internal Framing And Socket Lifecycle

    /// <summary>Tears down only the initial authentication socket and reader so cookie-rotation retry starts with clean state.</summary>
    async Task CloseSocketForRetryAsync()
    {
        Interlocked.Increment(ref ConnectionGeneration);
        Task? readerTask = ReaderTask;
        try
        {
            if (ReaderCancellation is not null)
            {
                try
                {
                    await ReaderCancellation.CancelAsync().ConfigureAwait(false);
                }
                catch
                {
                    // Continue tearing down the socket below.
                }
            }

            Writer?.Dispose();
            Writer = null;
            Stream?.Dispose();
            Stream = null;
            Client?.Dispose();
            Client = null;

            if (readerTask is not null)
            {
                try
                {
                    await readerTask.WaitAsync(ReaderStopTimeout).ConfigureAwait(false);
                }
                catch
                {
                    // Reader already terminated or timed out.
                }
            }
        }
        finally
        {
            ReaderCancellation?.Dispose();
            ReaderCancellation = null;
            ReaderTask = null;
            lock (PendingGate)
            {
                PendingReplies.Clear();
                Closed = false;
            }
        }
    }

    /// <summary>Polls <paramref name="path"/> until Tor writes its complete 32-byte control authentication cookie.</summary>
    /// <param name="path">Full path to <c>control_auth_cookie</c>.</param>
    /// <param name="cancellationToken">Cancellation token aborting cookie polling.</param>
    /// <returns>32-byte raw control cookie.</returns>
    static async Task<byte[]> ReadCookieAsync(string path, CancellationToken cancellationToken)
    {
        int maxAttempts = Math.Max(1, CookiePollAttempts);
        for (int attempt = 0; attempt < maxAttempts; attempt++)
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
                    if (stream.Length == ControlCookieLengthBytes)
                    {
                        byte[] bytes = new byte[ControlCookieLengthBytes];
                        await stream.ReadExactlyAsync(bytes, cancellationToken)
                            .AsTask()
                            .WaitAsync(cancellationToken)
                            .ConfigureAwait(false);
                        return bytes;
                    }
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or EndOfStreamException)
            {
                // Tor or real-time antivirus still holds the cookie while creating it.
            }

            await Task.Delay(CookiePollInterval, cancellationToken).ConfigureAwait(false);
        }

        throw new FileNotFoundException($"Tor did not create its control cookie at {path}.", path);
    }

    /// <summary>Continuously reads control-protocol frames from <paramref name="stream"/>, demultiplexing <c>650</c> events from command replies.</summary>
    /// <param name="stream">Active control TCP stream owned by connection <paramref name="generation"/>.</param>
    /// <param name="generation">Monotonic connection generation preventing a superseded reader from closing a newer retry socket.</param>
    /// <param name="cancellationToken">Reader stop cancellation token.</param>
    async Task ReadLoopAsync(NetworkStream stream, int generation, CancellationToken cancellationToken)
    {
        using var reader = new StreamReader(
            stream,
            new UTF8Encoding(false),
            detectEncodingFromByteOrderMarks: false,
            bufferSize: StreamBufferSize,
            leaveOpen: true);

        List<string> responseBuffer = [];
        List<string> eventBuffer = [];
        bool activeIsEvent = false;
        bool responseInData = false;
        bool eventInData = false;

        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                string? line = await reader.ReadLineAsync(cancellationToken)
                    .AsTask()
                    .WaitAsync(cancellationToken)
                    .ConfigureAwait(false);
                if (line is null)
                {
                    break;
                }

                if (activeIsEvent ? eventInData : responseInData)
                {
                    if (line == ".")
                    {
                        if (activeIsEvent)
                        {
                            eventInData = false;
                        }
                        else
                        {
                            responseInData = false;
                        }

                        continue;
                    }

                    List<string> targetDataBuffer = activeIsEvent ? eventBuffer : responseBuffer;
                    targetDataBuffer.Add(line.StartsWith("..", StringComparison.Ordinal) ? line[1..] : line);
                    continue;
                }

                if (line.Length < 4 ||
                    !int.TryParse(line.AsSpan(0, 3), NumberStyles.None, CultureInfo.InvariantCulture, out int lineCode) ||
                    line[3] is not (' ' or '-' or '+'))
                {
                    (activeIsEvent ? eventBuffer : responseBuffer).Add(line);
                    continue;
                }

                activeIsEvent = lineCode == AsyncEventReplyCode;
                List<string> activeBuffer = activeIsEvent ? eventBuffer : responseBuffer;
                char separator = line[3];
                string payload = line.Length > 4 ? line[4..] : string.Empty;

                if (separator == '+')
                {
                    activeBuffer.Add(payload);
                    if (activeIsEvent)
                    {
                        eventInData = true;
                    }
                    else
                    {
                        responseInData = true;
                    }

                    continue;
                }

                if (separator == '-')
                {
                    activeBuffer.Add(payload);
                    continue;
                }

                activeBuffer.Add(payload);
                var reply = new TorReply(lineCode, activeBuffer.ToArray());
                activeBuffer.Clear();
                activeIsEvent = false;

                if (lineCode == AsyncEventReplyCode)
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
        catch (Exception exception)
        {
            Log("The control connection read loop stopped", exception, isRun: IsLogEnabled);
        }
        finally
        {
            if (Volatile.Read(ref ConnectionGeneration) == generation)
            {
                FailAllPending(new IOException("The control connection closed."));

                try
                {
                    Disconnected?.Invoke();
                }
                catch (Exception exception)
                {
                    Log("A Disconnected handler threw", exception, isRun: IsLogEnabled);
                }
            }
        }
    }

    /// <summary>Parses <c>650</c> event lines for <c>BOOTSTRAP</c> progress updates and notifies event subscribers.</summary>
    /// <param name="reply">Completed <c>650</c> asynchronous event frame.</param>
    void DispatchAsyncEvent(TorReply reply)
    {
        foreach (string line in reply.Lines)
        {
            if (line.Contains("BOOTSTRAP", StringComparison.Ordinal))
            {
                Match match = BootstrapPattern().Match(line);
                if (match.Success)
                {
                    int progress = int.Parse(match.Groups["progress"].Value, CultureInfo.InvariantCulture);
                    string tag = match.Groups["tag"].Success ? match.Groups["tag"].Value : string.Empty;
                    string summary = match.Groups["summary"].Success ? match.Groups["summary"].Value : string.Empty;

                    try
                    {
                        BootstrapChanged?.Invoke(new BootstrapStatus(progress, tag, summary));
                    }
                    catch (Exception exception)
                    {
                        Log("A BootstrapChanged handler threw", exception, isRun: IsLogEnabled);
                    }
                }
            }

            try
            {
                NoticeReceived?.Invoke(line);
            }
            catch (Exception exception)
            {
                Log("A NoticeReceived handler threw", exception, isRun: IsLogEnabled);
            }
        }
    }

    /// <summary>Dequeues the oldest waiting command source and fulfills it with <paramref name="reply"/>.</summary>
    /// <param name="reply">Completed non-<c>650</c> control reply frame.</param>
    void CompleteNextPending(TorReply reply)
    {
        TaskCompletionSource<TorReply>? pending = null;

        lock (PendingGate)
        {
            if (PendingReplies.Count > 0)
            {
                pending = PendingReplies.Dequeue();
            }
        }

        pending?.TrySetResult(reply);
    }

    /// <summary>Marks the control channel closed and faults all queued waiting command sources with <paramref name="exception"/>.</summary>
    /// <param name="exception">Terminal transport or timeout exception.</param>
    void FailAllPending(Exception exception)
    {
        lock (PendingGate)
        {
            Closed = true;
            while (PendingReplies.Count > 0)
            {
                PendingReplies.Dequeue().TrySetException(exception);
            }
        }
    }

    /// <summary>Compiled pattern extracting <c>PROGRESS</c>, <c>TAG</c>, and <c>SUMMARY</c> fields from Tor <c>BOOTSTRAP</c> events.</summary>
    /// <returns>Compiled bootstrap status regular expression.</returns>
    [GeneratedRegex(
        """BOOTSTRAP\s+PROGRESS=(?<progress>\d+)(?:\s+TAG=(?<tag>\S+))?(?:\s+SUMMARY="(?<summary>[^"]*)")?""",
        RegexOptions.ExplicitCapture)]
    private static partial Regex BootstrapPattern();

    #endregion
}
