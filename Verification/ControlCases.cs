using System.Net;
using System.Net.Sockets;
using System.Text;
using TorVpnForWindows.Core;

namespace TorVpnForWindows.Verification;

/// <summary>
/// Exercises <see cref="TorControlClient"/> and <see cref="EntryNodeChecker"/> against a local
/// loopback stand-in for Tor's control port with recorded protocol replies and edge cases.
/// </summary>
internal static class ControlCases
{
    const string Bridge = "F228C0A440F33D338C8A38C9313BE5587533CD2B";
    const string Middle = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const string Exit = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    const string Relay = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";
    const int CookieLengthBytes = 32;
    const int HandshakeTimeoutSeconds = 5;

    static int Failures;

    /// <summary>Runs every control-protocol, cookie-retry, and SOCKS5 verification case.</summary>
    /// <param name="folder">Disposable temporary folder for synthetic cookie files.</param>
    /// <returns><c>0</c> when every check passes; otherwise <c>1</c>.</returns>
    public static async Task<int> RunAsync(string folder)
    {
        Failures = 0;
        Directory.CreateDirectory(folder);
        string cookiePath = Path.Combine(folder, "control_auth_cookie");
        await File.WriteAllBytesAsync(cookiePath, new byte[CookieLengthBytes]);

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var stopSource = new CancellationTokenSource();
        Task serverTask = ServeAsync(listener, stopSource.Token);

        try
        {
            await using var control = new TorControlClient();
            await control.ConnectAsync(port, cookiePath, CancellationToken.None);

            IReadOnlyList<string> circuits = await control.GetCircuitStatusLinesAsync();
            Console.WriteLine($"circuit-status: {string.Join(" | ", circuits)}");

            Check("a data block keeps every line, including one that starts with a three digit number",
                circuits.Count == 3 && circuits[1].StartsWith("123 BUILT", StringComparison.Ordinal));

            Check("a data line sent with a doubled leading dot comes back with one",
                circuits.Count == 3 && circuits[2] == ".not the end");

            Check("the reply after a data block is still matched to its own command",
                await control.IsCircuitEstablishedAsync());

            Check("the first hop of the built circuit is the bridge",
                EntryNodeChecker.FirstHopOf(circuits) == Bridge);

            EntryInfo? withBridgeLine = await EntryNodeChecker.QueryAsync(
                control,
                [$"obfs4 86.94.218.55:9085 {Bridge} cert=abc iat-mode=0"],
                CancellationToken.None);

            Check("with the bridge line the entry is its address, and the country comes from Tor",
                withBridgeLine is { Address: "86.94.218.55:9085", CountryCode: "NL" });

            EntryInfo? fromDescriptor = await EntryNodeChecker.QueryAsync(control, [], CancellationToken.None);
            Check("without a bridge line the address comes from the bridge's descriptor",
                fromDescriptor is { Address: "86.94.218.55:9085", CountryCode: "NL" });

            Check("a snowflake bridge is shown by its transport, not its placeholder address",
                EntryNodeChecker.FromBridgeLines(Bridge, [$"snowflake 192.0.2.3:80 {Bridge} fingerprint={Bridge} url=https://x/"]) == "snowflake");

            Check("a meek bridge is shown as meek",
                EntryNodeChecker.FromBridgeLines(Bridge, [$"meek_lite 192.0.2.20:80 {Bridge} url=https://x/ front=y"]) == "meek" &&
                EntryNodeChecker.FromBridgeLines(Bridge, ["meek_lite 192.0.2.20:80 url=https://x/ front=y"]) == "meek");

            Check("a plain bridge line without a transport gives its address",
                EntryNodeChecker.FromBridgeLines(Bridge, [$"86.94.218.55:9085 {Bridge}"]) == "86.94.218.55:9085");

            Check("a relay's address comes from its network status entry",
                EntryNodeChecker.FromNetworkStatus(["r guard AAAA BBBB 2026-09-14 09:00:00 1.2.3.4 9001 0", "s Fast Guard Running Stable Valid"]) == "1.2.3.4:9001");

            Check("a circuit that is only launched is not taken as the entry",
                EntryNodeChecker.FirstHopOf(["5 LAUNCHED BUILD_FLAGS=NEED_CAPACITY PURPOSE=GENERAL"]) is null);

            Check("an internal directory circuit is not taken as the entry",
                EntryNodeChecker.FirstHopOf([$"9 BUILT ${Relay}~dir BUILD_FLAGS=ONEHOP_TUNNEL,IS_INTERNAL PURPOSE=CONFLUX_UNLINKED"]) is null);

            Check("a built circuit using '=' nickname separator and a 'Bridge ' prefixed line both resolve accurately",
                EntryNodeChecker.FirstHopOf([$"12 BUILT ${Bridge}=LibertyBridge,${Middle}=mid,${Exit}=exit PURPOSE=GENERAL"]) == Bridge &&
                EntryNodeChecker.FromBridgeLines(Bridge, [$"Bridge webtunnel 192.0.2.3:1 {Bridge} url=https://x/"]) == "webtunnel");

            await control.DisposeAsync();
            bool disposedCleanly = false;
            try
            {
                await control.SendAsync("SIGNAL HALT");
            }
            catch (IOException)
            {
                disposedCleanly = true;
            }

            Check("sending after disposal throws IOException instead of ObjectDisposedException",
                disposedCleanly && !control.IsConnected);

            Check("515 cookie-rotation auth retry closes first socket cleanly without poisoning retry reader",
                await VerifyCookieRotationAuthRetryAsync(folder, dropConnectionWithoutReply: false));

            Check("cookie-rotation immediate socket close (IOException) retries cleanly with fresh cookie",
                await VerifyCookieRotationAuthRetryAsync(folder, dropConnectionWithoutReply: true));

            Check("command timeout closes stalled control connection and clears pending state cleanly",
                await VerifyCommandTimeoutClosesStalledConnectionAsync(folder));

            Check("SOCKS5 client connects with remote domain resolution (ATYP 0x03)",
                await VerifySocks5DomainHandshakeAsync());
        }
        catch (Exception exception)
        {
            Fail($"run: {exception}");
        }
        finally
        {
            await stopSource.CancelAsync();
            listener.Stop();

            try
            {
                await serverTask;
            }
            catch (Exception exception) when (exception is OperationCanceledException or ObjectDisposedException or SocketException or IOException)
            {
                // Listener was stopped intentionally at test completion.
            }

            Directory.Delete(folder, recursive: true);
        }

        Console.WriteLine(Failures == 0 ? "RESULT: ALL CHECKS PASSED" : $"RESULT: {Failures} CHECK(S) FAILED");
        return Failures == 0 ? 0 : 1;
    }

    /// <summary>Serves canned Tor control-protocol replies and interleaved asynchronous <c>650</c> events on loopback.</summary>
    /// <param name="listener">Bound loopback listener accepting one control connection.</param>
    /// <param name="cancellationToken">Token stopping the mock server when verification completes.</param>
    static async Task ServeAsync(TcpListener listener, CancellationToken cancellationToken)
    {
        using TcpClient client = await listener.AcceptTcpClientAsync(cancellationToken);
        using NetworkStream stream = client.GetStream();
        using var reader = new StreamReader(stream, new UTF8Encoding(false));
        await using var writer = new StreamWriter(stream, new UTF8Encoding(false)) { NewLine = "\r\n", AutoFlush = true };

        while (!cancellationToken.IsCancellationRequested)
        {
            string? command = await reader.ReadLineAsync(cancellationToken);
            if (command is null)
            {
                return;
            }

            string reply = command switch
            {
                _ when command.StartsWith("AUTHENTICATE", StringComparison.Ordinal) => "250 OK",
                "SETEVENTS STATUS_CLIENT" => "250 OK",

                "GETINFO circuit-status" =>
                    "250+circuit-status=\r\n" +
                    "7 LAUNCHED BUILD_FLAGS=NEED_CAPACITY PURPOSE=GENERAL\r\n" +
                    $"123 BUILT ${Bridge}~LibertyBridge,${Middle}~middle,${Exit}~exit BUILD_FLAGS=NEED_CAPACITY PURPOSE=CONFLUX_LINKED TIME_CREATED=2026-09-14T09:46:31.000000\r\n" +
                    "..not the end\r\n" +
                    ".\r\n" +
                    "250 OK",

                "GETINFO status/circuit-established" => "250-status/circuit-established=1\r\n650 NOTICE interleaved\r\n250 OK",
                $"GETINFO ns/id/{Bridge}" => $"552 Unrecognized key \"ns/id/{Bridge}\"",

                $"GETINFO desc/id/{Bridge}" =>
                    $"250+desc/id/{Bridge}=\r\n" +
                    "router LibertyBridge 86.94.218.55 9085 0 0\r\n" +
                    "platform Tor 0.4.8.16 on Linux\r\n" +
                    ".\r\n" +
                    "250 OK",

                "GETINFO ip-to-country/86.94.218.55" => "250-ip-to-country/86.94.218.55=nl\r\n250 OK",

                _ => "510 Unrecognized command"
            };

            await writer.WriteLineAsync(reply);
        }
    }

    /// <summary>Verifies that <see cref="ExitIpChecker"/> negotiates SOCKS5 remote domain resolution (<c>ATYP 0x03</c>) without local DNS leakage.</summary>
    /// <returns><c>true</c> when the SOCKS5 client sends <c>ATYP 0x03</c> for <c>check.torproject.org</c>.</returns>
    static async Task<bool> VerifySocks5DomainHandshakeAsync()
    {
        using var socksListener = new TcpListener(IPAddress.Loopback, 0);
        socksListener.Start();
        int socksPort = ((IPEndPoint)socksListener.LocalEndpoint).Port;

        Task<(byte AddressType, string Host)> serverTask = Task.Run(async () =>
        {
            try
            {
                using TcpClient client = await socksListener.AcceptTcpClientAsync();
                using NetworkStream stream = client.GetStream();
                byte[] greeting = new byte[3];
                await stream.ReadExactlyAsync(greeting);
                if (greeting[0] != 0x05)
                {
                    return (AddressType: (byte)0, Host: string.Empty);
                }

                byte[] methodReply = [0x05, 0x00];
                await stream.WriteAsync(methodReply);
                byte[] header = new byte[5];
                await stream.ReadExactlyAsync(header);
                byte addressType = header[3];
                if (addressType != 0x03)
                {
                    return (AddressType: addressType, Host: string.Empty);
                }

                byte[] hostBytes = new byte[header[4]];
                await stream.ReadExactlyAsync(hostBytes);
                return (AddressType: addressType, Host: Encoding.ASCII.GetString(hostBytes));
            }
            finally
            {
                socksListener.Stop();
            }
        });

        _ = await ExitIpChecker.QueryAsync(socksPort, control: null, CancellationToken.None);
        (byte addressType, string host) = await serverTask.WaitAsync(TimeSpan.FromSeconds(HandshakeTimeoutSeconds));
        return addressType == 0x03 &&
               string.Equals(host, "check.torproject.org", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Verifies that <see cref="TorControlClient.ConnectAsync"/> recovers when Tor rotates <c>control_auth_cookie</c> mid-handshake.</summary>
    /// <param name="folder">Temporary folder holding the rotating cookie file.</param>
    /// <param name="dropConnectionWithoutReply">Whether the mock server drops the first socket immediately instead of sending <c>515</c>.</param>
    /// <returns><c>true</c> when the retry authenticates with the fresh cookie and completes subsequent commands.</returns>
    static async Task<bool> VerifyCookieRotationAuthRetryAsync(string folder, bool dropConnectionWithoutReply)
    {
        string cookieFileName = dropConnectionWithoutReply ? "retry_drop_cookie" : "retry_515_cookie";
        string retryCookiePath = Path.Combine(folder, cookieFileName);
        byte[] staleCookie = Enumerable.Range(0, CookieLengthBytes).Select(static index => (byte)(0xA0 + index)).ToArray();
        byte[] freshCookie = Enumerable.Range(0, CookieLengthBytes).Select(static index => (byte)(0x10 + index)).ToArray();
        string freshHex = Convert.ToHexString(freshCookie);
        await File.WriteAllBytesAsync(retryCookiePath, staleCookie);

        using var retryListener = new TcpListener(IPAddress.Loopback, 0);
        retryListener.Start();
        int port = ((IPEndPoint)retryListener.LocalEndpoint).Port;

        Task<bool> serverTask = Task.Run(async () =>
        {
            using (TcpClient firstClient = await retryListener.AcceptTcpClientAsync())
            await using (NetworkStream firstStream = firstClient.GetStream())
            using (var firstReader = new StreamReader(firstStream, Encoding.ASCII))
            await using (var firstWriter = new StreamWriter(firstStream, Encoding.ASCII) { AutoFlush = true, NewLine = "\r\n" })
            {
                _ = await firstReader.ReadLineAsync();
                await File.WriteAllBytesAsync(retryCookiePath, freshCookie);
                if (!dropConnectionWithoutReply)
                {
                    await firstWriter.WriteLineAsync("515 Authentication failed: Wrong length or stale cookie");
                }
            }

            using (TcpClient secondClient = await retryListener.AcceptTcpClientAsync())
            await using (NetworkStream secondStream = secondClient.GetStream())
            using (var secondReader = new StreamReader(secondStream, Encoding.ASCII))
            await using (var secondWriter = new StreamWriter(secondStream, Encoding.ASCII) { AutoFlush = true, NewLine = "\r\n" })
            {
                string? authLine = await secondReader.ReadLineAsync();
                if (!string.Equals(authLine, $"AUTHENTICATE {freshHex}", StringComparison.OrdinalIgnoreCase))
                {
                    await secondWriter.WriteLineAsync("515 Unexpected cookie");
                    return false;
                }

                await secondWriter.WriteLineAsync("250 OK");
                string? setEvents = await secondReader.ReadLineAsync();
                if (setEvents is null || !setEvents.StartsWith("SETEVENTS ", StringComparison.Ordinal))
                {
                    return false;
                }

                await secondWriter.WriteLineAsync("250 OK");
                string? getInfo = await secondReader.ReadLineAsync();
                if (string.Equals(getInfo, "GETINFO status/circuit-established", StringComparison.Ordinal))
                {
                    await secondWriter.WriteLineAsync("250-status/circuit-established=1");
                    await secondWriter.WriteLineAsync("250 OK");
                }

                return true;
            }
        });

        await using var retryClient = new TorControlClient();
        await retryClient.ConnectAsync(port, retryCookiePath, CancellationToken.None);
        bool established = await retryClient.IsCircuitEstablishedAsync();
        bool serverSucceeded = await serverTask.WaitAsync(TimeSpan.FromSeconds(HandshakeTimeoutSeconds));
        return serverSucceeded && established;
    }

    /// <summary>Verifies that an expired <see cref="TorControlClient.CommandTimeout"/> closes a wedged socket instead of leaking pending replies.</summary>
    /// <param name="folder">Temporary folder holding the synthetic cookie file.</param>
    /// <returns><c>true</c> when the stalled command faults with <see cref="TimeoutException"/> and marks the client disconnected.</returns>
    static async Task<bool> VerifyCommandTimeoutClosesStalledConnectionAsync(string folder)
    {
        string cookiePath = Path.Combine(folder, "stalled_cookie");
        await File.WriteAllBytesAsync(cookiePath, new byte[CookieLengthBytes]);

        using var stalledListener = new TcpListener(IPAddress.Loopback, 0);
        stalledListener.Start();
        int port = ((IPEndPoint)stalledListener.LocalEndpoint).Port;
        using var releaseStalledServer = new CancellationTokenSource();

        Task serverTask = Task.Run(async () =>
        {
            using TcpClient client = await stalledListener.AcceptTcpClientAsync(releaseStalledServer.Token);
            await using NetworkStream stream = client.GetStream();
            using var reader = new StreamReader(stream, Encoding.ASCII);
            await using var writer = new StreamWriter(stream, Encoding.ASCII) { AutoFlush = true, NewLine = "\r\n" };

            _ = await reader.ReadLineAsync(releaseStalledServer.Token);
            await writer.WriteLineAsync("250 OK");
            _ = await reader.ReadLineAsync(releaseStalledServer.Token);
            await writer.WriteLineAsync("250 OK");
            _ = await reader.ReadLineAsync(releaseStalledServer.Token);
            await Task.Delay(TimeSpan.FromSeconds(HandshakeTimeoutSeconds), releaseStalledServer.Token);
        });

        TimeSpan savedTimeout = TorControlClient.CommandTimeout;
        TorControlClient.CommandTimeout = TimeSpan.FromMilliseconds(250);
        try
        {
            await using var client = new TorControlClient();
            await client.ConnectAsync(port, cookiePath, CancellationToken.None);
            bool timedOut = false;
            try
            {
                _ = await client.SendAsync("GETINFO status/circuit-established", CancellationToken.None);
            }
            catch (TimeoutException)
            {
                timedOut = true;
            }

            return timedOut && !client.IsConnected;
        }
        finally
        {
            TorControlClient.CommandTimeout = savedTimeout;
            await releaseStalledServer.CancelAsync();
            stalledListener.Stop();
            try { await serverTask; } catch { }
        }
    }

    /// <summary>Records a passing or failing assertion result to standard output.</summary>
    /// <param name="name">Assertion description.</param>
    /// <param name="passed">Whether the assertion condition held.</param>
    static void Check(string name, bool passed)
    {
        if (passed)
        {
            Console.WriteLine($"PASS  {name}");
            return;
        }

        Fail(name);
    }

    /// <summary>Increments <see cref="Failures"/> and prints a failure line to standard output.</summary>
    /// <param name="name">Failed assertion description.</param>
    static void Fail(string name)
    {
        Failures++;
        Console.WriteLine($"FAIL  {name}");
    }
}
