using System.Net;
using System.Net.Sockets;
using System.Text;
using TorVpnForWindows.Core;

namespace TorVpnForWindows.Verification;

/// <summary>
/// Checks how the control client reads Tor's replies, and how the entry address is found from them,
/// against a stand-in for Tor's control port on 127.0.0.1 that answers with recorded reply shapes.
///
/// No Tor, no network, no privileges. The cookie file lives in a temporary folder that is removed.
/// </summary>
internal static class ControlCases
{
    private const string Bridge = "F228C0A440F33D338C8A38C9313BE5587533CD2B";
    private const string Middle = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string Exit = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    private const string Relay = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";

    private static int _failures;

    public static async Task<int> RunAsync(string folder)
    {
        Directory.CreateDirectory(folder);
        var cookie = Path.Combine(folder, "control_auth_cookie");
        await File.WriteAllBytesAsync(cookie, new byte[32]);

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var stop = new CancellationTokenSource();
        var server = ServeAsync(listener, stop.Token);

        try
        {
            await using var control = new TorControlClient();
            await control.ConnectAsync(port, cookie, CancellationToken.None);

            var circuits = await control.GetInfoLinesAsync("circuit-status");
            Say($"circuit-status: {string.Join(" | ", circuits)}");

            Check("a data block keeps every line, including one that starts with a three digit number",
                circuits.Count == 3 && circuits[1].StartsWith("123 BUILT", StringComparison.Ordinal));

            Check("a data line sent with a doubled leading dot comes back with one",
                circuits.Count == 3 && circuits[2] == ".not the end");

            Check("the reply after a data block is still matched to its own command",
                await control.GetInfoAsync("status/circuit-established") == "1");

            Check("the first hop of the built circuit is the bridge",
                EntryNodeChecker.FirstHopOf(circuits) == Bridge);

            var withBridgeLine = await EntryNodeChecker.QueryAsync(control,
                [$"obfs4 86.94.218.55:9085 {Bridge} cert=abc iat-mode=0"], CancellationToken.None);

            Check("with the bridge line the entry is its address, and the country comes from Tor",
                withBridgeLine is { Address: "86.94.218.55:9085", CountryCode: "NL" });

            var fromDescriptor = await EntryNodeChecker.QueryAsync(control, [], CancellationToken.None);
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
                EntryNodeChecker.FromNetworkStatus([$"r guard AAAA BBBB 2026-09-14 09:00:00 1.2.3.4 9001 0", "s Fast Guard Running Stable Valid"]) == "1.2.3.4:9001");

            Check("a circuit that is only launched is not taken as the entry",
                EntryNodeChecker.FirstHopOf(["5 LAUNCHED BUILD_FLAGS=NEED_CAPACITY PURPOSE=GENERAL"]) is null);

            Check("an internal directory circuit is not taken as the entry",
                EntryNodeChecker.FirstHopOf([$"9 BUILT ${Relay}~dir BUILD_FLAGS=ONEHOP_TUNNEL,IS_INTERNAL PURPOSE=CONFLUX_UNLINKED"]) is null);

            Check("a built circuit using '=' nickname separator and a 'Bridge ' prefixed line both resolve accurately",
                EntryNodeChecker.FirstHopOf([$"12 BUILT ${Bridge}=LibertyBridge,${Middle}=mid,${Exit}=exit PURPOSE=GENERAL"]) == Bridge &&
                EntryNodeChecker.FromBridgeLines(Bridge, [$"Bridge webtunnel 192.0.2.3:1 {Bridge} url=https://x/"]) == "webtunnel");

            await control.DisposeAsync();
            var disposedCleanly = false;
            try
            {
                await control.SendAsync("SIGNAL HALT");
            }
            catch (IOException)
            {
                disposedCleanly = true;
            }
            Check("sending after disposal throws IOException instead of ObjectDisposedException", disposedCleanly && !control.IsConnected);

            Check("515 cookie-rotation auth retry closes first socket cleanly without poisoning retry reader",
                await VerifyCookieRotationAuthRetryAsync(folder));

            Check("SOCKS5 client connects with remote domain resolution (ATYP 0x03)",
                await VerifySocks5DomainHandshakeAsync());
        }
        catch (Exception ex)
        {
            Fail($"run: {ex}");
        }
        finally
        {
            await stop.CancelAsync();
            listener.Stop();

            try
            {
                await server;
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException or IOException)
            {
                // Stopped on purpose.
            }

            Directory.Delete(folder, recursive: true);
        }

        Say(_failures == 0 ? "RESULT: ALL CHECKS PASSED" : $"RESULT: {_failures} CHECK(S) FAILED");
        return _failures == 0 ? 0 : 1;
    }

    /// <summary>Answers one client the way Tor's control port does.</summary>
    private static async Task ServeAsync(TcpListener listener, CancellationToken token)
    {
        using var client = await listener.AcceptTcpClientAsync(token);
        using var stream = client.GetStream();
        using var reader = new StreamReader(stream, new UTF8Encoding(false));
        await using var writer = new StreamWriter(stream, new UTF8Encoding(false)) { NewLine = "\r\n", AutoFlush = true };

        while (!token.IsCancellationRequested)
        {
            var command = await reader.ReadLineAsync(token);
            if (command is null)
            {
                return;
            }

            var reply = command switch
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

                // A bridge is not in the consensus; Tor answers with an error.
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

    private static async Task<bool> VerifySocks5DomainHandshakeAsync()
    {
        using var socksListener = new TcpListener(IPAddress.Loopback, 0);
        socksListener.Start();
        var socksPort = ((IPEndPoint)socksListener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            try
            {
                using var client = await socksListener.AcceptTcpClientAsync();
                using var stream = client.GetStream();
                var greeting = new byte[16];
                var read = await stream.ReadAsync(greeting.AsMemory(0, 3));
                if (read < 3 || greeting[0] != 0x05)
                {
                    return (Atyp: (byte)0, Host: string.Empty);
                }

                await stream.WriteAsync(new byte[] { 0x05, 0x00 });
                var header = new byte[5];
                await stream.ReadExactlyAsync(header);
                var atyp = header[3];
                if (atyp != 0x03)
                {
                    return (Atyp: atyp, Host: string.Empty);
                }

                var hostBytes = new byte[header[4]];
                await stream.ReadExactlyAsync(hostBytes);
                return (Atyp: atyp, Host: Encoding.ASCII.GetString(hostBytes));
            }
            finally
            {
                socksListener.Stop();
            }
        });

        _ = await ExitIpChecker.QueryAsync(socksPort, control: null, CancellationToken.None);
        var observed = await serverTask.WaitAsync(TimeSpan.FromSeconds(5));
        return observed.Atyp == 0x03 &&
               string.Equals(observed.Host, "check.torproject.org", StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<bool> VerifyCookieRotationAuthRetryAsync(string folder)
    {
        var retryCookiePath = Path.Combine(folder, "retry_auth_cookie");
        var staleCookie = Enumerable.Range(0, 32).Select(i => (byte)(0xA0 + i)).ToArray();
        var freshCookie = Enumerable.Range(0, 32).Select(i => (byte)(0x10 + i)).ToArray();
        var freshHex = Convert.ToHexString(freshCookie);
        await File.WriteAllBytesAsync(retryCookiePath, staleCookie);

        using var retryListener = new TcpListener(IPAddress.Loopback, 0);
        retryListener.Start();
        var port = ((IPEndPoint)retryListener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            // Connection 1: client authenticates with stale cookie -> overwrite cookie with freshCookie and reply 515.
            using (var first = await retryListener.AcceptTcpClientAsync())
            await using (var s1 = first.GetStream())
            using (var r1 = new StreamReader(s1, Encoding.ASCII))
            await using (var w1 = new StreamWriter(s1, Encoding.ASCII) { AutoFlush = true, NewLine = "\r\n" })
            {
                _ = await r1.ReadLineAsync();
                await File.WriteAllBytesAsync(retryCookiePath, freshCookie);
                await w1.WriteLineAsync("515 Authentication failed: Wrong length or stale cookie");
            }

            // Connection 2: client must reconnect with freshCookie and complete SETEVENTS + GETINFO cleanly.
            using (var second = await retryListener.AcceptTcpClientAsync())
            await using (var s2 = second.GetStream())
            using (var r2 = new StreamReader(s2, Encoding.ASCII))
            await using (var w2 = new StreamWriter(s2, Encoding.ASCII) { AutoFlush = true, NewLine = "\r\n" })
            {
                var authLine = await r2.ReadLineAsync();
                if (!string.Equals(authLine, $"AUTHENTICATE {freshHex}", StringComparison.OrdinalIgnoreCase))
                {
                    await w2.WriteLineAsync("515 Unexpected cookie");
                    return false;
                }

                await w2.WriteLineAsync("250 OK");
                var setEvents = await r2.ReadLineAsync();
                if (setEvents is null || !setEvents.StartsWith("SETEVENTS ", StringComparison.Ordinal))
                {
                    return false;
                }

                await w2.WriteLineAsync("250 OK");
                var getInfo = await r2.ReadLineAsync();
                if (string.Equals(getInfo, "GETINFO status/circuit-established", StringComparison.Ordinal))
                {
                    await w2.WriteLineAsync("250-status/circuit-established=1");
                    await w2.WriteLineAsync("250 OK");
                }

                return true;
            }
        });

        await using var retryClient = new TorControlClient();
        await retryClient.ConnectAsync(port, retryCookiePath, CancellationToken.None);
        var val = await retryClient.GetInfoAsync("status/circuit-established");
        var serverOk = await serverTask.WaitAsync(TimeSpan.FromSeconds(5));
        return serverOk && val == "1";
    }

    private static void Check(string name, bool passed)
    {
        if (passed)
        {
            Say($"PASS  {name}");
            return;
        }

        Fail(name);
    }

    private static void Fail(string name)
    {
        _failures++;
        Say($"FAIL  {name}");
    }

    private static void Say(string line) => Console.WriteLine(line);
}
