using TorVpnForWindows.Config;

namespace TorVpnForWindows.Core;

/// <summary>Handles RFC 1928/1929 SOCKS5 framing for loopback router and upstream proxy handshakes.</summary>
static class Socks5Protocol
{
    const byte Version = 0x05;
    const byte AuthVersion = 0x01;
    const byte MethodNoAuth = 0x00;
    const byte MethodUserPass = 0x02;
    const byte MethodNoAcceptable = 0xFF;
    const byte CommandConnect = 0x01;
    const byte AddressIpv4 = 0x01;
    const byte AddressDomain = 0x03;
    const byte AddressIpv6 = 0x04;

    static readonly byte[] AuthSuccess = [AuthVersion, 0x00];
    static readonly byte[] AuthFailure = [AuthVersion, 0x01];
    static readonly byte[] ConnectSuccess = [Version, 0x00, 0x00, AddressIpv4, 0, 0, 0, 0, 0, 0];
    static readonly byte[] ConnectFailure = [Version, 0x01, 0x00, AddressIpv4, 0, 0, 0, 0, 0, 0];
    static readonly byte[] GreetingNoAuth = [Version, 0x01, MethodNoAuth];
    static readonly byte[] GreetingUserPass = [Version, 0x01, MethodUserPass];
    static readonly byte[] ReplyUserPass = [Version, MethodUserPass];
    static readonly byte[] ReplyNoAcceptable = [Version, MethodNoAcceptable];

    /// <summary>Validates a client SOCKS5 greeting using constant-time RFC 1929 username/password comparison.</summary>
    /// <param name="stream">Accepted downstream stream.</param>
    /// <param name="expectedUser">UTF-8 expected username bytes.</param>
    /// <param name="expectedPassword">UTF-8 expected password bytes.</param>
    /// <param name="token">Cancellation token.</param>
    /// <returns><c>true</c> when authenticated; otherwise <c>false</c>.</returns>
    public static async Task<bool> AuthenticateServerAsync(
        NetworkStream stream,
        byte[] expectedUser,
        byte[] expectedPassword,
        CancellationToken token)
    {
        byte[] header = new byte[2];
        if (!await ReadExactAsync(stream, header, token).ConfigureAwait(false) || header[0] != Version)
        {
            return false;
        }

        byte[] methods = new byte[header[1]];
        if (methods.Length > 0 && !await ReadExactAsync(stream, methods, token).ConfigureAwait(false))
        {
            return false;
        }

        if (!methods.Contains(MethodUserPass))
        {
            await stream.WriteAsync(ReplyNoAcceptable, token).ConfigureAwait(false);
            return false;
        }

        await stream.WriteAsync(ReplyUserPass, token).ConfigureAwait(false);
        byte[] authHeader = new byte[2];
        if (!await ReadExactAsync(stream, authHeader, token).ConfigureAwait(false) || authHeader[0] != AuthVersion)
        {
            return false;
        }

        byte[] userBytes = new byte[authHeader[1]];
        byte[] passLength = new byte[1];
        if (!await ReadExactAsync(stream, userBytes, token).ConfigureAwait(false) ||
            !await ReadExactAsync(stream, passLength, token).ConfigureAwait(false))
        {
            return false;
        }

        byte[] passBytes = new byte[passLength[0]];
        if (!await ReadExactAsync(stream, passBytes, token).ConfigureAwait(false))
        {
            return false;
        }

        bool valid = CryptographicOperations.FixedTimeEquals(userBytes, expectedUser) &&
                     CryptographicOperations.FixedTimeEquals(passBytes, expectedPassword);
        await stream.WriteAsync(valid ? AuthSuccess : AuthFailure, token).ConfigureAwait(false);
        return valid;
    }

    /// <summary>Reads a SOCKS5 <c>CONNECT</c> request header and normalizes domain targets.</summary>
    /// <param name="stream">Authenticated client stream.</param>
    /// <param name="token">Cancellation token.</param>
    /// <returns>Validity flag, optional domain, optional IP literal, and destination port.</returns>
    public static async Task<(bool Valid, string? Domain, string? Ip, int Port)> ReadConnectRequestAsync(
        NetworkStream stream,
        CancellationToken token)
    {
        byte[] header = new byte[4];
        if (!await ReadExactAsync(stream, header, token).ConfigureAwait(false) ||
            header[0] != Version ||
            header[1] != CommandConnect)
        {
            return (false, null, null, 0);
        }

        string? domain = null;
        string? ip = null;
        switch (header[3])
        {
            case AddressIpv4 or AddressIpv6:
                byte[] address = new byte[header[3] == AddressIpv4 ? 4 : 16];
                if (!await ReadExactAsync(stream, address, token).ConfigureAwait(false))
                {
                    return (false, null, null, 0);
                }

                ip = new IPAddress(address).ToString();
                break;
            case AddressDomain:
                byte[] lengthByte = new byte[1];
                if (!await ReadExactAsync(stream, lengthByte, token).ConfigureAwait(false))
                {
                    return (false, null, null, 0);
                }

                byte[] domainBytes = new byte[lengthByte[0]];
                if (!await ReadExactAsync(stream, domainBytes, token).ConfigureAwait(false))
                {
                    return (false, null, null, 0);
                }

                if (WebsiteFilters.TryNormalizeDomain(Encoding.ASCII.GetString(domainBytes), out string normalized, out _, out bool isIpLiteral))
                {
                    if (isIpLiteral) ip = normalized; else domain = normalized;
                }

                break;
            default:
                return (false, null, null, 0);
        }

        byte[] portBytes = new byte[2];
        return await ReadExactAsync(stream, portBytes, token).ConfigureAwait(false)
            ? (true, domain, ip, BinaryPrimitives.ReadUInt16BigEndian(portBytes))
            : (false, null, null, 0);
    }

    /// <summary>Writes a loopback SOCKS5 <c>CONNECT</c> reply.</summary>
    /// <param name="stream">Client network stream.</param>
    /// <param name="succeeded"><c>true</c> for reply code <c>0x00</c>; <c>false</c> for <c>0x01</c>.</param>
    /// <param name="token">Cancellation token.</param>
    public static ValueTask WriteConnectReplyAsync(NetworkStream stream, bool succeeded, CancellationToken token) =>
        stream.WriteAsync(succeeded ? ConnectSuccess : ConnectFailure, token);

    /// <summary>Connects to a loopback SOCKS5 upstream, authenticates if credentials are given, and requests <c>CONNECT</c>.</summary>
    /// <param name="proxyPort">Target loopback SOCKS5 port.</param>
    /// <param name="username">Optional RFC 1929 username.</param>
    /// <param name="password">Optional RFC 1929 password.</param>
    /// <param name="host">Hostname (<c>ATYP=0x03</c>) or IP literal.</param>
    /// <param name="port">Destination TCP port.</param>
    /// <param name="token">Cancellation token.</param>
    /// <returns>Connected <see cref="TcpClient"/>, or <c>null</c> when rejected.</returns>
    public static async Task<TcpClient?> ConnectUpstreamAsync(
        int proxyPort,
        string? username,
        string? password,
        string host,
        int port,
        CancellationToken token)
    {
        var upstream = new TcpClient { NoDelay = true };
        try
        {
            await upstream.ConnectAsync(IPAddress.Loopback, proxyPort, token).ConfigureAwait(false);
            NetworkStream stream = upstream.GetStream();
            bool useAuth = !string.IsNullOrEmpty(username) && password is not null;
            await stream.WriteAsync(useAuth ? GreetingUserPass : GreetingNoAuth, token).ConfigureAwait(false);

            byte[] methodReply = new byte[2];
            if (!await ReadExactAsync(stream, methodReply, token).ConfigureAwait(false) ||
                methodReply[0] != Version ||
                methodReply[1] != (useAuth ? MethodUserPass : MethodNoAuth))
            {
                upstream.Dispose();
                return null;
            }

            if (useAuth)
            {
                byte[] userBytes = Encoding.UTF8.GetBytes(username ?? string.Empty);
                byte[] passBytes = Encoding.UTF8.GetBytes(password ?? string.Empty);
                byte[] authPacket = new byte[3 + userBytes.Length + passBytes.Length];
                authPacket[0] = AuthVersion;
                authPacket[1] = (byte)userBytes.Length;
                Buffer.BlockCopy(userBytes, 0, authPacket, 2, userBytes.Length);
                authPacket[2 + userBytes.Length] = (byte)passBytes.Length;
                Buffer.BlockCopy(passBytes, 0, authPacket, 3 + userBytes.Length, passBytes.Length);
                await stream.WriteAsync(authPacket, token).ConfigureAwait(false);

                byte[] authReply = new byte[2];
                if (!await ReadExactAsync(stream, authReply, token).ConfigureAwait(false) || authReply[1] != 0x00)
                {
                    upstream.Dispose();
                    return null;
                }
            }

            await stream.WriteAsync(BuildConnectPacket(host, port), token).ConfigureAwait(false);
            byte[] replyHeader = new byte[4];
            if (!await ReadExactAsync(stream, replyHeader, token).ConfigureAwait(false) ||
                replyHeader[0] != Version ||
                replyHeader[1] != 0x00)
            {
                upstream.Dispose();
                return null;
            }

            int remaining = replyHeader[3] switch
            {
                AddressIpv4 => 6,
                AddressIpv6 => 18,
                AddressDomain => await ReadDomainBindTailAsync(stream, token).ConfigureAwait(false),
                _ => -1
            };
            if (remaining < 0 || (remaining > 0 && !await ReadExactAsync(stream, new byte[remaining], token).ConfigureAwait(false)))
            {
                upstream.Dispose();
                return null;
            }

            return upstream;
        }
        catch
        {
            upstream.Dispose();
            throw;
        }
    }

    /// <summary>Builds a SOCKS5 <c>CONNECT</c> packet using <c>ATYP=0x03</c> for non-IP hostnames.</summary>
    /// <param name="host">Hostname or numeric IP literal.</param>
    /// <param name="port">Destination port.</param>
    /// <returns>Serialized SOCKS5 command bytes.</returns>
    static byte[] BuildConnectPacket(string host, int port)
    {
        if (IPAddress.TryParse(host, out IPAddress? ip))
        {
            byte[] ipBytes = ip.GetAddressBytes();
            byte[] packet = new byte[6 + ipBytes.Length];
            packet[0] = Version;
            packet[1] = CommandConnect;
            packet[3] = ip.AddressFamily == AddressFamily.InterNetworkV6 ? AddressIpv6 : AddressIpv4;
            Buffer.BlockCopy(ipBytes, 0, packet, 4, ipBytes.Length);
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4 + ipBytes.Length, 2), (ushort)port);
            return packet;
        }

        byte[] domainBytes = Encoding.ASCII.GetBytes(host);
        if (domainBytes.Length > byte.MaxValue)
        {
            throw new InvalidOperationException("Destination domain exceeds SOCKS5 length limit.");
        }

        byte[] domainPacket = new byte[7 + domainBytes.Length];
        domainPacket[0] = Version;
        domainPacket[1] = CommandConnect;
        domainPacket[3] = AddressDomain;
        domainPacket[4] = (byte)domainBytes.Length;
        Buffer.BlockCopy(domainBytes, 0, domainPacket, 5, domainBytes.Length);
        BinaryPrimitives.WriteUInt16BigEndian(domainPacket.AsSpan(5 + domainBytes.Length, 2), (ushort)port);
        return domainPacket;
    }

    /// <summary>Reads the variable-length domain byte count plus the 2-byte port in a SOCKS5 reply.</summary>
    static async Task<int> ReadDomainBindTailAsync(NetworkStream stream, CancellationToken token)
    {
        byte[] length = new byte[1];
        return await ReadExactAsync(stream, length, token).ConfigureAwait(false) ? length[0] + 2 : -1;
    }

    /// <summary>Fills <paramref name="buffer"/> completely from <paramref name="stream"/> unless EOF occurs.</summary>
    static async Task<bool> ReadExactAsync(NetworkStream stream, byte[] buffer, CancellationToken token)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), token).ConfigureAwait(false);
            if (read <= 0)
            {
                return false;
            }

            offset += read;
        }

        return true;
    }
}
