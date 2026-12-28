using System.Buffers.Binary;
using TorVpnForWindows.Config;

namespace TorVpnForWindows.Core;

/// <summary>
/// Bounds-checked zero-allocation parsers for extracting TLS ClientHello SNI and plain HTTP
/// <c>Host</c> headers from initial TCP stream bytes, including fragmented post-quantum TLS 1.3 records.
/// </summary>
public static class TlsSniParser
{
    const byte TlsContentTypeHandshake = 0x16;
    const byte TlsHandshakeClientHello = 0x01;
    const byte TlsServerNameHostName = 0x00;
    const ushort TlsExtensionServerName = 0x0000;
    const int TlsRecordHeaderLength = 5;
    const int TlsHandshakeHeaderLength = 4;
    const int TlsClientHelloRandomLength = 32;
    const int MaxSingleTlsRecordPayload = 16384;
    const int MaxHttpHeaderBytes = 8192;

    static readonly string[] HttpMethodPrefixes =
    [
        "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "
    ];

    /// <summary>
    /// Inspects the leading bytes of a TCP stream to determine whether they start a TLS Handshake
    /// record and how many total bytes are required to receive the first record completely.
    /// </summary>
    /// <param name="buffer">Initial bytes read from the TCP client stream.</param>
    /// <param name="totalRecordBytes">Total byte count (<c>5 + payloadLength</c>) for the first TLS record.</param>
    /// <param name="isTlsHandshake"><c>true</c> when the buffer begins with a valid TLS Handshake header.</param>
    /// <returns><c>true</c> when the header was recognized as a TLS Handshake record; otherwise <c>false</c>.</returns>
    public static bool TryInspectTlsRecord(ReadOnlySpan<byte> buffer, out int totalRecordBytes, out bool isTlsHandshake)
    {
        totalRecordBytes = 0;
        isTlsHandshake = false;
        if (buffer.Length < TlsRecordHeaderLength)
        {
            return false;
        }

        if (buffer[0] != TlsContentTypeHandshake || buffer[1] != 0x03 || buffer[2] is < 0x01 or > 0x04)
        {
            return false;
        }

        int payloadLength = BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(3, 2));
        if (payloadLength is 0 or > MaxSingleTlsRecordPayload)
        {
            return false;
        }

        totalRecordBytes = TlsRecordHeaderLength + payloadLength;
        isTlsHandshake = true;
        return true;
    }

    /// <summary>
    /// Attempts to extract and normalize the TLS ClientHello SNI hostname from one or more TLS
    /// Handshake records in <paramref name="buffer"/>.
    /// </summary>
    /// <param name="buffer">Captured initial TCP stream bytes.</param>
    /// <param name="hostName">Normalized lowercase ASCII hostname when present; otherwise <c>null</c>.</param>
    /// <returns><c>true</c> when a valid non-loopback SNI hostname was extracted; otherwise <c>false</c>.</returns>
    public static bool TryExtractTlsSni(ReadOnlySpan<byte> buffer, out string? hostName)
    {
        hostName = null;
        if (!TryInspectTlsRecord(buffer, out _, out bool isHandshake) || !isHandshake)
        {
            return false;
        }

        // Fast path: single TLS record containing the entire ClientHello (covers standard and PQ TLS 1.3).
        int firstRecordLength = BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(3, 2));
        if (buffer.Length >= TlsRecordHeaderLength + firstRecordLength)
        {
            ReadOnlySpan<byte> firstPayload = buffer.Slice(TlsRecordHeaderLength, firstRecordLength);
            if (TryParseClientHelloSni(firstPayload, out hostName))
            {
                return true;
            }

            // Reassemble across multiple sequential TLS Handshake records if the ClientHello was split.
            if (buffer.Length > TlsRecordHeaderLength + firstRecordLength)
            {
                List<byte> reassembled = new(Math.Min(buffer.Length, MaxSingleTlsRecordPayload));
                int cursor = 0;
                while (cursor + TlsRecordHeaderLength <= buffer.Length && reassembled.Count < MaxSingleTlsRecordPayload)
                {
                    if (buffer[cursor] != TlsContentTypeHandshake || buffer[cursor + 1] != 0x03 || buffer[cursor + 2] is < 0x01 or > 0x04)
                    {
                        break;
                    }

                    int recordLength = BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(cursor + 3, 2));
                    if (recordLength is 0 or > MaxSingleTlsRecordPayload || cursor + TlsRecordHeaderLength + recordLength > buffer.Length)
                    {
                        break;
                    }

                    int take = Math.Min(recordLength, MaxSingleTlsRecordPayload - reassembled.Count);
                    reassembled.AddRange(buffer.Slice(cursor + TlsRecordHeaderLength, take));
                    cursor += TlsRecordHeaderLength + recordLength;
                }

                if (reassembled.Count > firstRecordLength &&
                    TryParseClientHelloSni(CollectionsMarshal.AsSpan(reassembled), out hostName))
                {
                    return true;
                }
            }

            return false;
        }

        return false;
    }

    /// <summary>Checks whether <paramref name="buffer"/> begins with a recognized ASCII HTTP request method.</summary>
    /// <param name="buffer">Initial bytes read from the TCP stream.</param>
    /// <returns><c>true</c> when the prefix matches an HTTP method token.</returns>
    public static bool LooksLikeHttpRequest(ReadOnlySpan<byte> buffer)
    {
        if (buffer.Length < 4)
        {
            return false;
        }

        int inspectLength = Math.Min(buffer.Length, 10);
        string prefix = Encoding.ASCII.GetString(buffer[..inspectLength]);
        foreach (string method in HttpMethodPrefixes)
        {
            if (prefix.StartsWith(method, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Attempts to extract and normalize the HTTP <c>Host:</c> header value from plain HTTP/1.x request bytes.
    /// </summary>
    /// <param name="buffer">Initial TCP request bytes.</param>
    /// <param name="hostName">Normalized lowercase ASCII hostname when found; otherwise <c>null</c>.</param>
    /// <param name="headerComplete"><c>true</c> when the <c>Host:</c> line or end-of-headers delimiter was observed.</param>
    /// <returns><c>true</c> when a valid <c>Host</c> value was parsed; otherwise <c>false</c>.</returns>
    public static bool TryExtractHttpHost(ReadOnlySpan<byte> buffer, out string? hostName, out bool headerComplete)
    {
        hostName = null;
        headerComplete = false;
        if (!LooksLikeHttpRequest(buffer))
        {
            return false;
        }

        int limit = Math.Min(buffer.Length, MaxHttpHeaderBytes);
        string text = Encoding.ASCII.GetString(buffer[..limit]);
        int headerEnd = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        if (headerEnd >= 0)
        {
            headerComplete = true;
            text = text[..(headerEnd + 2)];
        }

        int cursor = 0;
        while (cursor < text.Length)
        {
            int lineEnd = text.IndexOf('\n', cursor);
            if (lineEnd < 0)
            {
                break;
            }

            ReadOnlySpan<char> line = text.AsSpan(cursor, lineEnd - cursor).TrimEnd('\r');
            cursor = lineEnd + 1;

            if (line.Length == 0)
            {
                headerComplete = true;
                break;
            }

            if (line.StartsWith("Host:", StringComparison.OrdinalIgnoreCase))
            {
                headerComplete = true;
                string rawHost = line[5..].Trim().ToString();
                if (WebsiteFilters.TryNormalizeDomain(rawHost, out string normalized, out _, out _))
                {
                    hostName = normalized;
                    return true;
                }

                return false;
            }
        }

        return false;
    }

    /// <summary>Parses a TLS ClientHello handshake payload and extracts its <c>server_name</c> host entry.</summary>
    /// <param name="handshake">Reassembled TLS handshake payload bytes.</param>
    /// <param name="hostName">Normalized lowercase ASCII SNI hostname when present; otherwise <c>null</c>.</param>
    /// <returns><c>true</c> when a valid SNI hostname was parsed; otherwise <c>false</c>.</returns>
    static bool TryParseClientHelloSni(ReadOnlySpan<byte> handshake, out string? hostName)
    {
        hostName = null;
        if (handshake.Length < TlsHandshakeHeaderLength + 2 + TlsClientHelloRandomLength + 1 ||
            handshake[0] != TlsHandshakeClientHello)
        {
            return false;
        }

        int clientHelloLength = (handshake[1] << 16) | (handshake[2] << 8) | handshake[3];
        int end = Math.Min(handshake.Length, TlsHandshakeHeaderLength + clientHelloLength);
        int offset = TlsHandshakeHeaderLength + 2 + TlsClientHelloRandomLength;

        if (offset >= end)
        {
            return false;
        }

        int sessionIdLength = handshake[offset];
        offset += 1 + sessionIdLength;
        if (offset + 2 > end)
        {
            return false;
        }

        int cipherSuitesLength = BinaryPrimitives.ReadUInt16BigEndian(handshake.Slice(offset, 2));
        offset += 2 + cipherSuitesLength;
        if (offset + 1 > end)
        {
            return false;
        }

        int compressionMethodsLength = handshake[offset];
        offset += 1 + compressionMethodsLength;
        if (offset + 2 > end)
        {
            return false;
        }

        int extensionsLength = BinaryPrimitives.ReadUInt16BigEndian(handshake.Slice(offset, 2));
        offset += 2;
        int extensionsEnd = Math.Min(end, offset + extensionsLength);

        while (offset + 4 <= extensionsEnd)
        {
            ushort extensionType = BinaryPrimitives.ReadUInt16BigEndian(handshake.Slice(offset, 2));
            int extensionLength = BinaryPrimitives.ReadUInt16BigEndian(handshake.Slice(offset + 2, 2));
            offset += 4;
            if (offset + extensionLength > extensionsEnd)
            {
                return false;
            }

            if (extensionType == TlsExtensionServerName)
            {
                return TryParseServerNameExtension(handshake.Slice(offset, extensionLength), out hostName);
            }

            offset += extensionLength;
        }

        return false;
    }

    /// <summary>Parses the TLS <c>server_name</c> extension body for the first <c>host_name</c> entry.</summary>
    /// <param name="extensionData">Slice containing the extension payload.</param>
    /// <param name="hostName">Normalized lowercase ASCII hostname when valid; otherwise <c>null</c>.</param>
    /// <returns><c>true</c> when a valid <c>host_name</c> entry was found; otherwise <c>false</c>.</returns>
    static bool TryParseServerNameExtension(ReadOnlySpan<byte> extensionData, out string? hostName)
    {
        hostName = null;
        if (extensionData.Length < 2)
        {
            return false;
        }

        int listLength = BinaryPrimitives.ReadUInt16BigEndian(extensionData.Slice(0, 2));
        int listEnd = Math.Min(extensionData.Length, 2 + listLength);
        int offset = 2;

        while (offset + 3 <= listEnd)
        {
            byte nameType = extensionData[offset];
            int nameLength = BinaryPrimitives.ReadUInt16BigEndian(extensionData.Slice(offset + 1, 2));
            offset += 3;
            if (offset + nameLength > listEnd)
            {
                return false;
            }

            if (nameType == TlsServerNameHostName && nameLength > 0)
            {
                string rawName = Encoding.ASCII.GetString(extensionData.Slice(offset, nameLength));
                if (WebsiteFilters.TryNormalizeDomain(rawName, out string normalized, out _, out bool isIpLiteral) && !isIpLiteral)
                {
                    hostName = normalized;
                    return true;
                }
            }

            offset += nameLength;
        }

        return false;
    }
}
