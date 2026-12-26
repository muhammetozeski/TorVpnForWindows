using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.WindowsFilteringPlatform;
using Windows.Win32.Security;

namespace TorVpnForWindows.Core;

/// <summary>
/// Owns one dynamic Windows Filtering Platform session and sublayer, exposing low-level condition
/// builders plus shared high-level filter installers used by <see cref="KillSwitchGuard"/> and
/// <see cref="InternetFirewall"/>. Because the session is dynamic, Windows removes every installed
/// filter automatically if this process exits or terminates unexpectedly.
/// </summary>
[ShowInUISection(AdvancedSection.TunnelAndDns, Order = 23)]
internal sealed unsafe class WfpSession : IDisposable
{
    const bool IsLogEnabled = true;
    const uint DynamicSessionFlag = 1U;
    const ushort MaxSubLayerWeight = 0xFFFF;
    const int Ipv6AddressByteLength = 16;
    const double MinTransactionTimeoutMs = 1000;
    const double MaxTransactionTimeoutMs = 120000;

    /// <summary>IP protocol identifier for TCP.</summary>
    public const byte ProtocolTcp = 6;

    /// <summary>IP protocol identifier for UDP.</summary>
    public const byte ProtocolUdp = 17;

    /// <summary>Plaintext DNS UDP/TCP destination port.</summary>
    public const ushort PortDns = 53;

    /// <summary>IPv4 DHCP client-to-server UDP port.</summary>
    public const ushort PortDhcpV4Server = 67;

    /// <summary>IPv6 DHCPv6 client-to-server UDP port.</summary>
    public const ushort PortDhcpV6Server = 547;

    /// <summary>NetBIOS Name Service UDP port.</summary>
    public const ushort PortNetBiosNs = 137;

    /// <summary>NetBIOS Datagram Service UDP port.</summary>
    public const ushort PortNetBiosDgm = 138;

    /// <summary>Multicast DNS (mDNS) UDP port.</summary>
    public const ushort PortMdns = 5353;

    /// <summary>Link-Local Multicast Name Resolution (LLMNR) UDP port.</summary>
    public const ushort PortLlmnr = 5355;

    /// <summary>Transaction lock wait timeout passed to <c>FwpmEngineOpen0</c>.</summary>
    [ShowInUI(Min = 1, Max = 120, Order = 1)]
    public static TimeSpan TransactionTimeout = TimeSpan.FromSeconds(15);

    /// <summary>Canonical path to the Windows service host executable used for DHCP and DNS resolver rules.</summary>
    public static readonly string WindowsServiceHost = Path.Combine(Environment.SystemDirectory, "svchost.exe");

    /// <summary>WFP outbound IPv4 ALE authorization layer GUID.</summary>
    public static readonly Guid LayerAleAuthConnectV4 = PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4;

    /// <summary>WFP outbound IPv6 ALE authorization layer GUID.</summary>
    public static readonly Guid LayerAleAuthConnectV6 = PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6;

    /// <summary>WFP filter action blocking matching connections.</summary>
    public static readonly FWP_ACTION_TYPE ActionBlock = FWP_ACTION_TYPE.FWP_ACTION_BLOCK;

    /// <summary>WFP filter action permitting matching connections.</summary>
    public static readonly FWP_ACTION_TYPE ActionPermit = FWP_ACTION_TYPE.FWP_ACTION_PERMIT;

    readonly string DisplayName;
    readonly Guid SubLayerKey = Guid.NewGuid();
    FwpmEngineClose0SafeHandle? EngineHandle;

    /// <summary>Initializes an unopened session wrapper carrying <paramref name="displayName"/>.</summary>
    /// <param name="displayName">Display label attached to the WFP session, sublayer, and filters.</param>
    WfpSession(string displayName) => DisplayName = displayName;

    /// <summary>
    /// Opens a dynamic WFP engine handle and installs a dedicated maximum-weight sublayer carrying
    /// <paramref name="displayName"/>.
    /// </summary>
    /// <param name="displayName">Display label shown in <c>netsh wfp show filters</c>.</param>
    /// <param name="sessionDescription">Human-readable description attached to the dynamic session.</param>
    /// <param name="subLayerDescription">Human-readable description attached to the sublayer.</param>
    /// <returns>Open <see cref="WfpSession"/> ready for filter installation.</returns>
    public static WfpSession Open(string displayName, string sessionDescription, string subLayerDescription)
    {
        var session = new WfpSession(displayName);
        try
        {
            session.OpenEngine(sessionDescription);
            session.AddSubLayer(subLayerDescription);
            return session;
        }
        catch
        {
            session.Dispose();
            throw;
        }
    }

    #region High-Level Filter Builders

    /// <summary>Blocks all outbound IPv4 and IPv6 traffic at <paramref name="weight"/>.</summary>
    /// <param name="weight">Sublayer weight for the catch-all block filters.</param>
    public void BlockAllOutbound(byte weight)
    {
        AddFilter(LayerAleAuthConnectV4, ActionBlock, weight, "block all IPv4");
        AddFilter(LayerAleAuthConnectV6, ActionBlock, weight, "block all IPv6");
    }

    /// <summary>Permits IPv4 and IPv6 loopback traffic at <paramref name="weight"/>.</summary>
    /// <param name="weight">Sublayer weight for the loopback permit filters.</param>
    public void PermitLoopback(byte weight)
    {
        AddFilter(LayerAleAuthConnectV4, ActionPermit, weight, "permit IPv4 loopback", Loopback());
        AddFilter(LayerAleAuthConnectV6, ActionPermit, weight, "permit IPv6 loopback", Loopback());
    }

    /// <summary>Permits DHCPv4 (UDP 67) and DHCPv6 (UDP 547) lease renewal exclusively from <see cref="WindowsServiceHost"/>.</summary>
    /// <param name="weight">Sublayer weight for the address-lease permit filters.</param>
    public void PermitAddressLease(byte weight)
    {
        using AppId client = AppId.For(WindowsServiceHost)
            ?? throw new IOException("The Windows address-lease client could not be identified.");
        AddFilter(LayerAleAuthConnectV4, ActionPermit, weight, "permit Windows IPv4 address lease",
            client.Condition, Protocol(ProtocolUdp), RemotePort(PortDhcpV4Server));
        AddFilter(LayerAleAuthConnectV6, ActionPermit, weight, "permit Windows IPv6 address lease",
            client.Condition, Protocol(ProtocolUdp), RemotePort(PortDhcpV6Server));
    }

    /// <summary>Permits outbound IPv4 and IPv6 connections for <paramref name="executablePath"/>.</summary>
    /// <param name="executablePath">Full path to an existing executable file.</param>
    /// <param name="weight">Sublayer weight for the permit filters.</param>
    /// <param name="reason">Short diagnostic reason embedded in each filter description.</param>
    /// <param name="logMissingFile">Whether to log when <paramref name="executablePath"/> does not exist on disk.</param>
    /// <returns><c>true</c> when WFP filters were installed; <c>false</c> when the file was absent or AppId creation failed.</returns>
    public bool TryPermitExecutable(string executablePath, byte weight, string reason, bool logMissingFile = false)
    {
        if (!File.Exists(executablePath))
        {
            if (logMissingFile)
            {
                Log($"WFP: not permitting {executablePath}, the file does not exist", isRun: IsLogEnabled);
            }

            return false;
        }

        using AppId? appId = AppId.For(executablePath);
        if (appId is null)
        {
            return false;
        }

        string executableName = Path.GetFileName(executablePath);
        AddFilter(LayerAleAuthConnectV4, ActionPermit, weight, $"permit {executableName}, {reason} (IPv4)", appId.Condition);
        AddFilter(LayerAleAuthConnectV6, ActionPermit, weight, $"permit {executableName}, {reason} (IPv6)", appId.Condition);
        return true;
    }

    /// <summary>Blocks outbound IPv4 and IPv6 connections for <paramref name="executablePath"/>.</summary>
    /// <param name="executablePath">Full path to an executable file.</param>
    /// <param name="weight">Sublayer weight for the block filters.</param>
    /// <param name="actionLabel">Verb phrase prefixed before the executable name in filter descriptions.</param>
    /// <param name="missingFileReturnsTrue">Whether a nonexistent path counts as satisfied rather than failed.</param>
    /// <returns><c>true</c> when blocked (or absent while <paramref name="missingFileReturnsTrue"/> is <c>true</c>); otherwise <c>false</c>.</returns>
    public bool TryBlockExecutable(string executablePath, byte weight, string actionLabel, bool missingFileReturnsTrue = false)
    {
        if (!File.Exists(executablePath))
        {
            return missingFileReturnsTrue;
        }

        using AppId? appId = AppId.For(executablePath);
        if (appId is null)
        {
            return false;
        }

        string executableName = Path.GetFileName(executablePath);
        AddFilter(LayerAleAuthConnectV4, ActionBlock, weight, $"{actionLabel} {executableName} (IPv4)", appId.Condition);
        AddFilter(LayerAleAuthConnectV6, ActionBlock, weight, $"{actionLabel} {executableName} (IPv6)", appId.Condition);
        return true;
    }

    /// <summary>
    /// Permits <see cref="WindowsServiceHost"/> to perform DNS (port 53) and encrypted HTTPS DoH queries
    /// to <paramref name="encryptedDnsResolvers"/>.
    /// </summary>
    /// <param name="weight">Sublayer weight for the resolver permit filters.</param>
    /// <param name="encryptedDnsResolvers">Configured numeric IPv4/IPv6 DoH resolver addresses.</param>
    public void PermitWindowsResolver(byte weight, IEnumerable<string> encryptedDnsResolvers)
    {
        using AppId? resolver = AppId.For(WindowsServiceHost);
        if (resolver is null)
        {
            return;
        }

        AddFilter(LayerAleAuthConnectV4, ActionPermit, weight,
            "permit the Windows resolver (IPv4)", resolver.Condition, RemotePort(PortDns));
        AddFilter(LayerAleAuthConnectV6, ActionPermit, weight,
            "permit the Windows resolver (IPv6)", resolver.Condition, RemotePort(PortDns));

        PermitEncryptedDnsResolversCore(resolver, encryptedDnsResolvers, weight, "Windows");
    }

    /// <summary>
    /// Permits one specific executable to reach the configured numeric encrypted DNS resolvers on TCP/UDP port 443.
    /// </summary>
    /// <param name="executablePath">Full path to the authorized executable.</param>
    /// <param name="resolverAddresses">Configured numeric IPv4/IPv6 resolver addresses.</param>
    /// <param name="weight">Sublayer weight for the permit filters.</param>
    /// <param name="subjectLabel">Short label included in filter descriptions.</param>
    public void PermitEncryptedDnsResolvers(
        string executablePath,
        IEnumerable<string> resolverAddresses,
        byte weight,
        string subjectLabel = "encrypted DNS")
    {
        using AppId? appId = AppId.For(executablePath);
        if (appId is null)
        {
            return;
        }

        PermitEncryptedDnsResolversCore(appId, resolverAddresses, weight, subjectLabel);
    }

    /// <summary>
    /// Blocks plaintext DNS (53), mDNS (5353), LLMNR (5355), and NetBIOS (137/138) outside the tunnel
    /// across IPv4 and IPv6 and appends every installed filter ID to <paramref name="filterIds"/>.
    /// </summary>
    /// <param name="weight">Sublayer weight placed above direct non-tunnel permits and below tunnel/loopback permits.</param>
    /// <param name="filterIds">List receiving installed filter identifiers for later selective removal.</param>
    public void BlockPlaintextNameLeaks(byte weight, List<ulong> filterIds)
    {
        ReadOnlySpan<Guid> layers = [LayerAleAuthConnectV4, LayerAleAuthConnectV6];
        foreach (Guid layer in layers)
        {
            filterIds.Add(AddFilter(layer, ActionBlock, weight,
                "block plaintext UDP DNS outside tunnel", Protocol(ProtocolUdp), RemotePort(PortDns)));
            filterIds.Add(AddFilter(layer, ActionBlock, weight,
                "block plaintext TCP DNS outside tunnel", Protocol(ProtocolTcp), RemotePort(PortDns)));
            filterIds.Add(AddFilter(layer, ActionBlock, weight,
                "block mDNS outside tunnel", Protocol(ProtocolUdp), RemotePort(PortMdns)));
            filterIds.Add(AddFilter(layer, ActionBlock, weight,
                "block LLMNR outside tunnel", Protocol(ProtocolUdp), RemotePort(PortLlmnr)));
            filterIds.Add(AddFilter(layer, ActionBlock, weight,
                "block NetBIOS-NS outside tunnel", Protocol(ProtocolUdp), RemotePort(PortNetBiosNs)));
            filterIds.Add(AddFilter(layer, ActionBlock, weight,
                "block NetBIOS-DGM outside tunnel", Protocol(ProtocolUdp), RemotePort(PortNetBiosDgm)));
        }
    }

    #endregion

    #region Filter Operations

    /// <summary>Adds one WFP filter to this session's sublayer using an inline <c>FWP_UINT8</c> weight and returns its ID.</summary>
    /// <param name="layer">WFP layer GUID (IPv4 or IPv6 ALE connect).</param>
    /// <param name="action">Permit or block action.</param>
    /// <param name="weight">Sublayer priority weight (<c>0..255</c>).</param>
    /// <param name="description">Filter description recorded in Windows WFP state.</param>
    /// <param name="conditions">Optional match conditions required to trigger the filter.</param>
    /// <returns>Assigned 64-bit WFP filter identifier.</returns>
    public ulong AddFilter(Guid layer, FWP_ACTION_TYPE action, byte weight, string description, params Condition[] conditions)
    {
        FwpmEngineClose0SafeHandle engineHandle = EngineHandle
            ?? throw new ObjectDisposedException(nameof(WfpSession));

        FWPM_FILTER_CONDITION0[] nativeConditions = new FWPM_FILTER_CONDITION0[conditions.Length];
        for (int index = 0; index < conditions.Length; index++)
        {
            nativeConditions[index] = conditions[index].Native;
        }

        // FWP_UINT8 stores the weight directly in the union; FWP_UINT64 would instead require a pointer to a ulong.
        var filterWeight = new FWP_VALUE0 { type = FWP_DATA_TYPE.FWP_UINT8 };
        filterWeight.Anonymous.uint8 = weight;

        fixed (char* namePointer = DisplayName)
        fixed (char* descriptionPointer = description)
        fixed (FWPM_FILTER_CONDITION0* conditionPointer = nativeConditions)
        {
            var filter = new FWPM_FILTER0
            {
                filterKey = Guid.NewGuid(),
                displayData = new FWPM_DISPLAY_DATA0
                {
                    name = new PWSTR(namePointer),
                    description = new PWSTR(descriptionPointer)
                },
                layerKey = layer,
                subLayerKey = SubLayerKey,
                weight = filterWeight,
                numFilterConditions = (uint)nativeConditions.Length,
                filterCondition = nativeConditions.Length == 0 ? null : conditionPointer,
                action = new FWPM_ACTION0 { type = action }
            };

            uint result = PInvoke.FwpmFilterAdd0(engineHandle, in filter, default(PSECURITY_DESCRIPTOR), out ulong filterId);
            if (result != (uint)WIN32_ERROR.NO_ERROR)
            {
                throw new InvalidOperationException($"FwpmFilterAdd0 ({description}) failed with 0x{result:X8}.");
            }

            return filterId;
        }
    }

    /// <summary>Deletes a single filter from this session by ID, logging and returning <c>false</c> if Windows refuses.</summary>
    /// <param name="filterId">Identifier returned by <see cref="AddFilter"/>.</param>
    /// <returns><c>true</c> when WFP removed the filter; otherwise <c>false</c>.</returns>
    public bool DeleteFilter(ulong filterId)
    {
        FwpmEngineClose0SafeHandle? engineHandle = EngineHandle;
        if (engineHandle is null || engineHandle.IsInvalid)
        {
            return false;
        }

        uint result = PInvoke.FwpmFilterDeleteById0(engineHandle, filterId);
        if (result != (uint)WIN32_ERROR.NO_ERROR)
        {
            Log($"Removing WFP filter {filterId} returned 0x{result:X8}", isRun: IsLogEnabled);
            return false;
        }

        return true;
    }

    /// <summary>Closes the dynamic WFP session, automatically removing its sublayer and every filter inside it.</summary>
    public void Dispose()
    {
        FwpmEngineClose0SafeHandle? engineHandle = Interlocked.Exchange(ref EngineHandle, null);
        engineHandle?.Dispose();
    }

    #endregion

    #region Conditions

    /// <summary>Immutable wrapper around a single generated <see cref="FWPM_FILTER_CONDITION0"/> value.</summary>
    public readonly struct Condition
    {
        /// <summary>Underlying CsWin32 WFP filter condition structure.</summary>
        internal readonly FWPM_FILTER_CONDITION0 Native;

        /// <summary>Wraps a populated native <see cref="FWPM_FILTER_CONDITION0"/> value.</summary>
        /// <param name="native">Native WFP condition value.</param>
        internal Condition(FWPM_FILTER_CONDITION0 native) => Native = native;
    }

    /// <summary>Creates a condition matching loopback traffic.</summary>
    /// <returns>Loopback WFP filter condition.</returns>
    public static Condition Loopback()
    {
        var value = new FWP_CONDITION_VALUE0 { type = FWP_DATA_TYPE.FWP_UINT32 };
        value.Anonymous.uint32 = PInvoke.FWP_CONDITION_FLAG_IS_LOOPBACK;
        return new Condition(new FWPM_FILTER_CONDITION0
        {
            fieldKey = PInvoke.FWPM_CONDITION_FLAGS,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_FLAGS_ALL_SET,
            conditionValue = value
        });
    }

    /// <summary>Creates a condition matching a specific IP protocol number.</summary>
    /// <param name="protocol">IP protocol byte (such as <see cref="ProtocolTcp"/> or <see cref="ProtocolUdp"/>).</param>
    /// <returns>Protocol WFP filter condition.</returns>
    public static Condition Protocol(byte protocol)
    {
        var value = new FWP_CONDITION_VALUE0 { type = FWP_DATA_TYPE.FWP_UINT8 };
        value.Anonymous.uint8 = protocol;
        return new Condition(new FWPM_FILTER_CONDITION0
        {
            fieldKey = PInvoke.FWPM_CONDITION_IP_PROTOCOL,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = value
        });
    }

    /// <summary>Creates a condition matching a specific remote TCP/UDP port.</summary>
    /// <param name="port">Remote port number.</param>
    /// <returns>Remote-port WFP filter condition.</returns>
    public static Condition RemotePort(ushort port)
    {
        var value = new FWP_CONDITION_VALUE0 { type = FWP_DATA_TYPE.FWP_UINT16 };
        value.Anonymous.uint16 = port;
        return new Condition(new FWPM_FILTER_CONDITION0
        {
            fieldKey = PInvoke.FWPM_CONDITION_IP_REMOTE_PORT,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = value
        });
    }

    /// <summary>Creates a condition matching traffic bound for a specific network interface index.</summary>
    /// <param name="interfaceIndex">Windows network interface index.</param>
    /// <returns>Interface-index WFP filter condition.</returns>
    public static Condition InterfaceIndex(int interfaceIndex)
    {
        var value = new FWP_CONDITION_VALUE0 { type = FWP_DATA_TYPE.FWP_UINT32 };
        value.Anonymous.uint32 = (uint)interfaceIndex;
        return new Condition(new FWPM_FILTER_CONDITION0
        {
            fieldKey = PInvoke.FWPM_CONDITION_INTERFACE_INDEX,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = value
        });
    }

    /// <summary>Creates a condition matching one host-order IPv4 remote address.</summary>
    /// <param name="address">IPv4 address to match.</param>
    /// <returns>Remote IPv4 WFP filter condition.</returns>
    public static Condition RemoteAddressV4(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            throw new ArgumentException($"{address} is not an IPv4 address.", nameof(address));
        }

        byte[] octets = address.GetAddressBytes();
        uint hostOrderAddress = ((uint)octets[0] << 24) | ((uint)octets[1] << 16) | ((uint)octets[2] << 8) | octets[3];
        var value = new FWP_CONDITION_VALUE0 { type = FWP_DATA_TYPE.FWP_UINT32 };
        value.Anonymous.uint32 = hostOrderAddress;

        return new Condition(new FWPM_FILTER_CONDITION0
        {
            fieldKey = PInvoke.FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            conditionValue = value
        });
    }

    /// <summary>
    /// Pins a 16-byte network-order IPv6 address buffer in unmanaged memory for the lifetime of the
    /// filter installation referencing it via <c>FWP_BYTE_ARRAY16_TYPE</c>.
    /// </summary>
    public sealed class AddressV6 : IDisposable
    {
        FWP_BYTE_ARRAY16* NativeBuffer;

        /// <summary>Allocates an unmanaged <see cref="FWP_BYTE_ARRAY16"/> copy of <paramref name="address"/>.</summary>
        /// <param name="address">IPv6 remote address.</param>
        public AddressV6(IPAddress address)
        {
            if (address.AddressFamily != AddressFamily.InterNetworkV6)
            {
                throw new ArgumentException($"{address} is not an IPv6 address.", nameof(address));
            }

            NativeBuffer = (FWP_BYTE_ARRAY16*)NativeMemory.Alloc((nuint)sizeof(FWP_BYTE_ARRAY16));
            address.GetAddressBytes().CopyTo(new Span<byte>(NativeBuffer, Ipv6AddressByteLength));
        }

        /// <summary>WFP condition pointing at the allocated 16-byte IPv6 address.</summary>
        public Condition Condition
        {
            get
            {
                if (NativeBuffer is null)
                {
                    throw new ObjectDisposedException(nameof(AddressV6));
                }

                var value = new FWP_CONDITION_VALUE0 { type = FWP_DATA_TYPE.FWP_BYTE_ARRAY16_TYPE };
                value.Anonymous.byteArray16 = NativeBuffer;
                return new Condition(new FWPM_FILTER_CONDITION0
                {
                    fieldKey = PInvoke.FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
                    conditionValue = value
                });
            }
        }

        /// <summary>Frees the unmanaged 16-byte IPv6 address buffer.</summary>
        public void Dispose()
        {
            if (NativeBuffer is not null)
            {
                NativeMemory.Free(NativeBuffer);
                NativeBuffer = null;
            }
        }
    }

    /// <summary>
    /// Owns the unmanaged <see cref="FWP_BYTE_BLOB"/> returned by <c>FwpmGetAppIdFromFileName0</c>
    /// until filters referencing it have been added, then releases it via <c>FwpmFreeMemory0</c>.
    /// </summary>
    public sealed class AppId : IDisposable
    {
        const bool IsLogEnabled = true;
        FWP_BYTE_BLOB* Blob;

        /// <summary>Takes ownership of a native WFP application-ID byte blob allocated by Windows.</summary>
        /// <param name="blob">Native <see cref="FWP_BYTE_BLOB"/> pointer to free on disposal.</param>
        AppId(FWP_BYTE_BLOB* blob) => Blob = blob;

        /// <summary>Builds a WFP application identifier for an existing executable file.</summary>
        /// <param name="executablePath">Full path to the executable.</param>
        /// <returns>Disposable <see cref="AppId"/> handle, or <c>null</c> when missing or rejected by Windows.</returns>
        public static AppId? For(string executablePath)
        {
            if (!File.Exists(executablePath))
            {
                return null;
            }

            uint result = PInvoke.FwpmGetAppIdFromFileName0(executablePath, out FWP_BYTE_BLOB* blob);
            if (result != (uint)WIN32_ERROR.NO_ERROR || blob is null)
            {
                Log($"Could not build a WFP application identifier for {executablePath} (0x{result:X8})", isRun: IsLogEnabled);
                return null;
            }

            return new AppId(blob);
        }

        /// <summary>WFP condition matching outbound connections originating from this executable.</summary>
        public Condition Condition
        {
            get
            {
                if (Blob is null)
                {
                    throw new ObjectDisposedException(nameof(AppId));
                }

                var value = new FWP_CONDITION_VALUE0 { type = FWP_DATA_TYPE.FWP_BYTE_BLOB_TYPE };
                value.Anonymous.byteBlob = Blob;
                return new Condition(new FWPM_FILTER_CONDITION0
                {
                    fieldKey = PInvoke.FWPM_CONDITION_ALE_APP_ID,
                    matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
                    conditionValue = value
                });
            }
        }

        /// <summary>Frees the unmanaged WFP application-ID blob.</summary>
        public void Dispose()
        {
            if (Blob is not null)
            {
                void* pointer = Blob;
                PInvoke.FwpmFreeMemory0(ref pointer);
                Blob = null;
            }
        }
    }

    #endregion

    #region Internal Engine Setup

    /// <summary>Adds IPv4 and IPv6 TCP/UDP port 443 permit filters for <paramref name="appId"/> across <paramref name="resolverAddresses"/>.</summary>
    /// <param name="appId">WFP application identifier receiving encrypted DNS permits.</param>
    /// <param name="resolverAddresses">Numeric IPv4/IPv6 DoH resolver literals.</param>
    /// <param name="weight">Sublayer weight for the installed permit filters.</param>
    /// <param name="subjectLabel">Short diagnostic label included in filter descriptions.</param>
    void PermitEncryptedDnsResolversCore(
        AppId appId,
        IEnumerable<string> resolverAddresses,
        byte weight,
        string subjectLabel)
    {
        foreach (string resolverAddress in resolverAddresses)
        {
            if (!IPAddress.TryParse(resolverAddress, out IPAddress? parsedAddress))
            {
                Log($"WFP: '{resolverAddress}' is not a valid IP address, no DoH permit added", isRun: IsLogEnabled);
                continue;
            }

            if (parsedAddress.AddressFamily == AddressFamily.InterNetwork)
            {
                AddFilter(
                    LayerAleAuthConnectV4,
                    ActionPermit,
                    weight,
                    $"permit {subjectLabel} DoH to {resolverAddress}",
                    appId.Condition,
                    RemoteAddressV4(parsedAddress),
                    RemotePort(EncryptedDns.DefaultHttpsPort));
            }
            else if (parsedAddress.AddressFamily == AddressFamily.InterNetworkV6)
            {
                using var remoteV6 = new AddressV6(parsedAddress);
                AddFilter(
                    LayerAleAuthConnectV6,
                    ActionPermit,
                    weight,
                    $"permit {subjectLabel} IPv6 DoH to {resolverAddress}",
                    appId.Condition,
                    remoteV6.Condition,
                    RemotePort(EncryptedDns.DefaultHttpsPort));
            }
        }
    }

    /// <summary>Opens the dynamic WFP engine handle with bounded transaction retries on transient lock contention.</summary>
    /// <param name="description">Human-readable description attached to the WFP dynamic session.</param>
    void OpenEngine(string description)
    {
        uint timeoutMilliseconds = (uint)Math.Clamp(
            TransactionTimeout.TotalMilliseconds,
            MinTransactionTimeoutMs,
            MaxTransactionTimeoutMs);

        ExecuteResiliently(() =>
        {
            fixed (char* namePointer = DisplayName)
            fixed (char* descriptionPointer = description)
            {
                var session = new FWPM_SESSION0
                {
                    flags = DynamicSessionFlag,
                    txnWaitTimeoutInMSec = timeoutMilliseconds,
                    displayData = new FWPM_DISPLAY_DATA0
                    {
                        name = new PWSTR(namePointer),
                        description = new PWSTR(descriptionPointer)
                    }
                };

                uint result = PInvoke.FwpmEngineOpen0(
                    PInvoke.RPC_C_AUTHN_WINNT,
                    null,
                    session,
                    out FwpmEngineClose0SafeHandle engineHandle);

                if (result != (uint)WIN32_ERROR.NO_ERROR)
                {
                    engineHandle.Dispose();
                    if (result == (uint)WIN32_ERROR.ERROR_ACCESS_DENIED)
                    {
                        throw new UnauthorizedAccessException($"FwpmEngineOpen0 failed with 0x{result:X8}.");
                    }

                    throw new InvalidOperationException($"FwpmEngineOpen0 failed with 0x{result:X8}.");
                }

                EngineHandle = engineHandle;
                return true;
            }
        }, static error => error is InvalidOperationException);
    }

    /// <summary>Installs this session's dedicated maximum-weight WFP sublayer.</summary>
    /// <param name="description">Human-readable description attached to the WFP sublayer.</param>
    void AddSubLayer(string description)
    {
        FwpmEngineClose0SafeHandle engineHandle = EngineHandle
            ?? throw new ObjectDisposedException(nameof(WfpSession));

        fixed (char* namePointer = DisplayName)
        fixed (char* descriptionPointer = description)
        {
            var subLayer = new FWPM_SUBLAYER0
            {
                subLayerKey = SubLayerKey,
                displayData = new FWPM_DISPLAY_DATA0
                {
                    name = new PWSTR(namePointer),
                    description = new PWSTR(descriptionPointer)
                },
                weight = MaxSubLayerWeight
            };

            uint result = PInvoke.FwpmSubLayerAdd0(engineHandle, in subLayer, default(PSECURITY_DESCRIPTOR));
            if (result != (uint)WIN32_ERROR.NO_ERROR)
            {
                throw new InvalidOperationException($"FwpmSubLayerAdd0 failed with 0x{result:X8}.");
            }
        }
    }

    #endregion
}
