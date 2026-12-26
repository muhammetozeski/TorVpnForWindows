namespace TorVpnForWindows.Core;

/// <summary>
/// Watches Windows network adapter and address events, debouncing bursts until the network settles
/// and reporting only connection-breaking address/gateway losses or fresh network arrivals while
/// ignoring this application's own Wintun adapters.
/// </summary>
[ShowInUISection(AdvancedSection.ConnectionAndResilience, Order = 2)]
public sealed class NetworkWatcher : IDisposable
{
    const bool IsLogEnabled = true;

    /// <summary>Quiet period required after a network burst before notifying <see cref="Changed"/>.</summary>
    [ShowInUI(Min = 0.2, Max = 30, Order = 1)]
    public static TimeSpan SettleTime = TimeSpan.FromSeconds(3);

    readonly Func<IReadOnlySet<string>> TunnelNames;
    readonly Lock Gate = new();
    readonly Timer SettleTimer;
    readonly HashSet<string> SeenDuringSettle = new(StringComparer.Ordinal);

    HashSet<string> Baseline;
    bool LostSomething;
    bool Disposed;

    /// <summary>
    /// Raised off the UI thread once the network settles after a change that affects Tor.
    /// First argument: whether a usable network currently exists; second: whether an existing address or gateway disappeared.
    /// </summary>
    public event Action<bool, bool>? Changed;

    /// <summary>Initializes a watcher excluding a single dynamic tunnel adapter name.</summary>
    /// <param name="tunnelName">Callback returning the active Wintun adapter name to ignore.</param>
    public NetworkWatcher(Func<string> tunnelName)
        : this(() => new HashSet<string>(StringComparer.OrdinalIgnoreCase) { tunnelName() })
    {
    }

    /// <summary>Initializes a watcher excluding all adapter names returned by <paramref name="tunnelNames"/>.</summary>
    /// <param name="tunnelNames">Callback returning all tunnel adapter names owned by this session.</param>
    public NetworkWatcher(Func<IReadOnlySet<string>> tunnelNames)
    {
        TunnelNames = tunnelNames;
        Baseline = Snapshot();
        SettleTimer = new Timer(OnSettled, null, Timeout.Infinite, Timeout.Infinite);

        NetworkChange.NetworkAddressChanged += OnNetworkEvent;
        NetworkChange.NetworkAvailabilityChanged += OnNetworkEvent;
    }

    /// <summary>Whether any active non-tunnel adapter currently carries an internet-capable address and gateway or PPP link.</summary>
    public bool HasUsableNetwork
    {
        get
        {
            HashSet<string> currentSnapshot = Snapshot();
            if (currentSnapshot.Count > 0)
            {
                lock (Gate)
                {
                    if (!Disposed && Baseline.Count == 0)
                    {
                        if (SeenDuringSettle.Any(atom => !currentSnapshot.Contains(atom)))
                        {
                            LostSomething = true;
                        }

                        SeenDuringSettle.UnionWith(currentSnapshot);
                    }
                }
            }

            return currentSnapshot.Count > 0;
        }
    }

    /// <summary>Unsubscribes from Windows network change notifications and disposes the debounce timer.</summary>
    public void Dispose()
    {
        lock (Gate)
        {
            if (Disposed)
            {
                return;
            }

            Disposed = true;
        }

        NetworkChange.NetworkAddressChanged -= OnNetworkEvent;
        NetworkChange.NetworkAvailabilityChanged -= OnNetworkEvent;
        SettleTimer.Dispose();
    }

    /// <summary>Records any transient adapter/gateway loss and resets the settle debounce timer on OS network notifications.</summary>
    /// <param name="sender">Event source.</param>
    /// <param name="eventArgs">Network address or availability change arguments.</param>
    void OnNetworkEvent(object? sender, EventArgs eventArgs)
    {
        try
        {
            lock (Gate)
            {
                if (Disposed)
                {
                    return;
                }

                HashSet<string> currentSnapshot = Snapshot();

                // Any transient drop inside SettleTime still tore down open Tor sockets.
                if (Baseline.Any(atom => !currentSnapshot.Contains(atom)) ||
                    SeenDuringSettle.Any(atom => !currentSnapshot.Contains(atom)))
                {
                    LostSomething = true;
                }

                SeenDuringSettle.UnionWith(currentSnapshot);
                SettleTimer.Change(SettleTime, Timeout.InfiniteTimeSpan);
            }
        }
        catch (Exception exception)
        {
            Log("Handling a network change event failed", exception, isRun: IsLogEnabled);
        }
    }

    /// <summary>Evaluates the post-debounce network snapshot and raises <see cref="Changed"/> when usable connectivity arrived or dropped.</summary>
    /// <param name="state">Unused timer callback state.</param>
    void OnSettled(object? state)
    {
        bool hasChanged;
        bool isUsable;
        bool hasLost;

        try
        {
            lock (Gate)
            {
                if (Disposed)
                {
                    return;
                }

                HashSet<string> currentSnapshot = Snapshot();
                hasLost = LostSomething ||
                          Baseline.Any(atom => !currentSnapshot.Contains(atom)) ||
                          SeenDuringSettle.Any(atom => !currentSnapshot.Contains(atom));
                bool hasArrived = Baseline.Count == 0 && currentSnapshot.Count > 0;

                hasChanged = hasLost || hasArrived;
                isUsable = currentSnapshot.Count > 0;

                if (hasChanged)
                {
                    Log($"The network changed: [{Describe(Baseline)}] -> [{Describe(currentSnapshot)}]", isRun: IsLogEnabled);
                }

                Baseline = currentSnapshot;
                SeenDuringSettle.Clear();
                LostSomething = false;
            }
        }
        catch (Exception exception)
        {
            Log("Reading the network after a change failed", exception, isRun: IsLogEnabled);
            return;
        }

        if (!hasChanged)
        {
            return;
        }

        try
        {
            Changed?.Invoke(isUsable, hasLost);
        }
        catch (Exception exception)
        {
            Log("A network change handler threw", exception, isRun: IsLogEnabled);
        }
    }

    /// <summary>Captures the set of usable physical adapter addresses and gateways currently online.</summary>
    /// <returns>Set of <c>Adapter|address|IP</c> and <c>Adapter|gateway|IP</c> atoms representing live connectivity.</returns>
    HashSet<string> Snapshot()
    {
        IReadOnlySet<string> excludedTunnels = TunnelNames();
        var atoms = new HashSet<string>(StringComparer.Ordinal);

        NetworkInterface[] adapters;
        try
        {
            adapters = NetworkInterface.GetAllNetworkInterfaces();
        }
        catch (NetworkInformationException exception)
        {
            Log("Listing the network adapters failed", exception, isRun: IsLogEnabled);
            return atoms;
        }

        foreach (NetworkInterface adapter in adapters)
        {
            try
            {
                if (adapter.OperationalStatus != OperationalStatus.Up ||
                    adapter.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel ||
                    excludedTunnels.Any(excluded => excluded.Equals(adapter.Name, StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }

                IPInterfaceProperties properties = adapter.GetIPProperties();

                IPAddress[] ipv4Gateways = properties.GatewayAddresses
                    .Select(static gateway => gateway.Address)
                    .Where(static address => address.AddressFamily == AddressFamily.InterNetwork && !address.Equals(IPAddress.Any))
                    .ToArray();

                IPAddress[] ipv6Gateways = properties.GatewayAddresses
                    .Select(static gateway => gateway.Address)
                    .Where(static address => address.AddressFamily == AddressFamily.InterNetworkV6 && !address.Equals(IPAddress.IPv6Any))
                    .ToArray();

                IPAddress[] ipv4Addresses = properties.UnicastAddresses
                    .Select(static unicast => unicast.Address)
                    .Where(IsRoutableIpv4Address)
                    .ToArray();

                bool hasGlobalIpv6 = properties.UnicastAddresses
                    .Select(static unicast => unicast.Address)
                    .Any(NetworkProbe.IsGlobalUnicastIpv6);

                bool isPointToPointUp = NetworkProbe.IsPointToPointLink(adapter.NetworkInterfaceType) &&
                                        (ipv4Addresses.Length > 0 || hasGlobalIpv6);
                bool ipv4Carrying = ipv4Gateways.Length > 0 && ipv4Addresses.Length > 0;
                bool ipv6Carrying = ipv6Gateways.Length > 0 && hasGlobalIpv6;
                if (!ipv4Carrying && !ipv6Carrying && !isPointToPointUp)
                {
                    continue;
                }

                foreach (IPAddress address in ipv4Addresses)
                {
                    atoms.Add($"{adapter.Name}|address|{address}");
                }

                if (isPointToPointUp && ipv4Addresses.Length == 0 && hasGlobalIpv6)
                {
                    atoms.Add($"{adapter.Name}|ppp6|up");
                }

                if (ipv4Carrying || isPointToPointUp)
                {
                    foreach (IPAddress gateway in ipv4Gateways)
                    {
                        atoms.Add($"{adapter.Name}|gateway|{gateway}");
                    }
                }

                if (ipv6Carrying || (isPointToPointUp && hasGlobalIpv6))
                {
                    foreach (IPAddress gateway in ipv6Gateways)
                    {
                        atoms.Add($"{adapter.Name}|gateway|{gateway}");
                    }
                }
            }
            catch (NetworkInformationException)
            {
                // Adapter disappeared during enumeration; subsequent event covers it.
            }
        }

        return atoms;
    }

    /// <summary>Checks whether <paramref name="address"/> is a non-zero, non-loopback, non-APIPA IPv4 unicast address.</summary>
    /// <param name="address">Candidate unicast address.</param>
    /// <returns><c>true</c> when <paramref name="address"/> can carry routed IPv4 traffic; otherwise <c>false</c>.</returns>
    static bool IsRoutableIpv4Address(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork ||
            address.Equals(IPAddress.Any) ||
            IPAddress.IsLoopback(address))
        {
            return false;
        }

        byte[] octets = address.GetAddressBytes();
        return octets[0] != 0 && !(octets[0] == 169 && octets[1] == 254);
    }

    /// <summary>Formats a network snapshot atom set into a readable comma-separated diagnostic string.</summary>
    /// <param name="atoms">Captured adapter address and gateway atoms.</param>
    /// <returns>Human-readable network state description.</returns>
    static string Describe(HashSet<string> atoms) => atoms.Count == 0
        ? "no network"
        : string.Join(", ", atoms.Order(StringComparer.Ordinal).Select(static atom => atom.Replace('|', ' ')));
}
