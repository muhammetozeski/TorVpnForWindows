using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace TorVpnForWindows.Core;

/// <summary>
/// Notices when the machine's real network changes in a way that breaks Tor's connections: a
/// network becomes usable where there was none, or an address or gateway that was in use goes away,
/// even for a moment.
///
/// Tor does not notice this by itself in time. A bridge that failed while there was no network is
/// retried on Tor's own schedule, and on 14.09.2026 a session started with the Wi-Fi off made no
/// attempt at all for the minute after the Wi-Fi came up. The same morning the phone's hotspot
/// dropped twice within a minute of joining, and each drop killed whatever Tor was trying at that
/// moment. Starting the session over when the network settles is what gets it going again.
///
/// Something only being added is not reported. Joining a network brings its IPv4 address first and
/// its IPv6 gateway a few seconds later, and plugging in a cable adds a second adapter; neither
/// breaks a connection Tor already has, and starting over for each would only slow the first
/// connect down.
///
/// The tunnel adapter is left out of the picture, so bringing the tunnel up or down does not look
/// like a network change. So are IPv6 addresses, which Windows rotates on its own schedule; their
/// gateways are enough to see an IPv6 network arrive or leave.
/// </summary>
public sealed class NetworkWatcher : IDisposable
{
    const bool IsLogEnabled = true;
    /// <summary>
    /// How long the network has to stay quiet before a change is reported. Joining a Wi-Fi network
    /// produces a burst of address events over a second or two; acting on the first one would start
    /// the session over while the address is still being configured.
    /// </summary>
    [ShowInUI(Min = 0.2, Max = 30, Order = 1)]
    public static TimeSpan SettleTime = TimeSpan.FromSeconds(3);

    private readonly Func<IReadOnlySet<string>> _tunnelNames;
    private readonly Lock _gate = new();
    private readonly Timer _timer;

    private HashSet<string> _baseline;
    private readonly HashSet<string> _seenDuringSettle = new(StringComparer.Ordinal);
    private bool _lostSomething;
    private bool _disposed;

    /// <summary>
    /// Raised once the network has settled after a change that breaks connections, off the UI thread.
    /// The first argument says whether a usable network is present now; the second whether an address
    /// or gateway that was there went away, as opposed to a network only arriving.
    /// </summary>
    public event Action<bool, bool>? Changed;

    public NetworkWatcher(Func<string> tunnelName)
        : this(() => new HashSet<string>(StringComparer.OrdinalIgnoreCase) { tunnelName() })
    {
    }

    public NetworkWatcher(Func<IReadOnlySet<string>> tunnelNames)
    {
        _tunnelNames = tunnelNames;
        _baseline = Snapshot();
        _timer = new Timer(OnSettled, null, Timeout.Infinite, Timeout.Infinite);

        NetworkChange.NetworkAddressChanged += OnNetworkEvent;
        NetworkChange.NetworkAvailabilityChanged += OnAvailabilityEvent;
    }

    /// <summary>Whether any real adapter has an address and a gateway to send traffic through.</summary>
    public bool HasUsableNetwork
    {
        get
        {
            var now = Snapshot();
            if (now.Count > 0)
            {
                lock (_gate)
                {
                    if (!_disposed && _baseline.Count == 0)
                    {
                        if (_seenDuringSettle.Any(atom => !now.Contains(atom)))
                        {
                            _lostSomething = true;
                        }

                        _seenDuringSettle.UnionWith(now);
                    }
                }
            }

            return now.Count > 0;
        }
    }

    private void OnAvailabilityEvent(object? sender, NetworkAvailabilityEventArgs e) => OnNetworkEvent(sender, e);

    private void OnNetworkEvent(object? sender, EventArgs e)
    {
        try
        {
            lock (_gate)
            {
                if (_disposed)
                {
                    return;
                }

                var now = Snapshot();

                // A drop that comes back with the same address inside the settle time (including when the
                // machine started offline and briefly bounced inside SettleTime) still broke every connection
                // Tor had open on it, so the dip itself counts.
                if (_baseline.Any(atom => !now.Contains(atom)) ||
                    _seenDuringSettle.Any(atom => !now.Contains(atom)))
                {
                    _lostSomething = true;
                }

                _seenDuringSettle.UnionWith(now);
                _timer.Change(SettleTime, Timeout.InfiniteTimeSpan);
            }
        }
        catch (Exception ex)
        {
            Log("Handling a network change event failed", ex, isRun: IsLogEnabled);
        }
    }

    private void OnSettled(object? state)
    {
        bool changed;
        bool usable;
        bool lost;

        try
        {
            lock (_gate)
            {
                if (_disposed)
                {
                    return;
                }

                var now = Snapshot();
                lost = _lostSomething ||
                       _baseline.Any(atom => !now.Contains(atom)) ||
                       _seenDuringSettle.Any(atom => !now.Contains(atom));
                var arrived = _baseline.Count == 0 && now.Count > 0;

                changed = lost || arrived;
                usable = now.Count > 0;

                if (changed)
                {
                    Log($"The network changed: [{Describe(_baseline)}] -> [{Describe(now)}]", isRun: IsLogEnabled);
                }

                _baseline = now;
                _seenDuringSettle.Clear();
                _lostSomething = false;
            }
        }
        catch (Exception ex)
        {
            Log("Reading the network after a change failed", ex, isRun: IsLogEnabled);
            return;
        }

        if (!changed)
        {
            return;
        }

        try
        {
            Changed?.Invoke(usable, lost);
        }
        catch (Exception ex)
        {
            Log("A network change handler threw", ex, isRun: IsLogEnabled);
        }
    }

    /// <summary>
    /// Every IPv4 address, IPv4 gateway and IPv6 gateway of the adapters that can carry traffic, one
    /// entry each, tagged with the adapter. Empty when there is no such adapter.
    /// </summary>
    private HashSet<string> Snapshot()
    {
        var tunnels = _tunnelNames();
        var atoms = new HashSet<string>(StringComparer.Ordinal);

        NetworkInterface[] adapters;

        try
        {
            adapters = NetworkInterface.GetAllNetworkInterfaces();
        }
        catch (NetworkInformationException ex)
        {
            Log("Listing the network adapters failed", ex, isRun: IsLogEnabled);
            return atoms;
        }

        foreach (var nic in adapters)
        {
            try
            {
                if (nic.OperationalStatus != OperationalStatus.Up ||
                    nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel ||
                    tunnels.Contains(nic.Name))
                {
                    continue;
                }

                var properties = nic.GetIPProperties();

                var gateways4 = properties.GatewayAddresses
                    .Select(g => g.Address)
                    .Where(a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(IPAddress.Any))
                    .ToArray();

                var gateways6 = properties.GatewayAddresses
                    .Select(g => g.Address)
                    .Where(a => a.AddressFamily == AddressFamily.InterNetworkV6 && !a.Equals(IPAddress.IPv6Any))
                    .ToArray();

                var addresses4 = properties.UnicastAddresses
                    .Select(u => u.Address)
                    .Where(a => a.AddressFamily == AddressFamily.InterNetwork)
                    .ToArray();

                var hasGlobal6 = properties.UnicastAddresses
                    .Select(u => u.Address)
                    .Any(NetworkProbe.IsGlobalUnicastIpv6);

                // An adapter with no gateway is not carrying internet traffic: a virtual switch, a
                // cable to another machine, a Wi-Fi that has associated but not yet got an address.
                // Point-to-point cellular/PPP links (PPP, WWANPP, WWANPP2) are the exception, as
                // Windows often reports an on-link 0.0.0.0 gateway for them.
                var isPppUp = NetworkProbe.IsPointToPointLink(nic.NetworkInterfaceType) && (addresses4.Length > 0 || hasGlobal6);
                var ipv4Carrying = gateways4.Length > 0 && addresses4.Length > 0;
                var ipv6Carrying = gateways6.Length > 0 && hasGlobal6;
                if (!ipv4Carrying && !ipv6Carrying && !isPppUp)
                {
                    continue;
                }

                foreach (var address in addresses4)
                {
                    atoms.Add($"{nic.Name}|address|{address}");
                }

                if (isPppUp && addresses4.Length == 0 && hasGlobal6)
                {
                    atoms.Add($"{nic.Name}|ppp6|up");
                }

                if (ipv4Carrying || isPppUp)
                {
                    foreach (var gateway in gateways4)
                    {
                        atoms.Add($"{nic.Name}|gateway|{gateway}");
                    }
                }

                // Only track IPv6 gateways when global IPv6 is actually usable; otherwise unused
                // Router Advertisement churn on IPv4-only Wi-Fi falsely triggers a session restart.
                if (ipv6Carrying || (isPppUp && hasGlobal6))
                {
                    foreach (var gateway in gateways6)
                    {
                        atoms.Add($"{nic.Name}|gateway|{gateway}");
                    }
                }
            }
            catch (NetworkInformationException)
            {
                // The adapter went away while it was being read. The event that follows covers it.
            }
        }

        return atoms;
    }

    private static string Describe(HashSet<string> atoms) => atoms.Count == 0
        ? "no network"
        : string.Join(", ", atoms.Order(StringComparer.Ordinal).Select(atom => atom.Replace('|', ' ')));

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
        }

        NetworkChange.NetworkAddressChanged -= OnNetworkEvent;
        NetworkChange.NetworkAvailabilityChanged -= OnAvailabilityEvent;
        _timer.Dispose();
    }
}
