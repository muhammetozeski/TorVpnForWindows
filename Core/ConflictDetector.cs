namespace TorVpnForWindows.Core;

/// <summary>Describes one detected third-party VPN client that may hold competing WFP kill-switch filters.</summary>
/// <param name="Product">Recognized third-party VPN product display name.</param>
/// <param name="Explanation">English technical summary including active-adapter state for logs and legacy callers.</param>
/// <param name="IsAdapterActive">Whether an active network adapter matching <paramref name="Product"/> is currently Up.</param>
public sealed record ConflictReport(string Product, string Explanation, bool IsAdapterActive = false);

/// <summary>
/// Detects running third-party VPN clients and foreign tunnel adapters when Tor SOCKS succeeds
/// while packets through this application's Wintun adapter are dropped below routing.
/// </summary>
public static class ConflictDetector
{
    const bool IsLogEnabled = true;

    static readonly KnownClient[] KnownClients =
    [
        new("ProtonVPN.Client", "ProtonVPN"),
        new("ProtonVPNService", "ProtonVPN"),
        new("mullvad-vpn", "Mullvad"),
        new("mullvad-daemon", "Mullvad"),
        new("Windscribe", "Windscribe"),
        new("WindscribeService", "Windscribe"),
        new("nordvpn-service", "NordVPN"),
        new("NordVPN", "NordVPN"),
        new("ExpressVPN", "ExpressVPN"),
        new("expressvpnd", "ExpressVPN"),
        new("Surfshark", "Surfshark"),
        new("MozillaVPN", "Mozilla VPN"),
        new("ivpn-service", "IVPN"),
        new("wireguard", "WireGuard")
    ];

    static readonly string[] TunnelDescriptionTokens = ["WireGuard", "TAP", "OpenVPN", "Wintun"];

    /// <summary>
    /// Lists known third-party VPN clients currently running on the machine, ordering clients with an
    /// active adapter first because they are most likely filtering traffic right now.
    /// </summary>
    /// <returns>Detected VPN clients.</returns>
    public static IReadOnlyList<ConflictReport> FindRunningVpnClients()
    {
        List<ConflictReport> found = [];
        IReadOnlyList<string> activeAdapters = ActiveAdapterNames();

        foreach (KnownClient client in KnownClients)
        {
            if (found.Any(report => report.Product == client.Product))
            {
                continue;
            }

            try
            {
                Process[] processes = Process.GetProcessesByName(client.ProcessName);
                foreach (Process process in processes)
                {
                    process.Dispose();
                }

                if (processes.Length == 0)
                {
                    continue;
                }

                string compactProduct = client.Product.Replace(" ", string.Empty);
                bool adapterUp = activeAdapters.Any(name =>
                    name.Contains(client.Product, StringComparison.OrdinalIgnoreCase) ||
                    name.Contains(compactProduct, StringComparison.OrdinalIgnoreCase));

                found.Add(new ConflictReport(
                    client.Product,
                    adapterUp ? $"{client.Product} (connected)" : client.Product,
                    adapterUp));
            }
            catch (Exception exception)
            {
                Log($"Could not check for {client.Product}", exception, isRun: IsLogEnabled);
            }
        }

        return found.OrderByDescending(static report => report.IsAdapterActive).ToList();
    }

    /// <summary>Lists active tunnel adapters other than those owned by this application.</summary>
    /// <param name="ownAdapterName">Primary Wintun adapter name owned by this application.</param>
    /// <param name="additionalOwnNames">Optional additional fallback tunnel names owned by this session.</param>
    /// <returns>Formatted <c>Name (Description)</c> entries for foreign active tunnel adapters.</returns>
    public static IReadOnlyList<string> FindOtherTunnelAdapters(
        string ownAdapterName,
        IReadOnlySet<string>? additionalOwnNames = null)
    {
        List<string> adapters = [];

        try
        {
            foreach (NetworkInterface adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (adapter.OperationalStatus != OperationalStatus.Up)
                {
                    continue;
                }

                if (adapter.Name.Equals(ownAdapterName, StringComparison.OrdinalIgnoreCase) ||
                    (additionalOwnNames is not null &&
                     additionalOwnNames.Any(owned => owned.Equals(adapter.Name, StringComparison.OrdinalIgnoreCase))))
                {
                    continue;
                }

                bool looksLikeTunnel =
                    adapter.NetworkInterfaceType == NetworkInterfaceType.Tunnel ||
                    TunnelDescriptionTokens.Any(token =>
                        adapter.Description.Contains(token, StringComparison.OrdinalIgnoreCase));

                if (looksLikeTunnel)
                {
                    adapters.Add($"{adapter.Name} ({adapter.Description})");
                }
            }
        }
        catch (Exception exception)
        {
            Log("Could not enumerate tunnel adapters", exception, isRun: IsLogEnabled);
        }

        return adapters;
    }

    /// <summary>
    /// Inspects running third-party VPN clients and foreign tunnel adapters and returns a structured,
    /// localizable <see cref="VpnNotice"/> when a probable blocker is found.
    /// </summary>
    /// <param name="ownAdapterName">Primary Wintun adapter name owned by this application.</param>
    /// <param name="additionalOwnNames">Optional additional fallback tunnel names owned by this session.</param>
    /// <returns>Structured conflict notice, or <c>null</c> when no known conflict is detected.</returns>
    public static VpnNotice? Diagnose(string ownAdapterName, IReadOnlySet<string>? additionalOwnNames = null)
    {
        IReadOnlyList<ConflictReport> clients = FindRunningVpnClients();
        if (clients.Count > 0)
        {
            return new VpnNotice(VpnNoticeKind.TunnelBlockedByClients, Clients: clients);
        }

        IReadOnlyList<string> adapters = FindOtherTunnelAdapters(ownAdapterName, additionalOwnNames);
        if (adapters.Count > 0)
        {
            return new VpnNotice(VpnNoticeKind.TunnelBlockedByAdapters, Adapters: adapters);
        }

        return null;
    }

    /// <summary>Returns an English technical diagnostic explanation when a competing VPN client or adapter is detected.</summary>
    /// <param name="ownAdapterName">Primary Wintun adapter name owned by this application.</param>
    /// <param name="additionalOwnNames">Optional additional fallback tunnel names owned by this session.</param>
    /// <returns>English diagnostic sentence, or <c>null</c> when no conflict is detected.</returns>
    public static string? DescribeLikelyCause(string ownAdapterName, IReadOnlySet<string>? additionalOwnNames = null) =>
        Diagnose(ownAdapterName, additionalOwnNames)?.FormatTechnical();

    /// <summary>Returns <c>Name Description</c> strings for all network interfaces currently in the <see cref="OperationalStatus.Up"/> state.</summary>
    /// <returns>Active adapter name and description strings, or an empty list on enumeration error.</returns>
    static IReadOnlyList<string> ActiveAdapterNames()
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(static adapter => adapter.OperationalStatus == OperationalStatus.Up)
                .Select(static adapter => adapter.Name + " " + adapter.Description)
                .ToList();
        }
        catch (Exception exception)
        {
            Log("Could not list active adapters", exception, isRun: IsLogEnabled);
            return [];
        }
    }

    /// <summary>Associates an OS process name with a third-party VPN product display name.</summary>
    /// <param name="ProcessName">Executable name without <c>.exe</c> passed to <see cref="Process.GetProcessesByName(string)"/>.</param>
    /// <param name="Product">User-facing product name shown in conflict diagnostics.</param>
    sealed record KnownClient(string ProcessName, string Product);
}
