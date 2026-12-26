using TorVpnForWindows.Localization;

namespace TorVpnForWindows.Core;

/// <summary>Structured user-facing status or diagnostic notice emitted by <see cref="VpnService"/>.</summary>
public enum VpnNoticeKind
{
    /// <summary>The active profile was switched while connecting or connected.</summary>
    ProfileChanged,

    /// <summary>The user requested an immediate connection restart.</summary>
    RestartingConnection,

    /// <summary>Connection-affecting settings changed and triggered a restart.</summary>
    SettingsChanged,

    /// <summary>The underlying physical network changed and triggered a restart.</summary>
    NetworkChanged,

    /// <summary>The underlying physical network disconnected.</summary>
    NetworkLost,

    /// <summary>The tunnel came up, but reachability has not been verified yet.</summary>
    TunnelUnverified,

    /// <summary>Tor SOCKS works, but tunnel packets are dropped by an unidentified local filter.</summary>
    TunnelBlockedUnknown,

    /// <summary>Tor SOCKS works, but tunnel packets appear blocked by one or more detected VPN clients.</summary>
    TunnelBlockedByClients,

    /// <summary>Tor SOCKS works, but tunnel packets appear blocked by another active tunnel adapter.</summary>
    TunnelBlockedByAdapters,

    /// <summary><c>tor.exe</c> exited unexpectedly with an exit code.</summary>
    TorStoppedUnexpectedly,

    /// <summary><c>sing-box.exe</c> exited unexpectedly with an exit code.</summary>
    TunnelStoppedUnexpectedly,

    /// <summary>A connection or disconnect action failed without a more specific user-facing notice.</summary>
    ConnectionFailed
}

/// <summary>
/// Carries typed, language-neutral status and conflict facts from <see cref="VpnService"/> to the UI
/// so status hints render in the active language and re-translate immediately on live language switches
/// without ever exposing raw <see cref="Exception.Message"/> strings.
/// </summary>
/// <param name="Kind">Category of status or warning notice.</param>
/// <param name="Clients">Detected conflicting VPN clients when <see cref="Kind"/> is <see cref="VpnNoticeKind.TunnelBlockedByClients"/>.</param>
/// <param name="Adapters">Detected foreign tunnel adapters when <see cref="Kind"/> is <see cref="VpnNoticeKind.TunnelBlockedByAdapters"/>.</param>
/// <param name="ExitCode">Observed helper process exit code when a helper terminated unexpectedly.</param>
public sealed record VpnNotice(
    VpnNoticeKind Kind,
    IReadOnlyList<ConflictReport>? Clients = null,
    IReadOnlyList<string>? Adapters = null,
    int? ExitCode = null)
{
    /// <summary>Formats this notice in the currently active UI language from <see cref="Strings"/>.</summary>
    /// <returns>Localized user-facing text safe to display in the status panel.</returns>
    public string FormatLocalized() => Kind switch
    {
        VpnNoticeKind.ProfileChanged => Strings.StatusProfileChanged,
        VpnNoticeKind.RestartingConnection => Strings.StatusRestartingConnection,
        VpnNoticeKind.SettingsChanged => Strings.StatusSettingsChanged,
        VpnNoticeKind.NetworkChanged => Strings.StatusNetworkChanged,
        VpnNoticeKind.NetworkLost => Strings.StatusNetworkLost,
        VpnNoticeKind.TunnelUnverified => Strings.StatusTunnelUnverified,
        VpnNoticeKind.TunnelBlockedUnknown => Strings.StatusTunnelBlocked,
        VpnNoticeKind.TunnelBlockedByClients => string.Format(
            Strings.StatusTunnelBlockedByClientsFormat,
            FormatClientList(localized: true)),
        VpnNoticeKind.TunnelBlockedByAdapters => string.Format(
            Strings.StatusTunnelBlockedByAdaptersFormat,
            string.Join(", ", Adapters ?? [])),
        VpnNoticeKind.TorStoppedUnexpectedly => string.Format(
            Strings.StatusTorStoppedUnexpectedlyFormat,
            ExitCode ?? -1),
        VpnNoticeKind.TunnelStoppedUnexpectedly => string.Format(
            Strings.StatusTunnelStoppedUnexpectedlyFormat,
            ExitCode ?? -1),
        _ => Strings.HintConnectionFailed
    };

    /// <summary>Formats this notice as neutral English diagnostic text for technical log files.</summary>
    /// <returns>English log summary independent of the selected UI language.</returns>
    public string FormatTechnical() => Kind switch
    {
        VpnNoticeKind.ProfileChanged => "Profile changed.",
        VpnNoticeKind.RestartingConnection => "Restarting the connection.",
        VpnNoticeKind.SettingsChanged => "Settings changed.",
        VpnNoticeKind.NetworkChanged => "The network changed.",
        VpnNoticeKind.NetworkLost => "The network went away.",
        VpnNoticeKind.TunnelUnverified => "The tunnel is up but nothing has been able to reach the internet through it yet.",
        VpnNoticeKind.TunnelBlockedUnknown => "Tor is working, but traffic sent through the tunnel is being dropped before it leaves the machine. Another security product is filtering it.",
        VpnNoticeKind.TunnelBlockedByClients =>
            $"Traffic is being blocked before it leaves the machine, most likely by a kill switch in {FormatClientList(localized: false)}. Turn that off, or disconnect it, and connect again.",
        VpnNoticeKind.TunnelBlockedByAdapters =>
            $"Traffic is being blocked before it leaves the machine. Another tunnel is active ({string.Join(", ", Adapters ?? [])}); if its client has a kill switch, turn that off and connect again.",
        VpnNoticeKind.TorStoppedUnexpectedly => $"Tor stopped unexpectedly (exit code {ExitCode ?? -1}).",
        VpnNoticeKind.TunnelStoppedUnexpectedly => $"The tunnel stopped unexpectedly (exit code {ExitCode ?? -1}).",
        _ => "Connection attempt failed."
    };

    /// <summary>Formats the detected VPN client list with localized or technical active-adapter suffixes.</summary>
    /// <param name="localized">Whether to use the active UI language (<c>true</c>) or neutral English (<c>false</c>).</param>
    /// <returns>Comma-separated client summary string.</returns>
    string FormatClientList(bool localized) => string.Join(
        ", ",
        (Clients ?? []).Select(client =>
            client.IsAdapterActive
                ? $"{client.Product} {(localized ? Strings.StatusConflictConnectedSuffix : "(connected)")}"
                : client.Product));
}
