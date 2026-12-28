namespace TorVpnForWindows.Core;

/// <summary>
/// Holds application identity strings, inter-process synchronization names, command-line switches,
/// embedded resource logical names, and neutral HTTP wire values shared across components.
/// </summary>
public static class AppConstants
{
    /// <summary>Stable machine-local identifier used for mutex, pipe, and legacy folder names.</summary>
    public const string Id = "TorVpnForWindows";

    /// <summary>Default English product title and WFP provider display label.</summary>
    public const string DisplayName = "Tor VPN for Windows";

    /// <summary>Cross-session mutex name enforcing single-instance execution.</summary>
    public const string InstanceMutex = @"Global\" + Id + ".SingleInstance";

    /// <summary>Per-user named pipe used by secondary launches to forward startup arguments.</summary>
    public const string ActivationPipeName = Id + ".Activate";

    /// <summary>Manual-reset event signaled while an active instance is tearing down its session on exit.</summary>
    public const string ShutdownEventName = @"Local\" + Id + ".ShuttingDown";

    /// <summary>IPv4 loopback literal bound by local Tor SOCKS, DNS, and control listeners.</summary>
    public const string LoopbackIpv4 = "127.0.0.1";

    /// <summary>Command-line switch requesting an immediate VPN connection after startup or activation.</summary>
    public const string ConnectSwitch = "--connect";

    /// <summary>Command-line switch selecting a named profile before optional connection startup.</summary>
    public const string ProfileSwitch = "--profile";

    /// <summary>Name given to the first editable profile created on a clean installation.</summary>
    public const string InitialProfileName = "Profile 1";

    /// <summary>Fallback base name used when disambiguating blank or unnamed profile entries.</summary>
    public const string FallbackProfileBaseName = "Profile";

    /// <summary>Manifest resource name of the embedded helper-tools archive.</summary>
    public const string PayloadResourceName = Id + ".payload.zip";

    /// <summary>Manifest resource name of the embedded companion Chrome MV3 extension archive.</summary>
    public const string ChromeExtensionResourceName = Id + ".extension.zip";

    /// <summary>Deterministic extension ID derived from the RSA public key embedded in <c>ChromeExtension\manifest.json</c>.</summary>
    public const string ChromeExtensionId = "odghokgdgpmolioafbgadodlllfccdeo";

    /// <summary>Manifest resource name of the embedded English localization baseline.</summary>
    public const string EnglishLanguageResourceName = Id + ".lang.en.xml";

    /// <summary>Manifest resource name of the projected equirectangular world-map geometry path.</summary>
    public const string WorldMapResourceName = Id + ".world-map.path";

    /// <summary>Manifest resource name of the multi-size connected state icon.</summary>
    public const string ConnectedIconResourceName = Id + ".icon-connected.ico";

    /// <summary>Manifest resource name of the multi-size connecting/reconnecting state icon.</summary>
    public const string ConnectingIconResourceName = Id + ".icon-connecting.ico";

    /// <summary>Manifest resource name of the multi-size disconnected state icon.</summary>
    public const string DisconnectedIconResourceName = Id + ".icon-disconnected.ico";

    /// <summary>
    /// Standard desktop browser User-Agent containing zero Tor or application identifiers so HTTP
    /// reachability probes and exit checks never fingerprint this client on local networks.
    /// </summary>
    public const string NeutralHttpUserAgent =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    /// <summary>Alias of <see cref="NeutralHttpUserAgent"/> retained for callers referencing the general HTTP header constant.</summary>
    public const string HttpUserAgent = NeutralHttpUserAgent;
}
