namespace TorVpnForWindows.Core;

/// <summary>Shared application identity, local IPC names and neutral wire constants.</summary>
public static class AppConstants
{
    public const string Id = "TorVpnForWindows";
    public const string DisplayName = "Tor VPN for Windows";
    public const string InstanceMutex = @"Global\" + Id + ".SingleInstance";
    public const string ActivationPipeName = Id + ".Activate";
    public const string ShutdownEventName = @"Local\" + Id + ".ShuttingDown";
    public const string LoopbackIpv4 = "127.0.0.1";

    /// <summary>
    /// Generic browser User-Agent containing zero application- or Tor-identifying tokens so HTTP probes
    /// and exit checks never fingerprint this client on local networks or remote servers.
    /// </summary>
    public const string NeutralHttpUserAgent =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    public const string HttpUserAgent = NeutralHttpUserAgent;
}
