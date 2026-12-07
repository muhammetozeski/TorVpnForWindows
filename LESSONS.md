# Lessons

Problems that took real digging, and what solved them.

## A retry during bootstrap briefly lifted the kill switch

**Symptom:** the log showed "Kill switch disarmed; normal networking restored" and, 120 ms later,
"Kill switch armed", every time retry was pressed while Tor was still bootstrapping.

**Cause:** the connect path's own cancellation handler tore the session down with the block removed,
before the retry that cancelled it could re-arm.

**Fix:** the code that is cancelled never decides what happens to the block. One supervisor owns the
session; a restart only cancels the attempt, and only an explicit disconnect removes the block.

## Tor stayed stuck after the Wi-Fi came up

**Symptom:** connect pressed with the Wi-Fi off, the Wi-Fi joined later, and Tor sat at a low
percentage with no further attempts until the application was restarted.

**Cause:** a bridge that fails is retried on Tor's own schedule, and bridge names resolved over HTTPS
are only written to the hosts file before Tor starts. With no network at that moment, nothing made
Tor try again soon.

**Fix:** start the session over when the network arrives or loses an address or gateway, and when
Tor has made no bootstrap progress and read no data for longer than its transport needs.

## SIGNAL HALT always failed with ObjectDisposedException

**Cause:** the control connection's reader was tied to the session's cancellation token. Ending the
session stopped the reader, whose StreamReader closed the socket before the halt was written.

**Fix:** the reader lives as long as the control client and stops only when the client is disposed.

## Tor control replies went out of step after circuit-status

**Cause:** any line whose first three characters parsed as a number was taken as a status line.
Inside a `250+` data block, circuit lines start with the circuit number, so `123 BUILT ...` ended
the reply early.

**Fix:** inside a data block every line is data until a single `.`; a leading `..` is unescaped.

## Case-insensitive regex does not match "FILES" with "Files" on a Turkish machine

**Cause:** .NET's `(?i)` follows the current culture, and in tr-TR `i` and `I` are different
letters. Go's regexp, which sing-box uses, ignores culture.

**Fix:** use `RegexOptions.CultureInvariant` where .NET stands in for Go, and
`StringComparison.OrdinalIgnoreCase` for paths.

## WFP application identifiers and 8.3 short paths

A block on an executable's long path also held when the same executable was started through its
8.3 short path. The lists still store both spellings for sing-box,
which matches the path string the process reports.

## Rendering WPF screens in a test tool

- Creating the application's own `App` class runs its `OnStartup` as soon as the dispatcher
  processes anything, even without `Run`. Without administrator rights that put up the
  "needs administrator" message box on every run. Create a plain `Application` and load the styles
  from App.xaml instead.
- A window at `Left = -32000` is treated as minimised and is never laid out; use another off-screen
  position.

## Package-manager `.shim` launchers on `PATH` corrupt Tor startup and crash sessions

**Symptom:** `tor.exe` logged `Duplicate -f options on command line`, ran an external Scoop build
(`0.4.9.17`) via a wrapper process, and crashed repeatedly with `0xC0000005` (`-1073741819`) roughly
once a minute during active sessions.

**Fix:** `Binaries` skips `PATH` candidates accompanied by a `.shim` sidecar and records any
`SystemPath` helper that exits abnormally so immediate retries switch to the verified bundled copy.

## Mixed reachable/blocked custom bridges stall Tor when Conflux is enabled

**Symptom:** with one working WebTunnel bridge and one blocked bridge, Tor continuously attempted
`PURPOSE=CONFLUX_UNLINKED` circuits through the unreachable bridge, logging `NOT_ENOUGH_DIR_INFO`
every few seconds and stalling client streams.

**Fix:** emit `ConfluxEnabled 0` in `torrc` so Tor maintains single-leg circuits over reachable
bridges without repeatedly stalling on unreachable Conflux legs.

## Tor's UDP `DNSPort` drops modern record types and floods libevent with WinSock 10054

**Symptom:** routing `hijack-dns` to Tor's UDP `DNSPort` failed `HTTPS`/SVCB queries and produced
bursts of `libevent` error `10054` (`WSAECONNRESET`) whenever `sing-box` timed out a UDP socket,
stalling Windows `Dnscache` (`svchost.exe`) even for tunnel-blacklisted applications. Meanwhile,
configuring `direct-dns` as plaintext UDP 53 exposed excluded-process lookups to hotspot/corporate
gateways.

**Fix:** route general DNS (`tor-dns`) over standard RFC 8484 DNS-over-HTTPS (`application/dns-message`,
defaulting to Quad9 `9.9.9.9` inside Tor so exit subnet ECS is not sent unless Cloudflare is
explicitly configured on the adapter), route `.onion` and `.exit` suffixes to `onion-dns`
(`127.0.0.1:DNSPort`), and configure `direct-dns` + pre-Tor `EncryptedDns` to honour the adapter's
configured DoH server (including Quad9 `9.9.9.11` / `149.112.112.11` / `9.9.9.9`, which return
`HTTP 200` on RFC 8484 wireformat and `HTTP 400` on legacy `application/dns-json`).

## IP-addressed tunnel verification redirected to a hostname

**Symptom:** `ReachableWithoutProxyAsync` requested `https://1.1.1.1/` without disabling HTTP
redirects, followed `301 Moved Permanently` to `https://one.one.one.one/`, and failed on DNS when
the resolver was slow.

**Fix:** set `AllowAutoRedirect = false` on `SocketsHttpHandler`; any HTTP status `< 500` from
`1.1.1.1` proves end-to-end TCP and TLS reachability through the TUN route without DNS.

## StreamReader disposal and control-port NOTICE subscriptions

**Cause:** `StreamReader` without `leaveOpen: true` disposed the shared `NetworkStream` as soon as
`ReadLoopAsync` ended, causing `ObjectDisposedException` on `SIGNAL HALT` and `GETINFO`. Separately,
`SETEVENTS STATUS_CLIENT NOTICE WARN ERR` duplicated `Log notice stdout` lines and defeated
consecutive-line repeat suppression.

**Fix:** pass `leaveOpen: true` to both stream wrappers, guard `SendAsync` with closed/disposed
state converting races to `IOException`, and subscribe only to `SETEVENTS STATUS_CLIENT`.

## Upgraded `WindowsApps` MSIX and Scoop package paths in program lists

**Cause:** Microsoft Store auto-updates replace versioned
`WindowsApps\<Name>_<Version>_<Arch>__<PublisherId>` directories, and Scoop upgrades can remove old
versioned directories behind `current`, silently invalidating stored exact paths. Separately,
`BridgeProvider.RefreshThroughTorAsync` skipped refreshing `bridges-cache.json` while connected in
`Custom` bridge mode, leaving no fresh fallback cache on disk if a custom bridge later went offline.

**Fix:** resolve upgraded sibling `current` links and same-publisher `WindowsApps` MSIX folders in
`ExecutablePaths.ResolveInstalledTargets`, and refresh `bridges-cache.json` through Tor (`socks5://`
on `SocketsHttpHandler`, which sends SOCKS5 domain names directly; `.NET 10` rejects `socks5h://`
with `NotSupportedException`) whenever bridges are enabled.

## Windows resets or soft-disconnects auto-connected Wi-Fi while the kill switch or Wintun tunnel is active

**Symptom:** joining an auto-connected Wi-Fi hotspot while `TorVpnForWindows` had its kill switch
armed caused Windows to disable and re-enable the physical Wi-Fi driver ~32 seconds later
(`WLAN-AutoConfig` Event 4003, `Netwtw10` Event 8000 `Miniport Halt flow`), and once `TorVPN`
connected, Windows disconnected Wi-Fi ~35 seconds later with `TemporaryDisconnect` (`WLAN-AutoConfig`
Event 8003).

**Cause:** two separate Windows mechanisms interacted with WFP and Wintun:
1. `KillSwitchGuard` and `sing-box` strict routing block `svchost.exe` active NCSI HTTP/DNS probes on
   physical adapters (`dns.msftncsi.com` / `www.msftconnecttest.com`), causing WLAN AutoConfig
   limited-connectivity recovery (`Event 4003`) to reset the Wi-Fi miniport after `StaleThreshold`
   (30 s), even though NCSI passive polling (`EdilgenPaketAtlamaları`) already saw multi-hop traffic.
2. Windows Connection Manager (`WcmSvc`) defaults `fMinimizeConnections` to `3` (soft-disconnecting
   auto-connected Wi-Fi once an Ethernet-class interface achieves NLA internet connectivity). Because
   Wintun presents `TorVPN` as a virtual Ethernet-like adapter, `WcmSvc` soft-disconnected the very
   physical Wi-Fi network carrying the tunnel as soon as NLA probes completed (`WebTimeout` = 35 s).

**Fix:** `WindowsConnectivityGuard` snapshots the original registry state atomically to
`AppCache\session\connectivity-guard.json` before engaging `EnableActiveProbing = 0` /
`NoActiveProbe = 1` (preserving passive ARP/hop polling with zero unencrypted probe traffic),
`fMinimizeConnections = 0` / `fSoftDisconnectConnections = 0` under `WcmSvc\Local` and `GroupPolicy`
(watched live via `RegNotifyChangeKeyValue`), and `Wlansvc` limit-detection suppression flags, then
restores the exact prior state on disconnect/exit or on next startup after an unclean termination.

## Offline or carrier-blocked primary bridges caused endless 2% reconnect loops and UI Connected/Disconnected thrashing

**Symptom:** on a mobile hotspot where the sole configured `Custom` `webtunnel` bridge was offline
(timed out both directly and from inside Tor), `tor.exe` repeatedly stalled at `2%` while the main
window alternated every ~30 seconds between a green power button with session/map/traffic cards and
an unchecked grey power button with collapsed cards, keeping all traffic blocked under the kill
switch and never connecting.

**Cause:** three bugs compounded each other:
1. `BridgeProvider.ResolveAsync` refreshed `bridges-cache.json` while connected in `Custom` mode,
   but never rotated to cached/built-in fallback bridge transports (`Snowflake`, `Meek`, `Obfs4`)
   when the configured bridge set failed to bootstrap; `VpnService.StallAllowance` also read the
   static profile `BridgeMode` instead of the active attempt's `TorRunner.BridgeLines`.
2. `TorRunner` waited for the full 30-second stall watchdog even after `lyrebird.exe` had already
   logged `Error dialing` for every configured bridge line below `10%`, and `TearDownCoreAsync`
   used graceful `SIGNAL HALT` on unbootstrapped Tor processes.
3. `MainWindow.Render` set `PowerToggle.IsChecked = true` (which styled the button with green
   `SuccessBrush`) and `showSession = true` during `VpnState.Interrupted`, while setting both to
   `false` during `Preparing` and `Bootstrapping`, visually mimicking repeated connects and
   immediate disconnects on every retry cycle.

**Fix:** execute per-profile, per-primary-`BridgeMode` conditional `BridgeFallbackRule` chains
(`PrimaryTimeoutSeconds` -> drag-and-drop timed `Steps` -> `BridgeFallbackEndAction` either
restarting the chain from the primary selection or pinning a chosen transport indefinitely under
resilience backoff, never `BridgeMode.None`), always return priority to the primary selection after a
connected session later drops, abort `< 10%` attempts once every configured bridge line fails to
dial, compute `StallAllowance` from `tor.BridgeLines`, log all UI render/button transitions, and
keep `PowerToggle` in a steady amber `"Working"` state while showing green `SuccessBrush`, session
cards, and a non-empty `MapCard` strictly in `VpnState.Connected`.
