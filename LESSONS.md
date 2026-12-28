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

## Self-routed `sing-box.exe` IPv6 UDP storm saturated CPU when IPv6 existed only on a virtual switch

**Symptom:** `sing-box.exe` consumed ~4.5 CPU cores continuously, held 2,776 open dual-stack (`::`)
UDP sockets, and transmitted ~313,000 IPv6 UDP datagrams/s (~50 MB/s, ~160 B/packet; >807 million
packets in one session) into the `TorVPN` Wintun adapter while physical `Wi-Fi` traffic stayed idle.

**Cause:** three mechanisms combined into a self-amplifying feedback loop:
1. `NetworkProbe.HasUsableIpv6` inspected every active non-loopback adapter, including gateway-less
   virtual switches (`vEthernet (Default Switch)` with `fe80::` link-local IPv6), while physical
   `Wi-Fi` had IPv6 completely unbound (`Supports(IPv6) == false`). `SingBoxConfigBuilder.Build`
   therefore assigned `fdfe:dcba:9876::1/126` (`::/0` and `ff00::/8` at metric 0) to `TorVPN`.
2. Tunnel-blacklisted applications (`direct-out`) sent IPv6/multicast UDP datagrams (such as 160-byte
   mDNS queries to `ff02::fb:5353`), which Windows routed into `TorVPN`. `sing-box` forwarded them to
   `direct-out`, opened a new `::` UDP socket, and sent the packet back to Windows; because `Wi-Fi`
   could not carry IPv6, Windows routed `sing-box.exe`'s own datagram right back into `TorVPN`.
3. `SingBoxConfigBuilder.Build` placed `policy.InfrastructurePaths` (which included `sing-box.exe`
   itself) into an `outbound: "direct-out"` rule (and in `Whitelist` mode `route.final` is also
   `direct-out`), so `sing-box.exe` matched its own looping packet on `tun-in`, opened another `::`
   UDP socket on every pass, and sustained an immortal packet storm.

**Fix:** `NetworkPolicy` separates `SingBoxPaths` from `TunnelInfrastructurePaths` while retaining
`sing-box.exe` in `InfrastructurePaths` for WFP (`KillSwitchGuard`, `InternetFirewall`);
`SingBoxConfigBuilder.Build` places a top-priority `action: "reject", method: "drop"` rule for
`SingBoxPaths`, drops multicast/broadcast ranges (`224.0.0.0/4`, `255.255.255.255/32`, `ff00::/8`) on
`tun-in` before `direct-out` rules (and adds `ff00::/8` to `PrivateRanges`), rejects `::/0` for
`direct-out` traffic when `NetworkProbe.HasGlobalIpv6` is false, and restricts
`NetworkProbe.HasUsableIpv6` to real gateway/PPP physical adapters excluding the tunnel itself.
Verified in `Verification\Program.cs` (`Routing`) and live on the IPv4-only `Wi-Fi` + Hyper-V machine
(`sing-box` UDP sockets dropped from 2,776 to 0 and CPU delta from +4.56 s/s to +0.016 s/s).

## Hyper-V `HNS` subnet allocation collided with fixed `TunIpv4` (`172.19.0.1/30`) and poisoned the bridge fallback chain

**Symptom:** Tor reached `Bootstrapped 100% (done)` via `Custom` WebTunnel bridges in ~4 seconds, but
`sing-box.exe` immediately exited with code `1` logging
`FATAL[0000] start service: start inbound/tun[tun-in]: configure tun interface: set ipv4 address: Bu nesne zaten var.`
(`ERROR_OBJECT_ALREADY_EXISTS`). `VpnService` treated each local `sing-box` failure as a failed
connection attempt against the active bridge stage's time budget, rotating away from working
`Custom` bridges through `Obfs4`, `Meek`, and 90-second `Snowflake` timeouts in an endless loop while
the kill switch kept all traffic blocked.

**Cause:** Windows Host Network Service (`HNS`, Event `1014` `HNS-Network-Create` `ICS`) recreates its
layered `vEthernet (Default Switch)` network across boots using `/20` subnets from `172.16.0.0/12`,
and assigned `172.19.0.1/20` (`255.255.240.0`) to `vEthernet (Default Switch)`. Because
`SingBoxConfigBuilder.TunIpv4` passed `"172.19.0.1/30"` unchecked, Windows rejected assigning an
overlapping IPv4 address to Wintun. Compounding this, `VpnService.RunSessionAsync` ran `sing-box`
inside the bridge stage's `connectBudgetCts` and `SuperviseAsync` advanced `stageIndex` even after
Tor had completed 100% bootstrap, while `SingBoxRunner.WaitUntilServingAsync` checked only
`OperationalStatus.Up` rather than verifying that the expected IPv4 address had actually been bound.

**Fix:** `NetworkProbe.GetOccupiedIpv4Subnets` and `SelectConflictFreeTunIpv4Cidr` (alongside
`SelectConflictFreeTunIpv6Cidr` and `SelectFallbackInterfaceName`) inspect all host interfaces (Up
and Down) plus `SessionEndpoints.OnionMapRange` before `sing-box` starts, preserving the preferred
`TunIpv4` when free and automatically relocating to a non-overlapping `/30` when occupied;
`SingBoxRunner.StartAsync` also recovers in-place without stopping Tor if `sing-box` reports
`set ipv4 address`, `set ipv6 address`, or Wintun adapter-creation errors, and
`WaitUntilServingAsync` verifies `NetworkProbe.AdapterHasIpv4Address` and process liveness after
`AdapterAddressSettleDelay`. `VpnService` scopes `connectBudgetCts` strictly to Tor bootstrap, keeps
the active bridge mode when `_torBootstrappedDuringAttempt` is true, and purges transient session/Tor
cache files (`PurgeTransientSessionState`, `TorRunner.PurgeTransientTorCache`,
`ChildProcessRegistry.KillLeftovers` orphaned bundled-helper sweep) on repeated local startup
failures. Verified in `Verification\Program.cs` (`Routing`) and live with `vEthernet (Default Switch)`
holding `172.19.0.1/20` (`TorVPN` relocated to `172.19.240.1/30`, connected on step `1/4` via
`Custom`, and passed proxy-less tunnel verification).

## Partial bridge DNS failure, shared helper jobs, and single-key HIPS/GPO locks broke multi-item resilience

**Symptom:** four subtle failure modes remained across multi-bridge, helper-process, and registry
hardening paths:
1. A single expired or NXDOMAIN bridge hostname, CDN front, or STUN server inside a multi-item
   `Custom` / `MeekFronts.Mixed` / `Snowflake` set caused `BridgeNameResolver.PrepareAsync` to throw
   `IOException` before `tor.exe` launched, discarding every healthy sibling bridge.
2. `SessionEndpoints.OnionMapRange` (`198.18.0.0/15`), IPv6 ULA prefixes (`fdfe:dcba:9876::1/126`),
   and space-containing `ClientTransportPlugin` paths on NTFS volumes with `8.3` short names disabled
   had no dynamic conflict relocation or space-free fallback alias.
3. `TorRunner` and `SingBoxRunner` shared a single `JobObject` (and Win32 permanently forbids
   assigning new processes after `TerminateJobObject`), so a timeout fallback in `SingBoxRunner`
   shutdown could terminate a live `tor.exe` and poison subsequent `JobObject.Assign` calls;
   meanwhile, `TorControlClient` had an unguarded `_closed` / `_pending` race and `StartStatsLoop` /
   `ExitIpChecker` exited on single `HttpClient` / `CommandTimeout` `TaskCanceledException`s.
4. `WindowsConnectivityGuard`, `KillSwitchGuard`, and `InternetFirewall` aborted all protections if
   one policy subkey was locked by HIPS/GPO or one user-listed executable could not yield a WFP
   `AppId`, and `ExecutablePaths.Canonicalize` requested `FILE_READ_DATA` instead of zero-access
   metadata (`dwDesiredAccess = 0`).

**Fix:** `BridgeNameResolver.FilterAndWriteResolvedBridges` resolves unique names over `EncryptedDns`
(with CNAME following, `AAAA` fallback, IPv6 DoH formatting, and unhealthy-resolver cooldown), strips
only dead optional fronts/STUN servers or individual dead bridge lines while guaranteeing zero
unresolved hostnames ever enter `torrc`, and raises `HostsFileLockedException` (or keeps IP-only
bridges) when `hosts` is locked. `NetworkProbe` adds `SelectConflictFreeOnionMapRange`, `UInt128`
IPv6 prefix-overlap detection, `IsGlobalUnicastIpv6` ULA filtering, wildcard/UDP listener checks in
`IsPortFreeForTor`, and `TorRcBuilder.ExecutablePathForTor` creates a space-free alias when `8.3`
names are disabled. `VpnService` isolates `_torJob` and `_singBoxJob` (with handle recreation in
`JobObject.TerminateAll`), tracks all active/teardown tunnel names in `NetworkWatcher`, preserves
explicit disconnect disarming across unrelated setting edits, and isolates per-rule registry and WFP
`AppId` failures (`CreateFileW` metadata canonicalization in `ExecutablePaths`).

## Bridge failure double-counting, post-arm helper registration, and internal timeout cancellation races

**Symptom:** four second-order startup defects surfaced during the full line-by-line reliability audit:
1. A single offline WebTunnel bridge emitted both a `lyrebird` dial error (`error dialing host:443`) and
   a Tor OR proxy error (`unable to connect OR connection ... with 192.0.2.3:1 ID=<FP>`), causing
   `TorRunner` to record two distinct failure strings and abort `< 10%` bootstrap prematurely when a
   two-bridge list still had one healthy sibling; conversely, multi-front Meek/Snowflake lines counted
   a single rotated front dial error as a failed bridge line, and custom lines pasted with a leading
   `Bridge ` directive produced invalid `Bridge Bridge ...` `torrc` syntax.
2. Staged space-free transport aliases (`AppCache\pt\*`) and runtime fallback from a failing `PATH`
   `tor.exe`, `lyrebird.exe`, or `sing-box.exe` to the bundled binary registered paths in `Binaries`
   after `KillSwitchGuard` and `InternetFirewall` had already armed; because `RuntimePaths.Add` had
   already recorded the path, `DiscoverProcessImages` treated it as known and never called
   `PermitProgram` on the active WFP filters.
3. A local `tor.exe` failure before `ControlPort` authentication still burned the active bridge stage's
   elapsed budget; `TorControlClient` (`ReadCookieAsync` without `FileShare.Delete`, plus
   `GetInfoAsync`/`NewIdentityAsync`) and `BridgeProvider.FetchThroughTorAsync` also allowed internal
   `CommandTimeout` / `HttpClient.Timeout` `TaskCanceledException`s to bypass retry/error handlers
   designed for non-cancellation exceptions, and `EncryptedDns` broke early on `SERVFAIL`/`REFUSED`
   wireformat responses.
4. `AppSettings.Write` lacked `FileOptions.WriteThrough` / `Flush(flushToDisk: true)`, and
   `App.InitializeApplication` exited with `Shutdown(1)` if `UserData\settings.json` had been corrupted
   by an abrupt power loss.

**Fix:** `TorRunner` builds a `ConfiguredBridgeDescriptor` table across `BridgeLines` (`0..N-1`),
matches bracketed IPv6 endpoints, `url=` host:port targets, and 40-hex `ID=`/`RSA_ID=` fingerprints to
distinct bridge indices (`_failedBridgeIndices`), ignores single-front dial rotation errors on
multi-front lines, and strips leading `Bridge ` directives centrally via
`BridgeProvider.StripBridgeDirective`. `Binaries.InfrastructurePathRegistered` and
`SingBoxRunner.WithBundledSingBoxFallback` synchronously permit newly staged or fallback binaries in
both `KillSwitchGuard` and `InternetFirewall` (alongside synchronous `DiscoverProcessImages` before
`SingBoxConfigBuilder.Build`). `VpnService` tracks active network `stageElapsed` separately from
backoff/teardown/offline waits and keeps the primary bridge stage when `_torControlConnectedDuringAttempt`
is false for local process errors; `TorControlClient` opens cookies with
`FileShare.ReadWrite | FileShare.Delete` (re-reading once on `515`), converts internal `CommandTimeout`
into `TimeoutException` unless the caller's token is cancelled, and `EncryptedDns` inspects DNS rcodes
(`ParseWireAnswerRecordsWithRcode`) while keeping IPv4 `direct-dns` on IPv4-only hosts and enforcing
RFC 8200 `Mtu >= 1280` whenever IPv6 is enabled on TUN. `AppSettings.Write` flushes with
`WriteThrough` + `Flush(true)` and `App.InitializeApplication` falls back to
`AppSettings.CreateRecoveryFallback` (`AppCache\session\recovery-settings.json`) without modifying an
unreadable `UserData\settings.json`. Verified across 187 checks in `Verification\Program.cs` and live
WebTunnel deployment (`v2.1.2`).

## Stealth metadata leaks, local PT 10% progress suppression, Tunnel Whitelist DNS leaks, and OS shutdown cleanup

**Symptom:** a second full 7-auditor adversarial review plus a live Windows reboot uncovered four subtle
privacy, fallback, and shutdown issues:
1. Outgoing HTTP probes (`VpnService.ReachableWithoutProxyAsync`, `ExitIpChecker`, `BridgeProvider`) sent
   `User-Agent: TorVpnForWindows/2.1.2`, `BridgeNameResolver` wrote `# Tor VPN for Windows - begin` into
   `drivers\etc\hosts`, and `TorRcBuilder` omitted an explicit invariant rejecting 0-bridge `torrc` output
   when `BridgeMode != None`; `BridgeNameResolver` also missed non-IP positional `<host>:<port>` bridge
   endpoints, Snowflake `ampcache=`/`sqsqueue=` URLs, and dual-stack `AAAA` `hosts` entries.
2. With pluggable transports, `tor.exe` reports `10%` (`conn_done_pt`) as soon as it connects to the local
   loopback socket of `lyrebird.exe` before dialing any remote bridge, which suppressed
   `EarlyBridgeFailureMaxProgress = 10` fast-fail detection; meanwhile, blackholed DoH resolvers or
   repeated malformed-bridge `tor.exe` startup exits could reset `stageElapsed = 0` without advancing the
   fallback chain.
3. In `SingBoxConfigBuilder.Build`, `HijackDns` preceded the `MulticastAndBroadcastRanges` drop rule, and
   in `KillSwitchGuard.OpenTunnel` for Tunnel Whitelist mode (`_allowDirectWithTunnel`), the unrestricted
   low-weight direct permit allowed `svchost.exe` (`Dnscache`) and non-whitelisted apps to send plaintext
   DNS (`53`), mDNS (`5353`), LLMNR (`5355`), and NetBIOS (`137`/`138`) onto physical corporate Wi-Fi
   whenever `AllowLan` excluded RFC 1918 ranges from TUN routes.
4. During a Windows restart/logoff while `MinimizeToTray` was enabled, `MainWindow.OnClosing` set
   `e.Cancel = true` and `App` did not subscribe to `SessionEnding` / `SystemEvents.SessionEnding`,
   causing `csrss.exe` to terminate `sing-box.exe` (`0x40010004`) and kill the host before `OnExit` could
   clean `drivers\etc\hosts` and `connectivity-guard.json`.

**Fix:** `AppConstants.NeutralHttpUserAgent` removes all `"Tor"` / `"TorVpnForWindows"` tokens from HTTP
headers; `BridgeNameResolver` writes neutral `# Managed routing cache` `hosts` markers (cleaning legacy
markers too), serializes `hosts` updates under `HostsGate`, resolves positional hostnames (rewriting
`<host>:<port>` to numeric IP literals), resolves `ampcache=`/`sqsqueue=` domains, and writes both `A` and
`AAAA` records on dual-stack hosts; `TorRcBuilder.Build` enforces `EmptyCustomBridgesException` whenever
`BridgeMode != None` yields zero valid bridges (including bare `"Bridge"` lines). `TorRunner` raises
`EarlyBridgeFailureMaxProgress` to `15` (`handshake_done`), tracks fatal PT crashes separately
(`PluggableTransportFailureException`), bounds DoH lookups by the stage budget, and parses single-front
`targets=url|front`; `VpnService` caps pre-ControlPort startup loops (`MaxConsecutivePreControlFailures`),
honours `DirectPlanTimeout`, binds process-exit callbacks to the active attempt token, and ignores OS
shutdown exit codes (`0x40010004` / `0xC000013A`) for `Binaries.MarkFaulty`. `SingBoxConfigBuilder` drops
`MulticastAndBroadcastRanges` before `Sniff`/`HijackDns`, `KillSwitchGuard.OpenTunnel` blocks ports `53`,
`5353`, `5355`, `137`, and `138` outside the tunnel at weight `4` in Tunnel Whitelist mode, `AtomicFile`
centralizes resilient temp-file persistence across all writers, and `App` handles `SessionEnding` +
`SystemEvents.SessionEnding` to tear down the tunnel and restore `hosts`/registry state cleanly before OS
shutdown. Verified across 206 checks in `Verification\Program.cs` and live `v2.1.3` WebTunnel deployment.

## Wrapping `MainWindow.OnLogEntry` in `RunSafely` caused an exponential 1-to-2 `Dispatcher` queue explosion (~30 GB RAM and UI freeze)

**Symptom:** in `v2.2.1`, running `TorVpnForWindows.exe` for ~3.5 hours drove process memory to ~30 GB, rotated `app.log` (4 MB) every ~17 seconds with `operation=OnLogEntry; state=started/finished` lines (~2,000–2,300 lines/s), and froze the window on restore from the system tray.

**Cause:** `MainWindow.OnLogEntry` subscribed to `Logger.Entry` and wrapped its `Dispatcher.BeginInvoke` body in `ExceptionBoundary.RunSafely`. Every `RunSafely` call emitted two new log records (`state=started` and `state=finished`) containing unique hexadecimal `Guid` IDs that alternated and bypassed `Logger.ShouldSuppressAsRepeat` (`\d+` normalization). Each dequeued `DispatcherOperation` therefore enqueued two new `DispatcherOperation` closures, growing the live WPF dispatcher queue by `+1` pending item per execution until tens of millions of uncollectible objects exhausted RAM and saturated the UI thread. Separately, wrapping `OnTrafficChanged` in `RunSafely` emitted two diagnostic log lines every 2 seconds while connected.

**Fix:** removed `RunSafely` from `MainWindow.OnLogEntry`, `OnTrafficChanged`, and `OnStatusChanged`; replaced `OnLogEntry`'s per-line `Dispatcher.BeginInvoke` with a bounded `PendingLogEntries` queue (`MaxInMemory`) drained by at most one coalesced `DispatcherPriority.Background` invocation whose catch path writes straight to `Logger.ReportLogFailure` (`emergency.log`) without touching `Logger.Log`; added a `[ThreadStatic]` synchronous re-entrancy guard in `Logger.PublishEntry`; and added a real STA WPF `MainWindow` regression test (`MainWindowLogAndTrafficPipeline`) in `Verification\Program.cs` verifying 1:1 log emission, zero `OnTrafficChanged` log spam, and synchronous re-entrancy suppression.

## Unified website filtering across direct/tunneled apps, `Dnscache` whitelist DNS safety, and high-frequency DoH log suppression

**Symptom:** an initial website-filtering implementation (`v2.3.0`) introduced a parallel `WebsiteFilters` rule system alongside `InternetLists` and `TunnelLists`, emitted three `Resilience.ExecuteResilientlyAsync` log lines (`attempt-started`, `attempt-finished`, `resilience-finished`) on every DNS packet (~70% of `app.log`), allowed tunnel-blacklisted applications to bypass website `Block` rules via `direct-out` / `direct-dns`, and could not express a website exception inside a tunnel-whitelisted browser unless whitelist and blacklist switches could operate together.

**Cause:** three architectural mismatches combined:
1. Website rules perform the exact same two policy decisions already owned by `InternetLists` (allow/block) and `TunnelLists` (Tor/direct), yet mutually exclusive `ProgramListMode` (`Whitelist` vs `Blacklist`) prevented combining a program whitelist (`chrome.exe` in Tor) with a website blacklist (`gemini.google.com` direct).
2. Routing tunnel-blacklisted processes straight to `OutboundTag.Direct` bypassed `DomainRouter`, while switching `dns.final` to `policy-direct-dns` in Tunnel Whitelist mode risked leaking Windows `Dnscache` (`svchost.exe`) UDP 53 queries made on behalf of whitelisted apps.
3. `Resilience.ExecuteResilientlyAsync` unconditionally logged per-attempt start/finish records designed for infrequent connection stages rather than per-packet DoH forwarding.

**Fix:** unified website rules directly into `ProgramLists` (`WebsiteWhitelist`, `WebsiteBlacklist`, and `ProgramListMode.Both`) and `ProgramListWindow`, with automatic one-time migration from `v2.3.0` `WebsiteFilters` JSON and website-only `SettingsEffect.Websites` diffing so rule toggles never restart Tor or Wintun. `DomainRouter` accepts two authenticated SOCKS5 identities (`router-tor-out` and `router-direct-out`) plus dual UDP DNS ports (`policy-tor-dns` and `policy-direct-dns`) while `SingBoxConfigBuilder` rejects QUIC UDP 443 on direct apps (preserving non-443 UDP) and keeps `dns.final` on `policy-tor-dns` even in `Whitelist`/`Both` mode so `svchost.exe` queries never leak outside Tor while `WebsiteBlacklist` exceptions still resolve directly. Added `logRoutineAttempts: false` on `Resilience.ExecuteResilientlyAsync` for `EncryptedDns.ForwardWireQueryAsync`, reducing routine DNS log spam to zero while retaining retry/fault logs. Verified across 247 checks in `Verification\Program.cs` (`WebsiteCases`) and live `v2.3.1` tunnel testing.

## Custom WPF `ComboBox` `SelectionBoxItem` rendering, white-on-white `ToolTip` contrast, and zero-RAM-history domain routing

**Symptom:** in `v2.3.1`, `ProgramListWindow` rendered raw C# record debug text (`FilterListOption { Kind = ... }` and `ScopeOption { IncludeSubdomains = ... }`) inside closed `ComboBox` headers, hovering settings displayed light `TextBrush` text on Windows' default white `ToolTip` popup, and `DomainRouter` retained a bounded `RecentDomains` dictionary of visited domains in RAM alongside a fixed `127.0.0.1:19255` extension bridge port.

**Cause:** `App.xaml`'s custom `ComboBox` `ControlTemplate` renders `<ContentPresenter Content="{TemplateBinding SelectionBoxItem}" />` without `SelectionBoxItemTemplate`, causing WPF to call `.ToString()` on non-`SelectionOption<T>` record types even when `DisplayMemberPath` is set; meanwhile `App.xaml` defined an implicit light-foreground `Style TargetType="TextBlock"` without a matching dark `Style TargetType="ToolTip"`.

**Fix:** removed the in-window filter switcher (`TargetListCombo`) so each filter dialog edits only its opened list, standardized all dropdown items on `SelectionOption<T>(Value, Label, Description)` (`override ToString() => Label`), added a dark `Style TargetType="ToolTip"` in `App.xaml` plus `ComboTooltip` (rendering two-part setting + option explanation cards on both closed `ComboBox` controls and hovered `ComboBoxItem` rows) and `ShowInUIEntry.DisplayDescription` (`AdvTip*`) across all 157 settings/dropdown tooltips in Turkish and English. Removed `RecentDomains` completely from `DomainRouter` and UI (restricting transient `IpHintCache` entries strictly to `UnifiedWebsitePolicy.HasExplicitRuleFor`), suppressed `AAAA` (`NOERROR`) on Tor-routed DNS queries (`HTTPS`/`SVCB` ordered above `.onion` DNS), and switched `ExtensionBridgeServer` (`PreferredPort = 0`) to a per-installation cryptographic random port persisted in `UserData\extension-token.txt` with a 4-list Chrome right-click submenu (`v2.3.2`). In `v2.3.3`, removed the on-disk `AppCache\tools.sha256` stamp bypass completely and replaced double-stream `SHA256.HashData` extraction checks with pooled 64 KB streaming byte-by-byte `SequenceEqual` verification directly against the signed executable's embedded `payload.zip` (short-circuiting on the first differing byte while routing `Publish.ps1` `ArtifactsPath` builds into `NewTemp`).
