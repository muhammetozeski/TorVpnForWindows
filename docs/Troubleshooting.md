# Troubleshooting

## Tor reports DANGEROUS_SOCKS

This warns that the SOCKS request carries an IP rather than a hostname. This tunnel first handles
DNS and then forwards the resulting connection, so the warning is not itself a packet-leak report.
`SingBoxConfiguration` sends ordinary DNS queries as RFC 8484 DNS-over-HTTPS (`https://9.9.9.9/dns-query`,
or the adapter's configured DoH provider) detoured through Tor's TCP SOCKS5 port (`tor-out`), routes
`.onion` and `.exit` suffixes to Tor's loopback `DNSPort` (`onion-dns`), and resolves direct user-list
process DNS over HTTPS (`direct-dns`, honouring adapter-configured Quad9 `9.9.9.11` / `9.9.9.9` or
Cloudflare `1.1.1.1`) rather than plaintext UDP 53. Infrastructure never receives a plaintext DNS exception.

Older versions trusted infrastructure process names; renaming an unrelated program to `tor.exe`
therefore bypassed DNS routing. The current configuration uses anchored exact executable paths,
derived from `NetworkPolicy`. Discovered helpers must belong to the application-owned Windows job.
`Verification` checks that the same name in an unrelated directory gets no infrastructure match.

For a live check, correlate a newly generated domain and its reply on the tunnel with a capture
on the computer's physical interface. Use IP-level capture of this computer's own traffic rather
than promiscuous capture or a scan of the surrounding network.

## It says connected, but nothing loads

Almost always another VPN client's kill switch. ProtonVPN, Mullvad, Windscribe and similar products
install Windows Filtering Platform rules that block every connection not going through their own
adapter, with an exemption for their own executable. Those rules sit below routing, so this tunnel
can own the default route, hand packets to its adapter, and still have them dropped before they
leave the machine.

The status screen names the product when it detects this. Turn that product's kill switch off, or
disconnect it, then connect again.

To see the filters yourself, from an elevated prompt:

```powershell
netsh wfp show filters file=filters.xml
```

Then search `filters.xml` for `FWP_ACTION_BLOCK`. A block filter at
`FWPM_LAYER_ALE_AUTH_CONNECT_V4` belonging to another product is the thing to turn off.

## Connecting never gets past a low percentage

Tor cannot reach the network. Check the log tab: the lines from Tor say what it is trying.

If the network filters or blocks Tor, turn bridges on in the settings. obfs4 is the usual first
choice. The built-in lists are public, so a network that specifically blocks Tor may already block
them; individual bridges from <https://bridges.torproject.org> can be pasted into the custom list (with or
without a leading `Bridge ` directive).
When a configured bridge mode (`Custom`, `obfs4`, `Snowflake`, or `meek`) does not reach `Connected`
within its configured start timeout, `VpnService` walks that selection's "Conditional fallback rules"
card (`Ui\BridgeFallbacksCard`) from top to bottom — trying each enabled step for its own timeout and
then applying the chosen terminal action (restarting the cycle from the primary selection, or
pinning a chosen bridge mode indefinitely under resilience backoff) without ever falling back to an
unbridged direct Tor connection. If a connected session later drops, priority returns to the primary
selection first.

If a copy of `tor.exe` on `PATH` is being used, the log says which one. Package-manager `.shim`
launchers (such as Scoop shims that inject extra `-f` arguments) and `sing-box.exe` candidates
without an adjacent `wintun.dll` are skipped automatically, space-containing transport paths on
volumes with `8.3` short names disabled are staged through a space-free alias, and any `PATH`
binary (`tor.exe`, `lyrebird.exe`, or `sing-box.exe`) that fails at runtime is excluded so the
session immediately falls back to the bundled copy.

When multiple custom bridges, Meek fronts, or Snowflake STUN servers are configured and one domain
fails encrypted DNS lookup, `BridgeNameResolver` filters out only the unresolvable entry and keeps
all remaining healthy bridges without ever permitting plaintext DNS queries.

## The internet is off and the program is not running

The kill switch filters live in a dynamic Windows Filtering Platform session, which the operating
system removes when the process exits. If the machine has no internet and this program is not
running, the cause is elsewhere.

Should you ever need to confirm nothing of ours is left, from an elevated prompt:

```powershell
netsh wfp show filters file=filters.xml
```

and search for `Tor VPN for Windows`. There should be no matches while the program is closed.

## Something on the local network stopped working

Turn on "Allow local network" in the settings. Private address ranges are then kept out of the
tunnel entirely, so printers, network storage and the router stay reachable.

If a specific program needs to bypass the tunnel altogether, add it to the tunnel black list
(Settings, Tunnel, Black list, Edit) and turn the black list on. Its traffic then leaves through
the normal connection, and it is permitted through the kill switch whether or not it is running
when you connect. A running session starts over with the change straight away.

## A program stopped reaching the internet

Check the internet lists (Settings, Internet access). With the white list on, only the listed
programs can reach the internet, whether Tor is connected or not; with the black list on, the
listed programs cannot. Entries match the exact executable path, so a program that was moved or
reinstalled somewhere else is a different program to the lists and has to be added again.

## It stays at a low percentage after the Wi-Fi comes up

The connection starts over three seconds after the network settles, and again whenever Tor has
made no progress and read no data for 30 seconds (45 for meek, 90 for snowflake). The log tab
shows "The network changed" and "Starting the connection over" when that happens. If it keeps
starting over without getting further, the bridges themselves are not reachable from this network.

While the kill switch or a VPN session is active, `WindowsConnectivityGuard` suppresses Windows
NCSI active HTTP/DNS probing (`EnableActiveProbing = 0`, `NoActiveProbe = 1`) and `WcmSvc`
simultaneous-connection minimization (`fMinimizeConnections = 0`, `fSoftDisconnectConnections = 0`)
so Windows neither resets the Wi-Fi driver (`WLAN-AutoConfig` Event 4003) during bootstrap nor
soft-disconnects auto-connected Wi-Fi (`WLAN-AutoConfig` Event 8003) when the Wintun adapter comes
online. Original registry settings are snapshotted to `AppCache\session\connectivity-guard.json` and
restored on disconnect, application exit, Windows logoff/shutdown (`SessionEnding` and
`SystemEvents.SessionEnding`), or the next startup after an unexpected power loss.

## VirtualBox, or something similar, breaks while connected

Turn off "Strict routing". It blocks DNS on every adapter other than the tunnel, which is what
stops Windows quietly resolving names through another adapter, but some virtualisation software
does not cope with it.

## A program that needs UDP does not work

Tor carries TCP only. UDP is refused with an ICMP unreachable rather than allowed out around the
tunnel, so applications fall back to TCP immediately instead of waiting for a timeout. Anything
that genuinely requires UDP, such as most voice and video calling, will not work while connected.
That is a property of Tor, not of this program.

## Where the logs are

`AppCache\logs\app.log` next to `TorVpnForWindows.exe` holds this application's own log plus
everything Tor and sing-box print. The generated configuration for the current session is in
`AppCache\session`, which is the first place to look when the tunnel behaves in a way the settings
do not explain. When another virtual or physical adapter already occupies the preferred TUN IPv4 subnet (for example
Hyper-V `vEthernet (Default Switch)` claiming `172.19.0.1/20`), the preferred IPv6 ULA prefix, or
Tor's `198.18.0.0/15` `.onion` mapping range, `NetworkProbe`, `TorRunner`, and `SingBoxRunner`
automatically relocate the session to conflict-free local ranges using only read-only OS adapter
tables (emitting zero network scan packets) and log both the conflicting owner and the chosen range.
