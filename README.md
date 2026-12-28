# Tor VPN for Windows

### A free, fast, unlimited VPN that collects nothing about you.

[![.NET 10](https://img.shields.io/badge/.NET-10.0-512BD4)](https://dotnet.microsoft.com/)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6)](#requirements)
[![Tor](https://img.shields.io/badge/Tor-15.0.21-7D4698)](https://www.torproject.org/)
[![sing-box](https://img.shields.io/badge/sing--box-1.14.0-2C8EBB)](https://sing-box.sagernet.org/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Routes every TCP connection on a Windows machine through the Tor network, without configuring
anything per application. It creates a network adapter, takes over the default route, and hands
the traffic to Tor.

Tor Browser protects one browser. A SOCKS proxy protects the applications you remember to
configure. This covers the whole machine, including programs that have no proxy setting.

## What it actually does

- Starts `tor.exe` and waits for it to finish bootstrapping.
- Creates a TUN adapter with [Wintun](https://www.wintun.net/) and points the default route at it.
- Hands every TCP connection to Tor's SOCKS port. When the hostname can be read from the first
  packet it is passed to Tor as a name, so Tor resolves it at the exit relay and the name never
  leaves the machine in the clear.
- Sends regular DNS queries over encrypted Quad9 DNS-over-HTTPS through Tor's SOCKS port, and
  routes `.onion` and `.exit` queries to Tor's loopback DNS port. Queries an application aims at a
  hardcoded server such as `8.8.8.8` are intercepted as well.
- Refuses UDP. Tor carries TCP only, so UDP is answered with an ICMP unreachable rather than
  allowed out around the tunnel. Applications fall back to TCP immediately.
- Resolves `.onion` addresses. Tor maps them into a routable range that the tunnel carries back to
  it, so onion services work in any program, not just a browser.
- Keeps `tor.exe` and its transports out of the tunnel they are providing.
- Lets you decide, by the exact path of each executable, which programs go through Tor and which
  may reach the internet at all.
- Starts the connection over by itself when the network comes, goes or changes, and when Tor stops
  making progress, so a session begun before the Wi-Fi joined does not stay stuck.

## Features

| | |
|---|---|
| **System-wide** | One adapter, one default route. No per-application proxy settings. |
| **Kill switch** | Blocks all traffic at the Windows Filtering Platform, below routing, permitting only the tunnel. If Tor drops, the block stays and the machine stays dark until Tor is back. On by default. |
| **Exit country** | Restrict the exit relay to a chosen country, resolved against Tor's own GeoIP data. |
| **Bridges** | obfs4, Snowflake and meek, or a list you paste in. Built-in lists are fetched from the Tor Project and cached rather than compiled in. |
| **Tunnel lists** | White and black lists for both exact executable paths and websites/IPs. A white list routes listed items through Tor; a black list routes listed items directly around Tor (VPN exception). Both switches may be active together so website exceptions override a whitelisted browser with zero tunnel restart. |
| **Internet lists** | A firewall supporting both exact executable paths (active at all times via WFP) and websites/IPs (active while connected via DNS + TLS SNI/HTTP Host inspection across all applications, including tunnel-blacklisted ones). |
| **Chrome extension** | Companion Manifest V3 extension: left-click toggles the active tab's website in the Tunnel black list (VPN exception); right-click toggles website rules active/passive or opens any of the four desktop filter editors pre-filled with the active tab's domain. |
| **Entry and exit** | The bridge or relay the connection enters Tor through, and the address traffic leaves from. |
| **New circuit** | Ask Tor for fresh circuits and re-check the exit address. |
| **Live traffic** | Download and upload speed as it happens, with the session totals underneath. |
| **Exit on a map** | The country the traffic leaves from, marked on a world map. |
| **Local network** | Printers, network storage and the router stay reachable while connected. |
| **Two languages** | English and Turkish, following the Windows display language on first start. Adding another is a matter of dropping in one XML file. |

## How the pieces fit

```
  Application
      │  no proxy configured
      ▼
  TorVPN adapter  ── default route, IPv4 and IPv6
      │
      ▼
  sing-box  ── routing, DNS interception, UDP refusal, tunnel lists by path
      │                                    │
      │ TCP + hostname + Quad9 DoH         │ .onion / .exit DNS
      ▼                                    ▼
  tor.exe SOCKS port                 tor.exe DNS port
      │
      ▼
  Tor network ──▶ exit relay ──▶ destination
```

`tor.exe` and its pluggable transports are matched by exact executable path (`process_path_regex`
and Windows Filtering Platform application identity) and sent straight out of the physical adapter.
Without that, Tor would route its own traffic into the tunnel it is providing.

### The kill switch

Pressing connect blocks everything before Tor even starts. Only Tor, its transports, and the
programs the tunnel black list sends around the tunnel are permitted. Once the tunnel is up, the
tunnel adapter is permitted too. If Tor or the tunnel drops, that permit is revoked and the machine
stays offline while the connection is started over; a network that disappears and returns stays
blocked until Tor is connected again. Retry keeps the block in place. Only an explicit disconnect
removes the filters. With the tunnel white list on, normal traffic stays blocked until the tunnel
opens. Once connected, listed programs stay restricted to the tunnel and other programs may use
the normal connection. Losing the tunnel revokes that direct permit as well.

### The lists

Settings has two pairs of lists (**Internet** and **Tunnel**), each a white list and a black list
with its own independent switch. Both switches on a card may be enabled together (`Both`): the white
list defines the active scope while the black list carves exceptions out of it, and specific website
rules take precedence over program rules. Every program entry is the exact path of an executable,
resolved through the file system so that case, 8.3 short names, junctions and symbolic links all
lead to the same spelling. Every website entry matches normalized domains (optionally including
subdomains) or IP literals live via DNS interception, ECH (`HTTPS`/`SVCB`) suppression, and TLS
ClientHello SNI / HTTP `Host` sniffing without restarting Tor or Wintun.

- **Internet**: works like a firewall. Program rules apply whether Tor is connected or not; website
  rules apply while connected across all processes (including tunnel-blacklisted ones). The white
  list lets only the listed items reach anything outside this machine; the black list blocks the
  listed ones. Tor, its transports, sing-box, this application, the DHCP lease and connections
  inside the machine are always allowed.
- **Tunnel**: the white list sends only the listed programs and websites through Tor and everything
  else out normally; the black list sends the listed programs and websites (VPN exceptions) out
  normally and everything else through Tor. The paired Chrome extension toggles the active tab in
  the Tunnel black list on left-click and opens this unified filter editor on right-click.

Whether a program may go out at all is decided before where its traffic goes: a program the
internet lists block stays blocked even where the tunnel would carry it.

They are installed in a dynamic Windows Filtering Platform session, so if this application is
killed or crashes, Windows removes every filter it added. A crash restores networking rather than
leaving the machine cut off.

Routing alone could not do this. A program that binds to a specific adapter, or anything that
installs a more specific route, travels around the tunnel without ever consulting the default
route. These filters sit at the connect layer, below routing.

Note that another VPN client's kill switch works the same way and will block this one; see
[Known conflicts](#known-conflicts).

### Choices worth explaining

**UDP is refused, not dropped.** Tor cannot carry UDP. Silently discarding it leaves applications
waiting for a timeout; an ICMP unreachable makes them fall back to TCP at once, which matters for
QUIC-heavy browsing where the fallback fires constantly.

**DNS answers A records only.** Tor's exit support for IPv6 is uneven, and a half-working AAAA
answer is worse than none, because the connection gets handed to an exit that cannot complete it.
IPv6 is still routed into the tunnel, so a literal IPv6 destination cannot escape around it.

**Helper binaries are taken from `PATH` first.** If the machine already has `tor.exe` or
`sing-box.exe` installed and kept up to date, that copy is used; the bundled ones are the fallback.
The lookup walks the `PATH` entries itself rather than calling `where.exe` or the Win32
`SearchPath`, because both of those start with the current working directory and would happily
return a file sitting next to the program. A candidate found on `PATH` is run once with a version
flag and skipped if it does not identify itself as the right tool.

**Built-in bridges are fetched, not compiled in.** The Tor Project retires and replaces them over
time, so a list frozen at build time ages with the release rather than with the network. The
current list is fetched and cached; the compiled-in copy is only used when that endpoint cannot be
reached, which is exactly when someone needs bridges most.

If something behaves unexpectedly, [docs/Troubleshooting.md](docs/Troubleshooting.md) covers the
cases that actually come up.

## Requirements

- Windows 10 or 11, 64-bit
- Administrator rights. Creating the adapter, installing routes and applying the DNS filters all
  need them, and there is no useful subset of the functionality that works without.
- [.NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0) for the
  framework-dependent build. The portable build needs nothing.

## Install

Download either executable from the [latest release](../../releases/latest) and run it.

| File | Needs .NET installed | Size |
|---|---|---|
| `TorVpnForWindows.exe` | No | larger |
| `TorVpnForWindows-FrameworkDependent-RequiresNET10.exe` | Yes | smaller |

The executables are digitally signed. To let Windows verify the signature, run `Install-Certificate.cmd`
from `SignatureTrust.zip` once. The programs run without it; only the signature stays unverified.

## Known conflicts

**Another VPN client's kill switch will block this one.** ProtonVPN, Mullvad, Windscribe and
similar products install Windows Filtering Platform rules that block every connection not going
through their own adapter, with an exemption for their own executable. Those rules sit below
routing, so this tunnel can own the default route, hand packets to its adapter, and still have them
dropped before they leave the machine. The result is a tunnel that reports connected while nothing
can reach anything.

The application detects this: if Tor is reachable through its SOCKS port but traffic sent through
the tunnel is not getting out, it names the other product on the status screen. Turn that product's
kill switch off, or disconnect it, and connect again.

Running this on top of another VPN is otherwise fine. Tor connects out through whatever the default
route was before the tunnel came up.

## Configuration

Settings and data travel with the executable. Copy the program folder to keep the same profiles.

Start a profile with `TorVpnForWindows.exe --profile "Profile 1"`, using its actual name.
Names are unique without regard to letter case. Renaming to an occupied name adds an increasing
suffix (`Work 2`, `Work 3`) until the name is free, preserving both profiles and their settings.
The header shows the selected profile. The shortcut button next to its name creates a `.lnk`
in `AppCache\shortcuts` and copies the file to the clipboard; its notification closes after four seconds or a click.

The profile picker is at the top of Settings. `Default` always uses the shipped defaults and cannot
be edited or renamed. First start selects an editable `Profile 1`; upgrading an older installation
copies its existing settings into that profile. Additional profiles start as copies of `Default`
and can be named. Each setting has its own reset button, with no whole-profile reset. Personal Tor
bridge lines are retained when the bridge setting is reset. Program list entries and list selection
have separate reset buttons.

| File | Purpose |
|---|---|
| `UserData\settings.json` | Each named profile's preferences, stored once, and the selected profile name. |
| `UserData\extension-token.txt` | Persistent per-installation random loopback port and 256-bit secret token authenticating the companion Chrome extension bridge. |
| `UserData\lang.en.xml`, `UserData\lang.tr.xml` | Interface text. Edit to change wording, or copy to `lang.<code>.xml` to add a language. |
| `UserData\tor-data\` | Persistent Tor state, including guard selection. |
| `AppCache\logs\app.log` | The application's log plus everything Tor and sing-box print. Error records retain inner exceptions and stack traces. |
| `AppCache\session\` | The generated `torrc`, `sing-box.json` and child process records. |
| `AppCache\shortcuts\` | Generated `.lnk` profile shortcuts copied to the clipboard. |
| `UserCache\bridges-cache.json` | Downloaded built-in bridges, recreated when needed. |
| `UserCache\tor\` | Tor's replaceable descriptor caches and active `.new` journals. |
| `AppData\Tools\` | Helper binaries opened from the signed application's embedded archive. |
| `AppData\ChromeExtension\` | Paired Chrome MV3 extension unpacked from the signed executable (`chrome://extensions` -> Load unpacked). |

Older data in `%LOCALAPPDATA%\TorVpnForWindows` is imported once without overwriting existing
portable settings. The legacy settings file is moved into the portable location without retaining
another copy. See [portable data and settings](docs/PortableData.md) for the storage contract.

Helpers remain embedded in the single executable. They are opened only into `AppData\Tools`
beside that executable. An absolute `PATH` directory takes precedence over the bundled copy;
the current working directory is not searched. Exact executable locations and verified descendants
in the application's Windows job feed one network policy.

For maintenance, start with the [documentation index](docs/README.md).

## Building

```powershell
git clone https://github.com/muhammetozeski/TorVpnForWindows.git
cd TorVpnForWindows
pwsh PrepareTools.ps1
dotnet build TorVpnForWindows.csproj -c Release
```

`PrepareTools.ps1` downloads Tor, sing-box and Wintun from their official distribution points and
verifies each archive against a pinned SHA-256 digest before staging it. The build zips that folder
and embeds it, which is what makes the result a single executable. The binaries are not stored in
the repository.

To publish both executables:

```powershell
pwsh Publish.ps1
```

## Tests

```powershell
$temporary = NewTemp TorVpnVerification
dotnet publish Verification\Verification.csproj -o "$temporary\AppData"
# From an elevated prompt, supply another empty fixture directory:
dotnet "$temporary\AppData\Verification.dll" (NewTemp TorVpnFixtures)
```

One verification project references the actual application instead of compiling services into
separate copies. It covers immutable profiles, failed-save atomicity, legacy migration, protected
defaults, typed routing/DNS rules, PATH precedence, linked executable locations, shell shortcuts
and Tor control replies with interleaved asynchronous events. Fixtures and logs stay in the supplied
temporary directories. Host verification additionally validates generated configurations with
`sing-box check`, probes live adapter CIDR ranges without collisions, and exercises isolated
registry and shell-shortcut recovery.

## What this does not do

- It does not make you anonymous by itself. Tor protects the transport; a signed-in browser
  session, a leaked hostname in an application protocol, or a fingerprintable browser will identify
  you regardless. For browsing, Tor Browser remains the better answer.
- It does not carry UDP, so anything that needs it will not work while connected. That is a
  property of Tor, not of this program.
- It does not hide from your network that you are using Tor unless bridges are on, and the built-in
  bridges are public enough that a determined censor can block them.

## About the traffic figures

The download and upload numbers come from Tor's own counters, read over its control port. They
count what Tor moved, which includes its protocol overhead, so they run a little above the payload
an application sees. The speeds are the change between two readings a second apart.

Nothing about the traffic leaves the machine. The counters are two integers Tor already keeps; no
per-connection record is made, and there is nowhere for one to be sent.

## About the map

The outlines are Natural Earth's public domain 110m land layer, projected equirectangularly at
build time by `Assets\Build-WorldMap.ps1` and embedded as vector path data. The marker is placed from
a table of country centres in `CountryLocations.cs`; the country itself comes from Tor's own GeoIP
database, looked up locally over the control port rather than from a geolocation service.

## Third-party components

| Component | Version | Licence |
|---|---|---|
| [Tor](https://www.torproject.org/) (Expert Bundle) | 15.0.21 | BSD-3-Clause |
| [lyrebird](https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird) | bundled with the above | BSD-3-Clause |
| [sing-box](https://github.com/SagerNet/sing-box) | 1.14.0 | GPL-3.0 |
| [Wintun](https://www.wintun.net/) | 0.14.1 | GPL-2.0 |

## Licence

MIT. See [LICENSE](LICENSE).
