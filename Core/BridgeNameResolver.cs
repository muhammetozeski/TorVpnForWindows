using System.Text;
using System.Text.RegularExpressions;

namespace TorVpnForWindows.Core;

/// <summary>
/// Resolves the names a bridge needs before Tor starts, over HTTPS, and puts the answers where
/// Windows will find them without asking anyone.
///
/// The transports look their destinations up through the ordinary system resolver, and there is no
/// setting on them to change that. meek needs the site it hides behind, snowflake needs its broker
/// and the servers that tell it its own address. Each of those lookups is a plaintext question to
/// the network's resolver naming something that appears in the Tor Project's public bridge file.
///
/// So the answers are put in the machine's own hosts file first, under a marked block. The resolver
/// reads that before it asks anybody, the transport gets its address, and nothing about the lookup
/// reaches the network. The block is removed when the session ends, and any block left behind by a
/// crash is removed at startup, so it never accumulates.
/// </summary>
/// <summary>
/// Thrown when a stage cannot run without writing to the system hosts file (for example when a
/// host-intrusion-prevention lock blocks <c>drivers\etc\hosts</c>), allowing the supervisor to
/// advance immediately to an IP-addressed transport instead of retrying until the step budget expires.
/// </summary>
public sealed class HostsFileLockedException(string message) : IOException(message);

/// <summary>
/// Thrown when encrypted DNS could not resolve any usable bridge hostname in the current stage,
/// distinguishing bridge-host unreachability from local <c>tor.exe</c> process startup errors.
/// </summary>
public sealed class BridgeDnsResolutionException(string message) : IOException(message);

public static partial class BridgeNameResolver
{
    const bool IsLogEnabled = true;

    [ShowInUI(Min = 1, Max = 16, Order = 1)]
    public static int MaxConcurrentLookups = 4;

    private static readonly Lock HostsGate = new();

    // Neutral markers containing zero "Tor" tokens so corporate endpoint/EDR hosts-file scanners
    // cannot infer Tor usage whilelegacy markers from <= v2.1.2 are still cleaned automatically.
    private const string BlockStart = "# Managed routing cache - begin (removed automatically)";
    private const string BlockEnd = "# Managed routing cache - end";
    private const string LegacyBlockStartPrefix = "# Tor VPN for Windows - begin";
    private const string LegacyBlockEndPrefix = "# Tor VPN for Windows - end";

    private static string HostsFile => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.System),
        "drivers", "etc", "hosts");

    /// <summary>
    /// Pulls every hostname a set of bridge lines will look up.
    ///
    /// Covers the argument spellings the transports actually use: a single front, a comma separated
    /// list of them, the plus separated list inside "targets", the destination url, and the helper
    /// servers snowflake is given under "ice".
    /// </summary>
    public static IReadOnlyList<string> HostnamesIn(IReadOnlyList<string> bridgeLines)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var line in bridgeLines)
        {
            if (TryExtractPositionalBridgeEndpoint(line, out var positionalHost, out _, out _, out _))
            {
                Add(names, positionalHost);
            }

            foreach (Match match in FrontArgument().Matches(line))
            {
                foreach (var name in match.Groups[1].Value.Split(',', StringSplitOptions.RemoveEmptyEntries))
                {
                    Add(names, name);
                }
            }

            foreach (Match match in TargetsArgument().Matches(line))
            {
                // url|front+front,url|front — the fronts are what gets connected to.
                foreach (var target in match.Groups[1].Value.Split(',', StringSplitOptions.RemoveEmptyEntries))
                {
                    var pipe = target.IndexOf('|');
                    if (pipe < 0)
                    {
                        continue;
                    }

                    Add(names, HostOf(target[..pipe]));

                    foreach (var front in target[(pipe + 1)..].Split('+', StringSplitOptions.RemoveEmptyEntries))
                    {
                        Add(names, front);
                    }
                }
            }

            foreach (Match match in UrlArgument().Matches(line))
            {
                Add(names, HostOf(match.Groups[1].Value));
            }

            foreach (Match match in IceArgument().Matches(line))
            {
                foreach (var server in match.Groups[1].Value.Split(',', StringSplitOptions.RemoveEmptyEntries))
                {
                    if (TryExtractIceHost(server, out var iceHost))
                    {
                        Add(names, iceHost);
                    }
                }
            }
        }

        return [.. names];
    }

    /// <summary>
    /// Resolves bridge hostnames over HTTPS, strips dead optional fronts/STUN servers or individual
    /// unresolvable bridge lines so one dead domain never aborts healthy bridges, and writes the
    /// resolved names into the hosts file so zero plaintext DNS ever reaches the network.
    /// </summary>
    public static async Task<int> PrepareAsync(IReadOnlyList<string> bridgeLines, CancellationToken cancellationToken)
    {
        var (_, resolvedCount) = await PrepareFilteredAsync(bridgeLines, cancellationToken).ConfigureAwait(false);
        return resolvedCount;
    }

    public static async Task<(IReadOnlyList<string> UsableLines, int ResolvedHostCount)> PrepareFilteredAsync(
        IReadOnlyList<string> bridgeLines,
        CancellationToken cancellationToken,
        CancellationToken outerCancellationToken = default)
    {
        var names = HostnamesIn(bridgeLines);
        if (names.Count == 0)
        {
            return (bridgeLines, 0);
        }

        var resolvedConcurrent = new System.Collections.Concurrent.ConcurrentDictionary<string, IReadOnlyList<System.Net.IPAddress>>(StringComparer.OrdinalIgnoreCase);
        var maxParallel = Math.Clamp(MaxConcurrentLookups, 1, 16);
        using var concurrency = new SemaphoreSlim(maxParallel, maxParallel);

        try
        {
            var lookupTasks = names.Select(async name =>
            {
                await concurrency.WaitAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    var addresses = await EncryptedDns.ResolveAllFamiliesAsync(name, cancellationToken).ConfigureAwait(false);
                    if (addresses.Count > 0)
                    {
                        resolvedConcurrent[name] = addresses;
                    }
                    else
                    {
                        Log($"Encrypted DNS could not resolve bridge host '{name}'; filtering affected bridge entries without plaintext fallback", isRun: IsLogEnabled);
                    }
                }
                finally
                {
                    concurrency.Release();
                }
            });

            await Task.WhenAll(lookupTasks).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (outerCancellationToken.CanBeCanceled && !outerCancellationToken.IsCancellationRequested)
        {
            // DoH budget expired before all names finished: continue with any already-resolved hosts
            // if they yield usable bridges; otherwise FilterAndWriteResolvedBridgesMulti throws BridgeDnsResolutionException.
            Log("Encrypted DNS stage budget expired during bridge lookup; evaluating partially resolved hosts without plaintext fallback", isRun: IsLogEnabled);
        }

        return FilterAndWriteResolvedBridgesMulti(bridgeLines, resolvedConcurrent);
    }

    /// <summary>
    /// Filters a set of bridge lines against already-resolved hostnames (dropping dead optional
    /// fronts/STUN servers or individual unresolvable lines while guaranteeing no unresolved name
    /// remains) and writes required mappings via <paramref name="hostsWriter"/>.
    /// </summary>
    public static (IReadOnlyList<string> UsableLines, int ResolvedHostCount) FilterAndWriteResolvedBridges(
        IReadOnlyList<string> bridgeLines,
        IReadOnlyDictionary<string, System.Net.IPAddress> resolvedMap,
        Func<IReadOnlyList<(string Name, System.Net.IPAddress Address)>, bool>? hostsWriter = null)
    {
        var multiMap = new Dictionary<string, IReadOnlyList<System.Net.IPAddress>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, value) in resolvedMap)
        {
            multiMap[key] = [value];
        }

        return FilterAndWriteResolvedBridgesMulti(bridgeLines, multiMap, hostsWriter);
    }

    public static (IReadOnlyList<string> UsableLines, int ResolvedHostCount) FilterAndWriteResolvedBridgesMulti(
        IReadOnlyList<string> bridgeLines,
        IReadOnlyDictionary<string, IReadOnlyList<System.Net.IPAddress>> resolvedMap,
        Func<IReadOnlyList<(string Name, System.Net.IPAddress Address)>, bool>? hostsWriter = null)
    {
        var writer = hostsWriter ?? Write;
        var usableLines = new List<string>(bridgeLines.Count);
        var ipOnlyLines = new List<string>();

        foreach (var rawLine in bridgeLines)
        {
            var lineNames = HostnamesIn([rawLine]);
            if (lineNames.Count == 0)
            {
                usableLines.Add(rawLine);
                ipOnlyLines.Add(rawLine);
                continue;
            }

            var sanitized = SanitizeLineForResolvedHosts(rawLine, resolvedMap);
            if (sanitized is null)
            {
                Log($"Dropping bridge line with unresolvable required host: {rawLine}", isRun: IsLogEnabled);
                continue;
            }

            var remainingNames = HostnamesIn([sanitized]);
            if (remainingNames.Any(n => !HasResolvedAddresses(resolvedMap, n)))
            {
                Log($"Dropping bridge line because host(s) remained unresolved: {rawLine}", isRun: IsLogEnabled);
                continue;
            }

            usableLines.Add(sanitized);
            if (remainingNames.Count == 0)
            {
                ipOnlyLines.Add(sanitized);
            }
        }

        if (usableLines.Count == 0)
        {
            throw new BridgeDnsResolutionException("Encrypted DNS could not resolve any usable bridge host in this stage. No plaintext lookup is permitted.");
        }

        var requiredNames = HostnamesIn(usableLines);
        if (requiredNames.Count == 0)
        {
            return (usableLines, 0);
        }

        var entries = new List<(string Name, System.Net.IPAddress Address)>(requiredNames.Count * 2);
        var mappedHostCount = 0;
        foreach (var name in requiredNames)
        {
            if (!resolvedMap.TryGetValue(name, out var addresses) || addresses.Count == 0)
            {
                continue;
            }

            mappedHostCount++;
            foreach (var addr in addresses)
            {
                entries.Add((name, addr));
            }
        }

        if (!writer(entries))
        {
            if (ipOnlyLines.Count > 0)
            {
                Log($"The system hosts file is locked; continuing with {ipOnlyLines.Count} IP-addressed bridge line(s) that require no hostname lookup", isRun: IsLogEnabled);
                return (ipOnlyLines, 0);
            }

            throw new HostsFileLockedException("Bridge hosts could not be prepared locally because the system hosts file is locked; starting a hostname-based transport would expose its DNS queries.");
        }

        Log(
            $"Resolved {mappedHostCount} bridge name(s) ({entries.Count} address record(s)) over encrypted DNS ({usableLines.Count}/{bridgeLines.Count} bridge line(s) usable): " +
            string.Join(", ", entries.Select(e => $"{e.Name} -> {e.Address}")), isRun: IsLogEnabled);

        return (usableLines, mappedHostCount);
    }

    private static bool HasResolvedAddresses(
        IReadOnlyDictionary<string, IReadOnlyList<System.Net.IPAddress>> resolvedMap,
        string hostname) =>
        resolvedMap.TryGetValue(hostname, out var list) && list is { Count: > 0 };

    private static string? SanitizeLineForResolvedHosts(
        string line,
        IReadOnlyDictionary<string, IReadOnlyList<System.Net.IPAddress>> resolvedMap)
    {
        bool IsUsableHost(string? candidate)
        {
            var trimmed = candidate?.Trim();
            if (string.IsNullOrEmpty(trimmed) || trimmed.Contains('/'))
            {
                return false;
            }

            if (System.Net.IPAddress.TryParse(trimmed.Trim('[', ']'), out _))
            {
                return true;
            }

            // Never treat single-label hostnames as safe to pass unmapped: Windows would query
            // corporate DNS / LLMNR / NetBIOS in plaintext. Every non-IP hostname must be resolved.
            return HasResolvedAddresses(resolvedMap, trimmed);
        }

        var workingLine = Config.BridgeProvider.StripBridgeDirective(line);

        // Tor's Bridge directive requires a numeric IP literal in the positional [transport] <addr>:<port>
        // slot. Rewrite any resolved hostname in that positional slot directly to its resolved IP literal.
        if (TryExtractPositionalBridgeEndpoint(workingLine, out var positionalHost, out var positionalPort, out var tokenIndex, out var tokens) &&
            !System.Net.IPAddress.TryParse(positionalHost, out _))
        {
            if (!resolvedMap.TryGetValue(positionalHost, out var resolvedList) || resolvedList.Count == 0)
            {
                return null;
            }

            var chosenIp = resolvedList[0];
            tokens[tokenIndex] = chosenIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                ? $"[{chosenIp}]:{positionalPort}"
                : $"{chosenIp}:{positionalPort}";
            workingLine = string.Join(' ', tokens);
        }

        var failed = false;
        var current = FrontArgument().Replace(workingLine, match =>
        {
            var key = match.Value[..match.Value.IndexOf('=')];
            var kept = match.Groups[1].Value
                .Split(',', StringSplitOptions.RemoveEmptyEntries)
                .Where(IsUsableHost)
                .ToArray();
            if (kept.Length == 0)
            {
                failed = true;
                return match.Value;
            }

            return $"{key}={string.Join(',', kept)}";
        });

        if (failed)
        {
            return null;
        }

        current = TargetsArgument().Replace(current, match =>
        {
            var keptTargets = new List<string>();
            foreach (var target in match.Groups[1].Value.Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                var pipe = target.IndexOf('|');
                if (pipe < 0)
                {
                    continue;
                }

                var urlPart = target[..pipe];
                var urlHost = HostOf(urlPart);
                if (urlHost is not null && !IsUsableHost(urlHost))
                {
                    continue;
                }

                var keptFronts = target[(pipe + 1)..]
                    .Split('+', StringSplitOptions.RemoveEmptyEntries)
                    .Where(IsUsableHost)
                    .ToArray();
                if (keptFronts.Length == 0)
                {
                    continue;
                }

                keptTargets.Add($"{urlPart}|{string.Join('+', keptFronts)}");
            }

            if (keptTargets.Count == 0)
            {
                failed = true;
                return match.Value;
            }

            return $"targets={string.Join(',', keptTargets)}";
        });

        if (failed)
        {
            return null;
        }

        foreach (Match urlMatch in UrlArgument().Matches(current))
        {
            var host = HostOf(urlMatch.Groups[1].Value);
            if (host is not null && !IsUsableHost(host))
            {
                return null;
            }
        }

        current = IceArgument().Replace(current, match =>
        {
            var keptServers = new List<string>();
            foreach (var server in match.Groups[1].Value.Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                if (TryExtractIceHost(server, out var iceHost) && !IsUsableHost(iceHost))
                {
                    continue;
                }

                keptServers.Add(server);
            }

            if (keptServers.Count == 0)
            {
                failed = true;
                return match.Value;
            }

            return $"ice={string.Join(',', keptServers)}";
        });

        return failed ? null : current;
    }

    /// <summary>Takes the block back out. Safe to call when there is none.</summary>
    public static void Clear()
    {
        lock (HostsGate)
        {
            try
            {
                if (!File.Exists(HostsFile))
                {
                    return;
                }

                var removedAny = ExecuteResiliently(() =>
                {
                    var kept = LinesWithoutBlock(File.ReadAllLines(HostsFile), out var removed);
                    if (!removed)
                    {
                        return false;
                    }

                    AtomicFile.ClearReadOnlyIfPresent(HostsFile);
                    File.WriteAllLines(HostsFile, kept, new UTF8Encoding(false));
                    return true;
                }, AtomicFile.IsSharingOrAccessCollision);

                if (removedAny)
                {
                    Log("Removed the bridge name entries from the hosts file", isRun: IsLogEnabled);
                }
            }
            catch (Exception ex)
            {
                Log("Could not clean the hosts file", ex, isRun: IsLogEnabled);
            }
        }
    }

    private static bool Write(IReadOnlyList<(string Name, System.Net.IPAddress Address)> entries)
    {
        lock (HostsGate)
        {
            try
            {
                return ExecuteResiliently(() =>
                {
                    var existing = File.Exists(HostsFile)
                        ? LinesWithoutBlock(File.ReadAllLines(HostsFile), out _)
                        : [];

                    var lines = new List<string>(existing);

                    // A file that does not end with a blank line would otherwise join the marker onto
                    // somebody else's entry.
                    if (lines.Count > 0 && !string.IsNullOrWhiteSpace(lines[^1]))
                    {
                        lines.Add(string.Empty);
                    }

                    lines.Add(BlockStart);

                    foreach (var (name, address) in entries)
                    {
                        lines.Add($"{address} {name}");
                    }

                    lines.Add(BlockEnd);

                    AtomicFile.ClearReadOnlyIfPresent(HostsFile);
                    File.WriteAllLines(HostsFile, lines, new UTF8Encoding(false));
                    return true;
                }, AtomicFile.IsSharingOrAccessCollision);
            }
            catch (Exception ex)
            {
                Log("Could not write the bridge names to the hosts file", ex, isRun: IsLogEnabled);
                return false;
            }
        }
    }

    private static bool IsManagedBlockStart(string line)
    {
        var trimmed = line.TrimStart();
        return trimmed.StartsWith(BlockStart, StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith(LegacyBlockStartPrefix, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsManagedBlockEnd(string line)
    {
        var trimmed = line.TrimStart();
        return trimmed.StartsWith(BlockEnd, StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith(LegacyBlockEndPrefix, StringComparison.OrdinalIgnoreCase);
    }

    private static List<string> LinesWithoutBlock(IReadOnlyList<string> lines, out bool removed)
    {
        var kept = new List<string>(lines.Count);
        var inside = false;
        var hasClosingMarker = false;
        removed = false;

        for (var i = 0; i < lines.Count; i++)
        {
            var line = lines[i];
            if (!inside && IsManagedBlockStart(line))
            {
                inside = true;
                removed = true;
                hasClosingMarker = false;
                for (var j = i + 1; j < lines.Count; j++)
                {
                    if (IsManagedBlockEnd(lines[j]))
                    {
                        hasClosingMarker = true;
                        break;
                    }
                }

                continue;
            }

            if (inside)
            {
                if (IsManagedBlockEnd(line))
                {
                    inside = false;
                    continue;
                }

                if (!hasClosingMarker)
                {
                    // If a manual edit deleted BlockEnd, stop stripping as soon as a blank line,
                    // another comment, or a non-"<ip> <host>" line appears so user entries survive.
                    var trimmed = line.Trim();
                    var parts = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length != 2 || !System.Net.IPAddress.TryParse(parts[0], out _))
                    {
                        inside = false;
                        kept.Add(line);
                    }
                }

                continue;
            }

            kept.Add(line);
        }

        // Drop the blank line the block was separated by, so repeated runs do not grow the file.
        while (kept.Count > 0 && string.IsNullOrWhiteSpace(kept[^1]))
        {
            kept.RemoveAt(kept.Count - 1);
        }

        return kept;
    }

    private static bool TryExtractIceHost(string rawServer, out string host)
    {
        host = string.Empty;
        var candidate = rawServer.Trim();
        if (candidate.Length == 0)
        {
            return false;
        }

        foreach (var prefix in new[] { "stun:", "stuns:", "turn:", "turns:" })
        {
            if (candidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                candidate = candidate[prefix.Length..];
                break;
            }
        }

        var query = candidate.IndexOf('?');
        if (query >= 0)
        {
            candidate = candidate[..query];
        }

        if (NetworkProbe.TrySplitHostPort(candidate, out host, out _))
        {
            return true;
        }

        if (candidate.StartsWith('['))
        {
            var close = candidate.IndexOf(']');
            if (close > 1)
            {
                host = candidate[1..close];
                return true;
            }

            return false;
        }

        host = candidate;
        return host.Length > 0;
    }

    private static bool TryExtractPositionalBridgeEndpoint(
        string rawLine,
        out string host,
        out int port,
        out int endpointTokenIndex,
        out string[] tokens)
    {
        host = string.Empty;
        port = 0;
        endpointTokenIndex = -1;
        var clean = Config.BridgeProvider.StripBridgeDirective(rawLine);
        if (clean.Length == 0 || clean.StartsWith('#'))
        {
            tokens = [];
            return false;
        }

        tokens = clean.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length == 0)
        {
            return false;
        }

        if (NetworkProbe.TrySplitHostPort(tokens[0], out host, out port))
        {
            endpointTokenIndex = 0;
            return true;
        }

        if (tokens.Length >= 2 &&
            !tokens[0].Contains('=') &&
            NetworkProbe.TrySplitHostPort(tokens[1], out host, out port))
        {
            endpointTokenIndex = 1;
            return true;
        }

        return false;
    }

    private static void Add(HashSet<string> names, string? candidate)
    {
        var name = candidate?.Trim().Trim('[', ']');

        if (string.IsNullOrEmpty(name) ||
            name.Contains('/') ||
            System.Net.IPAddress.TryParse(name, out _) ||
            name.All(char.IsAsciiDigit))
        {
            return;
        }

        names.Add(name);
    }

    private static string? HostOf(string url)
    {
        if (Uri.TryCreate(url, UriKind.Absolute, out var parsed))
        {
            return parsed.Host;
        }

        return null;
    }

    [GeneratedRegex(@"\bfronts?=([^\s]+)", RegexOptions.IgnoreCase)]
    private static partial Regex FrontArgument();

    [GeneratedRegex(@"\btargets=([^\s]+)", RegexOptions.IgnoreCase)]
    private static partial Regex TargetsArgument();

    [GeneratedRegex(@"\b(?:url|ampcache|sqsqueue)=([^\s]+)", RegexOptions.IgnoreCase)]
    private static partial Regex UrlArgument();

    [GeneratedRegex(@"\bice=([^\s]+)", RegexOptions.IgnoreCase)]
    private static partial Regex IceArgument();
}
