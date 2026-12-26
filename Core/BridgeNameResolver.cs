namespace TorVpnForWindows.Core;

/// <summary>
/// Thrown when a stage cannot run without writing to the system hosts file (for example when a
/// host-intrusion-prevention lock blocks <c>drivers\etc\hosts</c>), allowing the supervisor to
/// advance immediately to an IP-addressed transport instead of retrying until the step budget expires.
/// </summary>
/// <param name="message">Diagnostic explanation of the hosts-file lock.</param>
public sealed class HostsFileLockedException(string message) : IOException(message);

/// <summary>
/// Thrown when encrypted DNS could not resolve any usable bridge hostname in the current stage,
/// distinguishing bridge-host unreachability from local <c>tor.exe</c> process startup errors.
/// </summary>
/// <param name="message">Diagnostic explanation of the bridge DNS failure.</param>
public sealed class BridgeDnsResolutionException(string message) : IOException(message);

/// <summary>
/// Resolves bridge hostnames over <see cref="EncryptedDns"/> before Tor starts, filters or rewrites
/// bridge lines through <see cref="TorBridgeLine"/> so zero unresolved names remain, and stages
/// temporary mappings in Windows' <c>drivers\etc\hosts</c> under a neutral managed marker block.
/// </summary>
[ShowInUISection(AdvancedSection.TorAndBridges, Order = 13)]
public static class BridgeNameResolver
{
    const bool IsLogEnabled = true;

    // Neutral markers containing zero "Tor" tokens while still cleaning legacy <= v2.1.2 markers.
    const string BlockStart = "# Managed routing cache - begin (removed automatically)";
    const string BlockEnd = "# Managed routing cache - end";
    const string LegacyBlockStartPrefix = "# Tor VPN for Windows - begin";
    const string LegacyBlockEndPrefix = "# Tor VPN for Windows - end";

    /// <summary>Maximum number of concurrent encrypted DNS lookups performed during bridge preparation.</summary>
    [ShowInUI(Min = 1, Max = 16, Order = 1)]
    public static int MaxConcurrentLookups = 4;

    static readonly Lock HostsGate = new();
    static readonly string HostsFile = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.System),
        "drivers",
        "etc",
        "hosts");

    /// <summary>
    /// Collects every distinct non-IP domain name referenced by <paramref name="bridgeLines"/> using
    /// <see cref="TorBridgeLine.ExtractHostnames"/>.
    /// </summary>
    /// <param name="bridgeLines">Bridge lines to inspect.</param>
    /// <returns>Deduplicated hostnames requiring encrypted DNS resolution.</returns>
    public static IReadOnlyList<string> HostnamesIn(IReadOnlyList<string> bridgeLines)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string line in bridgeLines)
        {
            if (TorBridgeLine.TryParse(line, out TorBridgeLine? parsed) && parsed is not null)
            {
                foreach (string hostname in parsed.ExtractHostnames())
                {
                    names.Add(hostname);
                }
            }
            else
            {
                TorBridgeLine.CollectFallbackHostnamesFromRawLine(line, names);
            }
        }

        return [.. names];
    }

    /// <summary>
    /// Resolves bridge hostnames over HTTPS, strips dead optional fronts/STUN servers or unresolvable
    /// lines without plaintext fallback, and writes required mappings into <see cref="HostsFile"/>.
    /// </summary>
    /// <param name="bridgeLines">Candidate bridge lines for the active stage.</param>
    /// <param name="cancellationToken">Lookup budget/cancellation token.</param>
    /// <param name="outerCancellationToken">Optional outer session cancellation token.</param>
    /// <returns>Sanitized usable bridge lines and count of hostnames written to the hosts file.</returns>
    public static async Task<(IReadOnlyList<string> UsableLines, int ResolvedHostCount)> PrepareFilteredAsync(
        IReadOnlyList<string> bridgeLines,
        CancellationToken cancellationToken,
        CancellationToken outerCancellationToken = default)
    {
        Stopwatch stopwatch = Stopwatch.StartNew();
        try
        {
            IReadOnlyList<string> names = HostnamesIn(bridgeLines);
            if (names.Count == 0)
            {
                return (bridgeLines, 0);
            }

            var resolvedConcurrent = new ConcurrentDictionary<string, IReadOnlyList<IPAddress>>(StringComparer.OrdinalIgnoreCase);
            int maxParallel = Math.Clamp(MaxConcurrentLookups, 1, 16);
            using var concurrency = new SemaphoreSlim(maxParallel, maxParallel);

            try
            {
                IEnumerable<Task> lookupTasks = names.Select(async name =>
                {
                    await concurrency.WaitAsync(cancellationToken).ConfigureAwait(false);
                    try
                    {
                        IReadOnlyList<IPAddress> addresses = await EncryptedDns
                            .ResolveAllFamiliesAsync(name, cancellationToken)
                            .ConfigureAwait(false);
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
                Log("Encrypted DNS stage budget expired during bridge lookup; evaluating partially resolved hosts without plaintext fallback", isRun: IsLogEnabled);
            }

            return FilterAndWriteResolvedBridgesMulti(bridgeLines, resolvedConcurrent);
        }
        finally
        {
            stopwatch.Stop();
            Log(
                $"BridgeNameResolver.PrepareFilteredAsync finished; lines={bridgeLines.Count}; elapsedMs={stopwatch.Elapsed.TotalMilliseconds:F1}",
                isRun: IsLogEnabled);
        }
    }

    /// <summary>
    /// Filters <paramref name="bridgeLines"/> against single-address <paramref name="resolvedMap"/>
    /// entries and writes required mappings through <paramref name="hostsWriter"/>.
    /// </summary>
    /// <param name="bridgeLines">Candidate bridge lines.</param>
    /// <param name="resolvedMap">Single-IP lookup map keyed by hostname.</param>
    /// <param name="hostsWriter">Optional writer callback replacing the system hosts file during testing.</param>
    /// <returns>Usable bridge lines and distinct mapped hostname count.</returns>
    public static (IReadOnlyList<string> UsableLines, int ResolvedHostCount) FilterAndWriteResolvedBridges(
        IReadOnlyList<string> bridgeLines,
        IReadOnlyDictionary<string, IPAddress> resolvedMap,
        Func<IReadOnlyList<(string Name, IPAddress Address)>, bool>? hostsWriter = null)
    {
        var multiMap = new Dictionary<string, IReadOnlyList<IPAddress>>(StringComparer.OrdinalIgnoreCase);
        foreach ((string key, IPAddress value) in resolvedMap)
        {
            multiMap[key] = [value];
        }

        return FilterAndWriteResolvedBridgesMulti(bridgeLines, multiMap, hostsWriter);
    }

    /// <inheritdoc cref="FilterAndWriteResolvedBridges"/>
    public static (IReadOnlyList<string> UsableLines, int ResolvedHostCount) FilterAndWriteResolvedBridgesMulti(
        IReadOnlyList<string> bridgeLines,
        IReadOnlyDictionary<string, IReadOnlyList<IPAddress>> resolvedMap,
        Func<IReadOnlyList<(string Name, IPAddress Address)>, bool>? hostsWriter = null)
    {
        Func<IReadOnlyList<(string Name, IPAddress Address)>, bool> writer = hostsWriter ?? Write;
        List<string> usableLines = new(bridgeLines.Count);
        List<string> ipOnlyLines = [];

        IReadOnlyList<IPAddress>? ResolveFromMap(string hostname) =>
            resolvedMap.TryGetValue(hostname, out IReadOnlyList<IPAddress>? list) && list is { Count: > 0 }
                ? list
                : null;

        foreach (string rawLine in bridgeLines)
        {
            IReadOnlyList<string> lineNames = HostnamesIn([rawLine]);
            if (lineNames.Count == 0)
            {
                usableLines.Add(rawLine);
                ipOnlyLines.Add(rawLine);
                continue;
            }

            if (!TorBridgeLine.TryParse(rawLine, out TorBridgeLine? parsedLine) || parsedLine is null)
            {
                Log($"Dropping bridge line with unresolvable required host: {rawLine}", isRun: IsLogEnabled);
                continue;
            }

            TorBridgeLine? sanitizedLine = parsedLine.ResolveAndFilterHosts(ResolveFromMap);
            if (sanitizedLine is null)
            {
                Log($"Dropping bridge line with unresolvable required host: {rawLine}", isRun: IsLogEnabled);
                continue;
            }

            string formattedLine = sanitizedLine.Format();
            IReadOnlyList<string> remainingNames = sanitizedLine.ExtractHostnames();
            if (remainingNames.Any(name => ResolveFromMap(name) is null))
            {
                Log($"Dropping bridge line because host(s) remained unresolved: {rawLine}", isRun: IsLogEnabled);
                continue;
            }

            usableLines.Add(formattedLine);
            if (remainingNames.Count == 0)
            {
                ipOnlyLines.Add(formattedLine);
            }
        }

        if (usableLines.Count == 0)
        {
            throw new BridgeDnsResolutionException(
                "Encrypted DNS could not resolve any usable bridge host in this stage. No plaintext lookup is permitted.");
        }

        IReadOnlyList<string> requiredNames = HostnamesIn(usableLines);
        if (requiredNames.Count == 0)
        {
            return (usableLines, 0);
        }

        List<(string Name, IPAddress Address)> entries = new(requiredNames.Count * 2);
        int mappedHostCount = 0;
        foreach (string name in requiredNames)
        {
            if (ResolveFromMap(name) is not { } addresses)
            {
                continue;
            }

            mappedHostCount++;
            foreach (IPAddress address in addresses)
            {
                entries.Add((name, address));
            }
        }

        if (!writer(entries))
        {
            if (ipOnlyLines.Count > 0)
            {
                Log($"The system hosts file is locked; continuing with {ipOnlyLines.Count} IP-addressed bridge line(s) that require no hostname lookup", isRun: IsLogEnabled);
                return (ipOnlyLines, 0);
            }

            throw new HostsFileLockedException(
                "Bridge hosts could not be prepared locally because the system hosts file is locked; starting a hostname-based transport would expose its DNS queries.");
        }

        Log(
            $"Resolved {mappedHostCount} bridge name(s) ({entries.Count} address record(s)) over encrypted DNS ({usableLines.Count}/{bridgeLines.Count} bridge line(s) usable): " +
            string.Join(", ", entries.Select(static entry => $"{entry.Name} -> {entry.Address}")),
            isRun: IsLogEnabled);

        return (usableLines, mappedHostCount);
    }

    /// <summary>Removes the managed hosts block (and any legacy v2.1.2 marker block) if present.</summary>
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

                bool removedAny = ExecuteResiliently(static () =>
                {
                    List<string> kept = LinesWithoutBlock(File.ReadAllLines(HostsFile), out bool removed);
                    if (!removed)
                    {
                        return false;
                    }

                    WriteHostsLines(kept);
                    return true;
                }, AtomicFile.IsSharingOrAccessCollision);

                if (removedAny)
                {
                    Log("Removed the bridge name entries from the hosts file", isRun: IsLogEnabled);
                }
            }
            catch (Exception exception)
            {
                Log("Could not clean the hosts file", exception, isRun: IsLogEnabled);
            }
        }
    }

    /// <summary>Replaces any existing managed block in <see cref="HostsFile"/> with <paramref name="entries"/>.</summary>
    /// <param name="entries">Resolved hostname-to-IP pairs to write.</param>
    /// <returns><c>true</c> when the hosts file was updated; otherwise <c>false</c>.</returns>
    static bool Write(IReadOnlyList<(string Name, IPAddress Address)> entries)
    {
        lock (HostsGate)
        {
            try
            {
                return ExecuteResiliently(() =>
                {
                    List<string> existing = File.Exists(HostsFile)
                        ? LinesWithoutBlock(File.ReadAllLines(HostsFile), out _)
                        : [];

                    List<string> lines = [.. existing];
                    if (lines.Count > 0 && !string.IsNullOrWhiteSpace(lines[^1]))
                    {
                        lines.Add(string.Empty);
                    }

                    lines.Add(BlockStart);
                    foreach ((string name, IPAddress address) in entries)
                    {
                        lines.Add($"{address} {name}");
                    }

                    lines.Add(BlockEnd);
                    WriteHostsLines(lines);
                    return true;
                }, AtomicFile.IsSharingOrAccessCollision);
            }
            catch (Exception exception)
            {
                Log("Could not write the bridge names to the hosts file", exception, isRun: IsLogEnabled);
                return false;
            }
        }
    }

    /// <summary>Writes <paramref name="lines"/> to <see cref="HostsFile"/> atomically, falling back to in-place write only if endpoint protection blocks rename-replace.</summary>
    /// <param name="lines">Complete hosts file lines to persist.</param>
    static void WriteHostsLines(IReadOnlyList<string> lines)
    {
        string content = lines.Count == 0
            ? string.Empty
            : string.Join(Environment.NewLine, lines) + Environment.NewLine;

        try
        {
            AtomicFile.WriteAllText(HostsFile, content);
        }
        catch (Exception exception) when (AtomicFile.IsSharingOrAccessCollision(exception))
        {
            AtomicFile.ClearReadOnlyIfPresent(HostsFile);
            File.WriteAllLines(HostsFile, lines, new UTF8Encoding(false));
        }
    }

    /// <summary>Checks whether <paramref name="line"/> marks the start of a current or legacy managed hosts block.</summary>
    /// <param name="line">Single hosts file line.</param>
    /// <returns><c>true</c> when <paramref name="line"/> matches a managed opening marker.</returns>
    static bool IsManagedBlockStart(string line)
    {
        string trimmed = line.TrimStart();
        return trimmed.StartsWith(BlockStart, StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith(LegacyBlockStartPrefix, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Checks whether <paramref name="line"/> marks the end of a current or legacy managed hosts block.</summary>
    /// <param name="line">Single hosts file line.</param>
    /// <returns><c>true</c> when <paramref name="line"/> matches the managed closing marker.</returns>
    static bool IsManagedBlockEnd(string line)
    {
        string trimmed = line.TrimStart();
        return trimmed.StartsWith(BlockEnd, StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith(LegacyBlockEndPrefix, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Strips all current and legacy managed routing blocks from <paramref name="lines"/> while preserving user hosts entries.</summary>
    /// <param name="lines">Original lines read from the hosts file.</param>
    /// <param name="removed">Set to <c>true</c> when at least one managed block was stripped.</param>
    /// <returns>Remaining user hosts lines with trailing blank lines trimmed.</returns>
    static List<string> LinesWithoutBlock(IReadOnlyList<string> lines, out bool removed)
    {
        List<string> kept = new(lines.Count);
        bool insideBlock = false;
        bool hasClosingMarker = false;
        removed = false;

        for (int index = 0; index < lines.Count; index++)
        {
            string line = lines[index];
            if (!insideBlock && IsManagedBlockStart(line))
            {
                insideBlock = true;
                removed = true;
                hasClosingMarker = false;
                for (int lookahead = index + 1; lookahead < lines.Count; lookahead++)
                {
                    if (IsManagedBlockEnd(lines[lookahead]))
                    {
                        hasClosingMarker = true;
                        break;
                    }

                    if (IsManagedBlockStart(lines[lookahead]))
                    {
                        break;
                    }
                }

                continue;
            }

            if (insideBlock)
            {
                if (IsManagedBlockEnd(line))
                {
                    insideBlock = false;
                    continue;
                }

                if (!hasClosingMarker)
                {
                    string trimmed = line.Trim();
                    string[] parts = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out _))
                    {
                        insideBlock = false;
                        kept.Add(line);
                    }
                }

                continue;
            }

            kept.Add(line);
        }

        while (kept.Count > 0 && string.IsNullOrWhiteSpace(kept[^1]))
        {
            kept.RemoveAt(kept.Count - 1);
        }

        return kept;
    }
}
