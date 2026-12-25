using TorVpnForWindows.Config;

namespace TorVpnForWindows.Core;

/// <summary>
/// Enforces user internet program lists (blacklist or whitelist) in a dedicated dynamic
/// <see cref="WfpSession"/> independent of the Tor kill switch, while always permitting loopback,
/// DHCP lease renewal, core tunnel infrastructure, and Windows DNS/DoH resolution in whitelist mode.
/// </summary>
public sealed class InternetFirewall : IDisposable
{
    const bool IsLogEnabled = true;
    const byte WeightBlock = 1;
    const byte WeightPermit = 15;

    readonly Lock Gate = new();
    readonly HashSet<string> PermittedInSession = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Runtime-discovered infrastructure paths retained across list rebuilds.</summary>
    readonly HashSet<string> DiscoveredInfrastructure = new(StringComparer.OrdinalIgnoreCase);

    WfpSession? Session;
    ProgramLists? Lists;
    Binaries? ActiveBinaries;
    string? AppliedConfiguration;
    bool Disposed;

    /// <summary>
    /// Installs or replaces the active WFP internet-list rules atomically, opening the replacement
    /// session before disposing the previous one so policy transitions leave no unprotected gap.
    /// </summary>
    /// <param name="lists">User internet whitelist/blacklist settings.</param>
    /// <param name="binaries">Resolved helper executables that must always remain permitted.</param>
    public void Apply(ProgramLists lists, Binaries binaries)
    {
        lock (Gate)
        {
            if (Disposed)
            {
                return;
            }

            Lists = lists;
            ActiveBinaries = binaries;
            ApplyCore();
        }
    }

    /// <summary>
    /// Records a runtime-discovered helper executable and adds live WFP permits immediately when
    /// an internet whitelist session is active.
    /// </summary>
    /// <param name="executablePath">Discovered executable path to permit.</param>
    public void PermitProgram(string executablePath)
    {
        lock (Gate)
        {
            if (Disposed || string.IsNullOrWhiteSpace(executablePath))
            {
                return;
            }

            IReadOnlyList<string> spellings = ProgramListRules.SpellingsOf([executablePath]);
            foreach (string spelling in spellings)
            {
                DiscoveredInfrastructure.Add(spelling);
            }

            if (Session is not null && Lists?.Mode == ProgramListMode.Whitelist)
            {
                foreach (string spelling in spellings)
                {
                    if (!File.Exists(spelling) || !PermittedInSession.Add(spelling))
                    {
                        continue;
                    }

                    try
                    {
                        if (!Session.TryPermitExecutable(spelling, WeightPermit, "tunnel process"))
                        {
                            PermittedInSession.Remove(spelling);
                        }
                    }
                    catch (Exception exception)
                    {
                        PermittedInSession.Remove(spelling);
                        Log($"Internet firewall: permitting {spelling} failed", exception, isRun: IsLogEnabled);
                    }
                }
            }
        }
    }

    /// <summary>Closes the dynamic WFP session and removes all internet-list firewall filters.</summary>
    public void Dispose()
    {
        lock (Gate)
        {
            if (Disposed)
            {
                return;
            }

            Disposed = true;
            WfpSession? session = Session;
            Session = null;

            if (session is not null)
            {
                session.Dispose();
                Log("Internet lists removed", isRun: IsLogEnabled);
            }
        }

        GC.SuppressFinalize(this);
    }

    /// <summary>Ensures the dynamic WFP session is closed if <see cref="Dispose"/> was not invoked.</summary>
    ~InternetFirewall() => Dispose();

    void ApplyCore()
    {
        ProgramLists? lists = Lists;
        Binaries? binaries = ActiveBinaries;
        if (lists is null || binaries is null)
        {
            return;
        }

        var policy = new NetworkPolicy(new SettingsValues { InternetLists = lists }, binaries);
        IReadOnlyList<string> entries = policy.InternetPaths;
        string[] allInfrastructure = policy.InfrastructurePaths
            .Concat(DiscoveredInfrastructure)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        string configuration = $"{lists.Mode}#" +
            string.Join("|", entries.Concat(allInfrastructure)
                .Select(static entry => $"{entry.ToUpperInvariant()}:{File.Exists(entry)}")
                .Order(StringComparer.Ordinal)) + "#" +
            string.Join("|", EncryptedDns.ResolverAddresses
                .Select(static resolver => resolver.ToUpperInvariant())
                .Order(StringComparer.Ordinal));

        if (configuration == AppliedConfiguration)
        {
            return;
        }

        WfpSession? nextSession = null;
        var sessionPermitted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            if (lists.Mode != ProgramListMode.Off)
            {
                nextSession = WfpSession.Open(
                    AppConstants.DisplayName,
                    "Internet list filters, removed when the process exits.",
                    "Internet lists");

                if (lists.Mode == ProgramListMode.Blacklist)
                {
                    BuildBlacklist(nextSession, entries);
                }
                else
                {
                    BuildWhitelist(nextSession, entries, binaries, sessionPermitted);
                }
            }

            WfpSession? previousSession = Session;
            Session = nextSession;
            nextSession = null;
            previousSession?.Dispose();

            PermittedInSession.Clear();
            foreach (string permittedPath in sessionPermitted)
            {
                PermittedInSession.Add(permittedPath);
            }

            AppliedConfiguration = configuration;
            Log(ProgramListRules.Describe("Internet lists in force", lists), isRun: IsLogEnabled);
        }
        catch (Exception exception)
        {
            Log("Applying the internet lists failed; the previous rules stay in force", exception, isRun: IsLogEnabled);
            throw;
        }
        finally
        {
            nextSession?.Dispose();
        }
    }

    static void BuildBlacklist(WfpSession session, IReadOnlyList<string> entries)
    {
        foreach (string entry in entries)
        {
            if (!File.Exists(entry))
            {
                continue;
            }

            if (!session.TryBlockExecutable(entry, WeightBlock, "block"))
            {
                Log($"Internet firewall: skipping blacklist entry '{entry}' because WFP could not build an AppId for it", isRun: IsLogEnabled);
            }
        }

        session.PermitLoopback(WeightPermit);
    }

    void BuildWhitelist(
        WfpSession session,
        IReadOnlyList<string> entries,
        Binaries binaries,
        HashSet<string> sessionPermitted)
    {
        session.BlockAllOutbound(WeightBlock);
        session.PermitLoopback(WeightPermit);
        session.PermitAddressLease(WeightPermit);
        session.PermitWindowsResolver(WeightPermit, EncryptedDns.ResolverAddresses);

        IEnumerable<string> alwaysPermitted = binaries.InfrastructurePaths
            .Concat(DiscoveredInfrastructure)
            .Concat(new[] { Environment.ProcessPath }.OfType<string>());

        foreach (string path in ProgramListRules.SpellingsOf(alwaysPermitted))
        {
            if (sessionPermitted.Add(path) && !session.TryPermitExecutable(path, WeightPermit, "tunnel process"))
            {
                sessionPermitted.Remove(path);
            }
        }

        foreach (string entry in entries)
        {
            if (!sessionPermitted.Contains(entry) && session.TryPermitExecutable(entry, WeightPermit, "white list"))
            {
                sessionPermitted.Add(entry);
            }
        }
    }
}
