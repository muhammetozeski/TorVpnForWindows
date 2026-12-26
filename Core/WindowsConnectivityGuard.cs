using Microsoft.Win32;

namespace TorVpnForWindows.Core;

/// <summary>
/// Temporarily suppresses Windows NCSI active probing, <c>WcmSvc</c> Wi-Fi soft-disconnect, and
/// WLAN limited-connectivity miniport resets while the kill switch or TUN adapter is active,
/// persisting an exact pre-change registry snapshot so values are always restored cleanly.
/// </summary>
public sealed class WindowsConnectivityGuard : IDisposable
{
    const bool IsLogEnabled = true;
    const string Base64ValuePrefix = "base64:";

    static readonly RegistryRule[] Rules =
    [
        // Watched live by ncsi.dll and wcmsvc.dll: suppresses active HTTP/DNS probes blocked by the kill switch.
        new(@"SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet", "EnableActiveProbing", 0),
        new(@"SOFTWARE\Policies\Microsoft\Windows\NetworkConnectivityStatusIndicator", "NoActiveProbe", 1),

        // Watched live by wcmsvc.dll: prevents soft TemporaryDisconnect of Wi-Fi when Wintun comes up.
        new(@"SOFTWARE\Policies\Microsoft\Windows\WcmSvc\Local", "fMinimizeConnections", 0),
        new(@"SOFTWARE\Policies\Microsoft\Windows\WcmSvc\Local", "fSoftDisconnectConnections", 0),
        new(@"SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy", "fMinimizeConnections", 0),

        // Read by wlansvc.dll: suppresses miniport disable/enable and disconnect on limited connectivity.
        new(@"SOFTWARE\Microsoft\Wlansvc", "NoDisableEnableForLimitDetection", 1),
        new(@"SOFTWARE\Microsoft\Wlansvc", "NoDisconnectForLimitDetection", 1),
        new(@"SOFTWARE\Microsoft\Wlansvc", "NoWdiRoamForLimitDetection", 1),
        new(@"SOFTWARE\Microsoft\Wlansvc", "DisableDisconnectOnCapabilityNotAchieved", 1)
    ];

    static readonly JsonSerializerOptions SerializerOptions = new() { WriteIndented = true };

    readonly RegistryKey RootKey;
    readonly bool OwnsRootKey;
    readonly string StateFilePath;
    readonly Lock Gate = new();

    GuardState? ActiveState;
    bool Disposed;

    /// <summary>Initializes a guard targeting 64-bit <c>HKLM</c> and <see cref="AppPaths.ConnectivityGuardFile"/>.</summary>
    public WindowsConnectivityGuard()
        : this(
            RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64),
            ownsRootKey: true,
            AppPaths.ConnectivityGuardFile)
    {
    }

    /// <summary>Initializes a guard against a caller-supplied registry root and state snapshot file path.</summary>
    /// <param name="rootKey">Registry hive or test subkey acting as root.</param>
    /// <param name="ownsRootKey">Whether <see cref="Dispose"/> closes <paramref name="rootKey"/>.</param>
    /// <param name="stateFilePath">File path storing the persisted baseline registry snapshot.</param>
    public WindowsConnectivityGuard(RegistryKey rootKey, bool ownsRootKey, string stateFilePath)
    {
        RootKey = rootKey;
        OwnsRootKey = ownsRootKey;
        StateFilePath = stateFilePath;
    }

    /// <summary>Whether the connectivity protection registry rules are currently engaged.</summary>
    public bool IsEngaged
    {
        get
        {
            lock (Gate)
            {
                return ActiveState is not null;
            }
        }
    }

    /// <summary>Restores any leftover registry snapshot written to <see cref="AppPaths.ConnectivityGuardFile"/> by an unclean exit.</summary>
    public static void RestoreLeftovers()
    {
        using RegistryKey rootKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        RestoreLeftovers(rootKey, AppPaths.ConnectivityGuardFile);
    }

    /// <summary>Restores any leftover registry snapshot under <paramref name="rootKey"/> from <paramref name="stateFilePath"/>.</summary>
    /// <param name="rootKey">Target registry root key.</param>
    /// <param name="stateFilePath">Snapshot file path to read and remove.</param>
    /// <returns><c>true</c> when no snapshot existed or restoration succeeded cleanly; otherwise <c>false</c>.</returns>
    public static bool RestoreLeftovers(RegistryKey rootKey, string stateFilePath)
    {
        if (!File.Exists(stateFilePath))
        {
            return true;
        }

        try
        {
            string json = ExecuteResiliently(
                () => File.ReadAllText(stateFilePath),
                AtomicFile.IsSharingOrAccessCollision);

            GuardState? state;
            try
            {
                state = JsonSerializer.Deserialize<GuardState>(json, SerializerOptions);
            }
            catch (JsonException jsonException)
            {
                Log($"Corrupt Windows connectivity guard snapshot at '{stateFilePath}' ({jsonException.GetType().Name}); removing broken snapshot", isRun: IsLogEnabled);
                DeleteStateFile(stateFilePath);
                return true;
            }

            if (state is not null && !RestoreStateCore(rootKey, state))
            {
                Log($"Keeping Windows connectivity guard snapshot '{stateFilePath}' on disk because one or more registry keys could not be restored yet", isRun: IsLogEnabled);
                return false;
            }

            DeleteStateFile(stateFilePath);
            Log("Restored Windows connectivity settings left behind by a previous run", isRun: IsLogEnabled);
            return true;
        }
        catch (Exception exception)
        {
            Log("Could not restore leftover Windows connectivity settings", exception, isRun: IsLogEnabled);
            return false;
        }
    }

    /// <summary>Snapshots existing registry values to disk first, then writes all writable guard rules.</summary>
    /// <returns><c>true</c> when already engaged or at least one rule was applied and persisted.</returns>
    public bool Engage()
    {
        lock (Gate)
        {
            if (Disposed)
            {
                return false;
            }

            if (ActiveState is not null)
            {
                return true;
            }

            try
            {
                if (File.Exists(StateFilePath) && !RestoreLeftovers(RootKey, StateFilePath))
                {
                    Log("Aborting Windows connectivity guard engagement because a previous snapshot could not be restored safely", isRun: IsLogEnabled);
                    return false;
                }

                GuardState state = CaptureBaseline(RootKey);
                PersistState(StateFilePath, state);

                int appliedCount;
                try
                {
                    appliedCount = ApplyRules(RootKey, state);
                }
                catch
                {
                    if (RestoreStateCore(RootKey, state))
                    {
                        DeleteStateFile(StateFilePath);
                    }

                    throw;
                }

                if (appliedCount == 0)
                {
                    if (RestoreStateCore(RootKey, state))
                    {
                        DeleteStateFile(StateFilePath);
                    }

                    Log("Windows connectivity guard could not write any registry protection keys (locked by security policy)", isRun: IsLogEnabled);
                    return false;
                }

                try
                {
                    PersistState(StateFilePath, state);
                }
                catch
                {
                    if (RestoreStateCore(RootKey, state))
                    {
                        DeleteStateFile(StateFilePath);
                    }

                    throw;
                }

                ActiveState = state;
                Log($"Windows connectivity guard engaged ({appliedCount}/{Rules.Length} rule(s) active); Wi-Fi auto-disconnect and blocked active probes suppressed", isRun: IsLogEnabled);
                return true;
            }
            catch (Exception exception)
            {
                Log("Engaging the Windows connectivity guard failed", exception, isRun: IsLogEnabled);
                return false;
            }
        }
    }

    /// <summary>Restores the machine's original registry values and deletes the persisted baseline snapshot.</summary>
    public void Release()
    {
        lock (Gate)
        {
            ReleaseCore();
        }
    }

    /// <summary>Releases any engaged registry modifications and disposes the owned root registry handle.</summary>
    public void Dispose()
    {
        lock (Gate)
        {
            if (Disposed)
            {
                return;
            }

            ReleaseCore();
            Disposed = true;

            if (OwnsRootKey)
            {
                RootKey.Dispose();
            }
        }
    }

    #region Internal Registry Persistence

    /// <summary>Restores the active registry snapshot and deletes the state file only if every value restored cleanly.</summary>
    void ReleaseCore()
    {
        GuardState? state = ActiveState;
        ActiveState = null;

        if (state is null)
        {
            return;
        }

        try
        {
            if (RestoreStateCore(RootKey, state))
            {
                DeleteStateFile(StateFilePath);
                Log("Windows connectivity guard released; normal connectivity probing restored", isRun: IsLogEnabled);
            }
            else
            {
                Log($"Windows connectivity guard partially restored; keeping snapshot '{StateFilePath}' for recovery on next run", isRun: IsLogEnabled);
            }
        }
        catch (Exception exception)
        {
            Log("Releasing the Windows connectivity guard failed", exception, isRun: IsLogEnabled);
        }
    }

    /// <summary>Reads existing registry subkey hierarchy and target rule values before any guard modification runs.</summary>
    /// <param name="rootKey">Registry hive or test root key to snapshot.</param>
    /// <returns>Captured baseline state containing missing ancestor keys and pre-existing rule values.</returns>
    static GuardState CaptureBaseline(RegistryKey rootKey)
    {
        List<string> createdKeys = [];
        var createdSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string subKeyPath in Rules.Select(static rule => rule.SubKeyPath).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            foreach (string ancestor in EnumerateKeyHierarchy(subKeyPath))
            {
                if (createdSet.Contains(ancestor))
                {
                    continue;
                }

                try
                {
                    using RegistryKey? existing = rootKey.OpenSubKey(ancestor, writable: false);
                    if (existing is null)
                    {
                        createdSet.Add(ancestor);
                        createdKeys.Add(ancestor);
                    }
                }
                catch (Exception exception) when (exception is UnauthorizedAccessException or SecurityException)
                {
                    Log($"Skipping read-locked registry ancestor '{ancestor}' ({exception.GetType().Name})", isRun: IsLogEnabled);
                }
            }
        }

        List<SavedValue> values = new(Rules.Length);
        foreach (RegistryRule rule in Rules)
        {
            try
            {
                using RegistryKey? subKey = rootKey.OpenSubKey(rule.SubKeyPath, writable: false);
                if (subKey is null)
                {
                    values.Add(new SavedValue(rule.SubKeyPath, rule.ValueName, Existed: false, RegistryValueKind.DWord, RawData: null));
                    continue;
                }

                object? rawValue = subKey.GetValue(rule.ValueName, defaultValue: null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (rawValue is null)
                {
                    values.Add(new SavedValue(rule.SubKeyPath, rule.ValueName, Existed: false, RegistryValueKind.DWord, RawData: null));
                    continue;
                }

                RegistryValueKind kind = subKey.GetValueKind(rule.ValueName);
                values.Add(new SavedValue(rule.SubKeyPath, rule.ValueName, Existed: true, kind, SerializeRegistryValue(kind, rawValue)));
            }
            catch (Exception exception) when (exception is UnauthorizedAccessException or SecurityException)
            {
                Log($"Skipping read-locked registry rule '{rule.SubKeyPath}\\{rule.ValueName}' ({exception.GetType().Name})", isRun: IsLogEnabled);
            }
        }

        return new GuardState(createdKeys, values);
    }

    /// <summary>Writes all writable guard rules under <paramref name="rootKey"/> and prunes untouched entries from <paramref name="state"/>.</summary>
    /// <param name="rootKey">Target registry root key.</param>
    /// <param name="state">Baseline state updated in place to retain only modified values.</param>
    /// <returns>Number of registry values successfully written.</returns>
    static int ApplyRules(RegistryKey rootKey, GuardState state)
    {
        var applied = new HashSet<(string SubKey, string Name)>();
        foreach (IGrouping<string, RegistryRule> group in Rules.GroupBy(static rule => rule.SubKeyPath, StringComparer.OrdinalIgnoreCase))
        {
            RegistryKey? subKey = null;
            try
            {
                subKey = rootKey.CreateSubKey(group.Key, writable: true);
                if (subKey is null)
                {
                    Log($"Could not open writable registry subkey '{group.Key}'; skipping group", isRun: IsLogEnabled);
                    continue;
                }

                foreach (RegistryRule rule in group)
                {
                    if (!state.Values.Any(value =>
                        value.SubKeyPath.Equals(rule.SubKeyPath, StringComparison.OrdinalIgnoreCase) &&
                        value.ValueName.Equals(rule.ValueName, StringComparison.OrdinalIgnoreCase)))
                    {
                        continue;
                    }

                    try
                    {
                        subKey.SetValue(rule.ValueName, rule.GuardValue, RegistryValueKind.DWord);
                        applied.Add((rule.SubKeyPath.ToUpperInvariant(), rule.ValueName.ToUpperInvariant()));
                    }
                    catch (Exception exception) when (exception is UnauthorizedAccessException or SecurityException or IOException)
                    {
                        Log($"Registry rule '{rule.SubKeyPath}\\{rule.ValueName}' is write-protected ({exception.GetType().Name}); continuing with remaining protections", isRun: IsLogEnabled);
                    }
                }
            }
            catch (Exception exception) when (exception is UnauthorizedAccessException or SecurityException or IOException)
            {
                Log($"Registry key '{group.Key}' is write-protected ({exception.GetType().Name}); continuing with remaining protections", isRun: IsLogEnabled);
            }
            finally
            {
                subKey?.Dispose();
            }
        }

        state.Values.RemoveAll(value => !applied.Contains((value.SubKeyPath.ToUpperInvariant(), value.ValueName.ToUpperInvariant())));
        return applied.Count;
    }

    /// <summary>Restores every snapshotted value in <paramref name="state"/> and removes empty keys created by this guard.</summary>
    /// <param name="rootKey">Target registry root key.</param>
    /// <param name="state">Persisted baseline state to restore.</param>
    /// <returns><c>true</c> when every recorded value was restored without error; otherwise <c>false</c>.</returns>
    static bool RestoreStateCore(RegistryKey rootKey, GuardState state)
    {
        bool allRestored = true;
        foreach (SavedValue entry in state.Values ?? [])
        {
            if (entry is null || string.IsNullOrWhiteSpace(entry.SubKeyPath) || string.IsNullOrWhiteSpace(entry.ValueName))
            {
                continue;
            }

            try
            {
                using RegistryKey? subKey = entry.Existed
                    ? rootKey.CreateSubKey(entry.SubKeyPath, writable: true)
                    : rootKey.OpenSubKey(entry.SubKeyPath, writable: true);
                if (subKey is null)
                {
                    if (entry.Existed)
                    {
                        allRestored = false;
                    }

                    continue;
                }

                if (!entry.Existed)
                {
                    subKey.DeleteValue(entry.ValueName, throwOnMissingValue: false);
                }
                else
                {
                    subKey.SetValue(entry.ValueName, DeserializeRegistryValue(entry.Kind, entry.RawData), entry.Kind);
                }
            }
            catch (Exception exception)
            {
                allRestored = false;
                Log($"Could not restore registry value '{entry.SubKeyPath}\\{entry.ValueName}' ({exception.GetType().Name}); continuing cleanup", isRun: IsLogEnabled);
            }
        }

        foreach (string createdKey in (state.CreatedKeys ?? [])
                     .Where(static path => !string.IsNullOrWhiteSpace(path))
                     .OrderByDescending(static path => path.Count(static character => character == '\\'))
                     .ThenByDescending(static path => path.Length))
        {
            try
            {
                using RegistryKey? candidate = rootKey.OpenSubKey(createdKey, writable: false);
                if (candidate is null || candidate.ValueCount > 0 || candidate.SubKeyCount > 0)
                {
                    continue;
                }

                rootKey.DeleteSubKey(createdKey, throwOnMissingSubKey: false);
            }
            catch (Exception exception)
            {
                Log($"Could not delete empty temporary registry key '{createdKey}' ({exception.GetType().Name})", isRun: IsLogEnabled);
            }
        }

        return allRestored;
    }

    /// <summary>Yields each ancestor subkey prefix from outermost parent down to <paramref name="subKeyPath"/>.</summary>
    /// <param name="subKeyPath">Backslash-delimited registry subkey path.</param>
    /// <returns>Ordered sequence of progressive subkey paths.</returns>
    static IEnumerable<string> EnumerateKeyHierarchy(string subKeyPath)
    {
        string[] parts = subKeyPath.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        string current = string.Empty;
        foreach (string part in parts)
        {
            current = current.Length == 0 ? part : $"{current}\\{part}";
            yield return current;
        }
    }

    /// <summary>Serializes a raw registry value into a culture-invariant JSON-storable string according to <paramref name="kind"/>.</summary>
    /// <param name="kind">Registry value kind read from Windows.</param>
    /// <param name="value">Raw value returned by <see cref="RegistryKey.GetValue(string?, object?, RegistryValueOptions)"/>.</param>
    /// <returns>Serialized invariant string payload.</returns>
    static string SerializeRegistryValue(RegistryValueKind kind, object value) => kind switch
    {
        RegistryValueKind.DWord => Convert.ToInt32(value, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture),
        RegistryValueKind.QWord => Convert.ToInt64(value, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture),
        RegistryValueKind.Binary or RegistryValueKind.None => Convert.ToBase64String((byte[])value),
        RegistryValueKind.Unknown when value is byte[] bytes => Base64ValuePrefix + Convert.ToBase64String(bytes),
        RegistryValueKind.MultiString => JsonSerializer.Serialize((string[])value),
        _ => Convert.ToString(value, CultureInfo.InvariantCulture) ?? string.Empty
    };

    /// <summary>Reconstructs a typed CLR registry value from <paramref name="data"/> matching <paramref name="kind"/>.</summary>
    /// <param name="kind">Original <see cref="RegistryValueKind"/> recorded in the snapshot.</param>
    /// <param name="data">Serialized string payload stored in the snapshot.</param>
    /// <returns>CLR object suitable for <see cref="RegistryKey.SetValue(string?, object, RegistryValueKind)"/>.</returns>
    static object DeserializeRegistryValue(RegistryValueKind kind, string? data) => kind switch
    {
        RegistryValueKind.DWord => int.Parse(data ?? "0", CultureInfo.InvariantCulture),
        RegistryValueKind.QWord => long.Parse(data ?? "0", CultureInfo.InvariantCulture),
        RegistryValueKind.Binary or RegistryValueKind.None => string.IsNullOrEmpty(data) ? (byte[])[] : Convert.FromBase64String(data),
        RegistryValueKind.Unknown when data is not null && data.StartsWith(Base64ValuePrefix, StringComparison.Ordinal) =>
            Convert.FromBase64String(data[Base64ValuePrefix.Length..]),
        RegistryValueKind.MultiString => string.IsNullOrEmpty(data) ? (string[])[] : (JsonSerializer.Deserialize<string[]>(data) ?? []),
        _ => data ?? string.Empty
    };

    /// <summary>Atomically writes <paramref name="state"/> to <paramref name="stateFilePath"/> with write-through flushing.</summary>
    /// <param name="stateFilePath">Destination snapshot file path.</param>
    /// <param name="state">Baseline state to serialize.</param>
    static void PersistState(string stateFilePath, GuardState state)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(state, SerializerOptions);
        AtomicFile.WriteAllBytes(stateFilePath, bytes, writeThrough: true);
    }

    /// <summary>Deletes <paramref name="stateFilePath"/> resiliently once restoration has succeeded.</summary>
    /// <param name="stateFilePath">Snapshot file path to remove.</param>
    static void DeleteStateFile(string stateFilePath)
    {
        ExecuteResiliently(() =>
        {
            if (File.Exists(stateFilePath))
            {
                AtomicFile.ClearReadOnlyIfPresent(stateFilePath);
                File.Delete(stateFilePath);
            }

            return true;
        }, AtomicFile.IsSharingOrAccessCollision);
    }

    /// <summary>Defines one DWORD registry rule enforced while the connectivity guard is engaged.</summary>
    /// <param name="SubKeyPath">Relative registry subkey path beneath the root hive.</param>
    /// <param name="ValueName">Target registry value name.</param>
    /// <param name="GuardValue">DWORD value written while engaged.</param>
    sealed record RegistryRule(string SubKeyPath, string ValueName, int GuardValue);

    /// <summary>Captures the original existence, value kind, and serialized data of one guarded registry value.</summary>
    /// <param name="SubKeyPath">Relative registry subkey path beneath the root hive.</param>
    /// <param name="ValueName">Target registry value name.</param>
    /// <param name="Existed">Whether the value existed prior to engaging the guard.</param>
    /// <param name="Kind">Original <see cref="RegistryValueKind"/> when <paramref name="Existed"/> is <c>true</c>.</param>
    /// <param name="RawData">Serialized original data when <paramref name="Existed"/> is <c>true</c>.</param>
    sealed record SavedValue(
        string SubKeyPath,
        string ValueName,
        bool Existed,
        RegistryValueKind Kind,
        string? RawData);

    /// <summary>JSON-serializable baseline snapshot persisted to <see cref="AppPaths.ConnectivityGuardFile"/>.</summary>
    /// <param name="CreatedKeys">Ancestor subkey paths that did not exist before the guard ran.</param>
    /// <param name="Values">Pre-modification states of the guarded registry values.</param>
    sealed record GuardState(List<string> CreatedKeys, List<SavedValue> Values);

    #endregion
}
