using System.Globalization;
using System.Text.Json;
using Microsoft.Win32;

namespace TorVpnForWindows.Core;

/// <summary>
/// Prevents Windows from resetting or soft-disconnecting physical Wi-Fi while the kill switch or
/// TUN adapter is active, and restores the machine's exact prior registry state on release or after
/// an unclean exit.
///
/// Two Windows mechanisms otherwise drop an auto-connected Wi-Fi network:
/// 1. NCSI active probing (<c>svchost.exe</c> querying <c>dns.msftncsi.com</c> and
///    <c>www.msftconnecttest.com</c>) is blocked on physical adapters by the kill switch and strict
///    routing. After ~30 seconds of blocked active probes, WLAN AutoConfig logs Event 4003
///    (limited connectivity recovery) and resets the Wi-Fi miniport driver. With active probing
///    disabled, NCSI uses passive gateway ARP and packet-hop polling without sending unencrypted
///    probes outside the tunnel.
/// 2. Windows Connection Manager (<c>WcmSvc</c>) defaults <c>fMinimizeConnections</c> to soft-disconnecting
///    an auto-connected Wi-Fi interface (Event 8003, <c>TemporaryDisconnect</c>) once the virtual
///    Wintun adapter (<c>TorVPN</c>) achieves internet connectivity, treating Wintun like a wired
///    Ethernet connection.
/// </summary>
public sealed class WindowsConnectivityGuard : IDisposable
{
    private const bool IsLogEnabled = true;

    private sealed record Rule(string SubKeyPath, string ValueName, int GuardValue);

    private sealed record SavedValue(
        string SubKeyPath,
        string ValueName,
        bool Existed,
        RegistryValueKind Kind,
        string? RawData);

    private sealed record GuardState(
        List<string> CreatedKeys,
        List<SavedValue> Values);

    private static readonly Rule[] Rules =
    [
        // Watched live via RegNotifyChangeKeyValue by ncsi.dll and wcmsvc.dll: suppresses active
        // HTTP/DNS probes that the kill switch blocks while preserving passive ARP/hop polling.
        new(@"SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet", "EnableActiveProbing", 0),
        new(@"SOFTWARE\Policies\Microsoft\Windows\NetworkConnectivityStatusIndicator", "NoActiveProbe", 1),

        // Watched live via RegNotifyChangeKeyValue by wcmsvc.dll: stops WcmSvc from issuing a
        // soft TemporaryDisconnect on auto-connected Wi-Fi when the Wintun adapter comes up.
        new(@"SOFTWARE\Policies\Microsoft\Windows\WcmSvc\Local", "fMinimizeConnections", 0),
        new(@"SOFTWARE\Policies\Microsoft\Windows\WcmSvc\Local", "fSoftDisconnectConnections", 0),
        new(@"SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy", "fMinimizeConnections", 0),

        // Read by wlansvc.dll: suppresses miniport disable/enable, disconnect, and WDI roam
        // recovery actions on limited-connectivity detection.
        new(@"SOFTWARE\Microsoft\Wlansvc", "NoDisableEnableForLimitDetection", 1),
        new(@"SOFTWARE\Microsoft\Wlansvc", "NoDisconnectForLimitDetection", 1),
        new(@"SOFTWARE\Microsoft\Wlansvc", "NoWdiRoamForLimitDetection", 1),
        new(@"SOFTWARE\Microsoft\Wlansvc", "DisableDisconnectOnCapabilityNotAchieved", 1)
    ];

    private static readonly JsonSerializerOptions SerializerOptions = new() { WriteIndented = true };

    private readonly RegistryKey _rootKey;
    private readonly bool _ownsRootKey;
    private readonly string _stateFilePath;
    private readonly Lock _gate = new();

    private GuardState? _activeState;
    private bool _disposed;

    public WindowsConnectivityGuard()
        : this(
            RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64),
            ownsRootKey: true,
            AppPaths.ConnectivityGuardFile)
    {
    }

    public WindowsConnectivityGuard(RegistryKey rootKey, bool ownsRootKey, string stateFilePath)
    {
        _rootKey = rootKey;
        _ownsRootKey = ownsRootKey;
        _stateFilePath = stateFilePath;
    }

    public bool IsEngaged
    {
        get
        {
            lock (_gate)
            {
                return _activeState is not null;
            }
        }
    }

    /// <summary>
    /// Restores registry values left behind if a previous process terminated without running
    /// <see cref="Release"/>.
    /// </summary>
    public static void RestoreLeftovers()
    {
        using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        RestoreLeftovers(root, AppPaths.ConnectivityGuardFile);
    }

    public static bool RestoreLeftovers(RegistryKey rootKey, string stateFilePath)
    {
        if (!File.Exists(stateFilePath))
        {
            return true;
        }

        try
        {
            var json = ExecuteResiliently(
                () => File.ReadAllText(stateFilePath),
                AtomicFile.IsSharingOrAccessCollision);
            GuardState? state = null;
            try
            {
                state = JsonSerializer.Deserialize<GuardState>(json, SerializerOptions);
            }
            catch (JsonException jsonEx)
            {
                Log($"Corrupt Windows connectivity guard snapshot at '{stateFilePath}' ({jsonEx.GetType().Name}); removing broken snapshot", isRun: IsLogEnabled);
                DeleteStateFile(stateFilePath);
                return true;
            }

            if (state is not null)
            {
                RestoreStateCore(rootKey, state);
            }

            DeleteStateFile(stateFilePath);
            Log("Restored Windows connectivity settings left behind by a previous run", isRun: IsLogEnabled);
            return true;
        }
        catch (Exception ex)
        {
            Log("Could not restore leftover Windows connectivity settings", ex, isRun: IsLogEnabled);
            return false;
        }
    }

    /// <summary>
    /// Snapshots the current registry values to disk first, then writes the guard values. Safe to
    /// call repeatedly; an already engaged guard keeps its original baseline snapshot.
    /// </summary>
    public bool Engage()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return false;
            }

            if (_activeState is not null)
            {
                return true;
            }

            try
            {
                // Never snapshot values left by an uncleaned crash as if they were the baseline.
                if (File.Exists(_stateFilePath) && !RestoreLeftovers(_rootKey, _stateFilePath))
                {
                    Log("Aborting Windows connectivity guard engagement because a previous snapshot could not be restored safely", isRun: IsLogEnabled);
                    return false;
                }

                var state = CaptureBaseline(_rootKey);
                PersistState(_stateFilePath, state);

                int appliedCount;
                try
                {
                    appliedCount = ApplyRules(_rootKey, state);
                }
                catch
                {
                    RestoreStateCore(_rootKey, state);
                    DeleteStateFile(_stateFilePath);
                    throw;
                }

                if (appliedCount == 0)
                {
                    RestoreStateCore(_rootKey, state);
                    DeleteStateFile(_stateFilePath);
                    Log("Windows connectivity guard could not write any registry protection keys (locked by security policy)", isRun: IsLogEnabled);
                    return false;
                }

                // Persist the exact subset of rules that were actually writable so Release only
                // touches keys we truly modified.
                try
                {
                    PersistState(_stateFilePath, state);
                }
                catch
                {
                    RestoreStateCore(_rootKey, state);
                    DeleteStateFile(_stateFilePath);
                    throw;
                }

                _activeState = state;
                Log($"Windows connectivity guard engaged ({appliedCount}/{Rules.Length} rule(s) active); Wi-Fi auto-disconnect and blocked active probes suppressed", isRun: IsLogEnabled);
                return true;
            }
            catch (Exception ex)
            {
                Log("Engaging the Windows connectivity guard failed", ex, isRun: IsLogEnabled);
                return false;
            }
        }
    }

    /// <summary>Restores the machine's original registry state and removes the persisted snapshot.</summary>
    public void Release()
    {
        lock (_gate)
        {
            ReleaseCore();
        }
    }

    private void ReleaseCore()
    {
        var state = _activeState;
        _activeState = null;

        if (state is null)
        {
            return;
        }

        try
        {
            RestoreStateCore(_rootKey, state);
            DeleteStateFile(_stateFilePath);
            Log("Windows connectivity guard released; normal connectivity probing restored", isRun: IsLogEnabled);
        }
        catch (Exception ex)
        {
            Log("Releasing the Windows connectivity guard failed", ex, isRun: IsLogEnabled);
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            ReleaseCore();
            _disposed = true;

            if (_ownsRootKey)
            {
                _rootKey.Dispose();
            }
        }
    }

    // ------------------------------------------------------------------ internals

    private static GuardState CaptureBaseline(RegistryKey rootKey)
    {
        var createdKeys = new List<string>();
        var createdSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var subKeyPath in Rules.Select(r => r.SubKeyPath).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            foreach (var ancestor in EnumerateKeyHierarchy(subKeyPath))
            {
                if (createdSet.Contains(ancestor))
                {
                    continue;
                }

                try
                {
                    using var existing = rootKey.OpenSubKey(ancestor, writable: false);
                    if (existing is null)
                    {
                        createdSet.Add(ancestor);
                        createdKeys.Add(ancestor);
                    }
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
                {
                    Log($"Skipping read-locked registry ancestor '{ancestor}' ({ex.GetType().Name})", isRun: IsLogEnabled);
                }
            }
        }

        var values = new List<SavedValue>(Rules.Length);
        foreach (var rule in Rules)
        {
            try
            {
                using var subKey = rootKey.OpenSubKey(rule.SubKeyPath, writable: false);
                if (subKey is null)
                {
                    values.Add(new SavedValue(rule.SubKeyPath, rule.ValueName, Existed: false, RegistryValueKind.DWord, RawData: null));
                    continue;
                }

                var raw = subKey.GetValue(rule.ValueName, defaultValue: null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (raw is null)
                {
                    values.Add(new SavedValue(rule.SubKeyPath, rule.ValueName, Existed: false, RegistryValueKind.DWord, RawData: null));
                    continue;
                }

                var kind = subKey.GetValueKind(rule.ValueName);
                values.Add(new SavedValue(rule.SubKeyPath, rule.ValueName, Existed: true, kind, SerializeRegistryValue(kind, raw)));
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
            {
                Log($"Skipping read-locked registry rule '{rule.SubKeyPath}\\{rule.ValueName}' ({ex.GetType().Name})", isRun: IsLogEnabled);
            }
        }

        return new GuardState(createdKeys, values);
    }

    private static int ApplyRules(RegistryKey rootKey, GuardState state)
    {
        var applied = new HashSet<(string SubKey, string Name)>();
        foreach (var group in Rules.GroupBy(r => r.SubKeyPath, StringComparer.OrdinalIgnoreCase))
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

                foreach (var rule in group)
                {
                    if (!state.Values.Any(v => v.SubKeyPath.Equals(rule.SubKeyPath, StringComparison.OrdinalIgnoreCase) &&
                                               v.ValueName.Equals(rule.ValueName, StringComparison.OrdinalIgnoreCase)))
                    {
                        continue;
                    }

                    try
                    {
                        subKey.SetValue(rule.ValueName, rule.GuardValue, RegistryValueKind.DWord);
                        applied.Add((rule.SubKeyPath.ToUpperInvariant(), rule.ValueName.ToUpperInvariant()));
                    }
                    catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
                    {
                        Log($"Registry rule '{rule.SubKeyPath}\\{rule.ValueName}' is write-protected ({ex.GetType().Name}); continuing with remaining protections", isRun: IsLogEnabled);
                    }
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
            {
                Log($"Registry key '{group.Key}' is write-protected ({ex.GetType().Name}); continuing with remaining protections", isRun: IsLogEnabled);
            }
            finally
            {
                subKey?.Dispose();
            }
        }

        state.Values.RemoveAll(v => !applied.Contains((v.SubKeyPath.ToUpperInvariant(), v.ValueName.ToUpperInvariant())));
        return applied.Count;
    }

    private static void RestoreStateCore(RegistryKey rootKey, GuardState state)
    {
        foreach (var entry in state.Values ?? [])
        {
            if (entry is null || string.IsNullOrWhiteSpace(entry.SubKeyPath) || string.IsNullOrWhiteSpace(entry.ValueName))
            {
                continue;
            }

            try
            {
                using var subKey = rootKey.OpenSubKey(entry.SubKeyPath, writable: true);
                if (subKey is null)
                {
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
            catch (Exception ex)
            {
                Log($"Could not restore registry value '{entry.SubKeyPath}\\{entry.ValueName}' ({ex.GetType().Name}); continuing cleanup", isRun: IsLogEnabled);
            }
        }

        // Delete any subkeys created solely by this guard, deepest first, only when still empty.
        foreach (var created in (state.CreatedKeys ?? [])
                     .Where(static path => !string.IsNullOrWhiteSpace(path))
                     .OrderByDescending(static path => path.Count(static ch => ch == '\\'))
                     .ThenByDescending(static path => path.Length))
        {
            try
            {
                using var candidate = rootKey.OpenSubKey(created, writable: false);
                if (candidate is null || candidate.ValueCount > 0 || candidate.SubKeyCount > 0)
                {
                    continue;
                }

                rootKey.DeleteSubKey(created, throwOnMissingSubKey: false);
            }
            catch (Exception ex)
            {
                Log($"Could not delete empty temporary registry key '{created}' ({ex.GetType().Name})", isRun: IsLogEnabled);
            }
        }
    }

    private static IEnumerable<string> EnumerateKeyHierarchy(string subKeyPath)
    {
        var parts = subKeyPath.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        var current = string.Empty;
        foreach (var part in parts)
        {
            current = current.Length == 0 ? part : $"{current}\\{part}";
            yield return current;
        }
    }

    private static string SerializeRegistryValue(RegistryValueKind kind, object value) => kind switch
    {
        RegistryValueKind.DWord => Convert.ToInt32(value, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture),
        RegistryValueKind.QWord => Convert.ToInt64(value, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture),
        RegistryValueKind.Binary or RegistryValueKind.None => Convert.ToBase64String((byte[])value),
        RegistryValueKind.Unknown when value is byte[] bytes => "base64:" + Convert.ToBase64String(bytes),
        RegistryValueKind.MultiString => JsonSerializer.Serialize((string[])value),
        _ => Convert.ToString(value, CultureInfo.InvariantCulture) ?? string.Empty
    };

    private static object DeserializeRegistryValue(RegistryValueKind kind, string? data) => kind switch
    {
        RegistryValueKind.DWord => int.Parse(data ?? "0", CultureInfo.InvariantCulture),
        RegistryValueKind.QWord => long.Parse(data ?? "0", CultureInfo.InvariantCulture),
        RegistryValueKind.Binary or RegistryValueKind.None => string.IsNullOrEmpty(data) ? Array.Empty<byte>() : Convert.FromBase64String(data),
        RegistryValueKind.Unknown when data is not null && data.StartsWith("base64:", StringComparison.Ordinal) => Convert.FromBase64String(data["base64:".Length..]),
        RegistryValueKind.MultiString => string.IsNullOrEmpty(data) ? Array.Empty<string>() : (JsonSerializer.Deserialize<string[]>(data) ?? []),
        _ => data ?? string.Empty
    };

    private static void PersistState(string stateFilePath, GuardState state)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(state, SerializerOptions);
        AtomicFile.WriteAllBytes(stateFilePath, bytes, writeThrough: true);
    }

    private static void DeleteStateFile(string stateFilePath)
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
}
