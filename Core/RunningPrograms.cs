namespace TorVpnForWindows.Core;

/// <summary>Represents one distinct running executable resolved to its canonical file-system path.</summary>
/// <param name="Path">Canonical executable file path.</param>
/// <param name="Name">Human-readable product description or file name.</param>
public sealed record RunningProgram(string Path, string Name);

/// <summary>
/// Enumerates distinct running executables on the system using canonical file paths so entries selected
/// in the UI match the exact path rules enforced by WFP and <c>sing-box</c>.
/// </summary>
public static class RunningPrograms
{
    const bool IsLogEnabled = true;

    /// <summary>
    /// Collects one <see cref="RunningProgram"/> per unique executable path across all accessible running processes.
    /// </summary>
    /// <returns>Running executables sorted alphabetically by display name and path.</returns>
    public static IReadOnlyList<RunningProgram> Enumerate()
    {
        var programsByPath = new Dictionary<string, RunningProgram>(StringComparer.OrdinalIgnoreCase);

        foreach (Process process in Process.GetProcesses())
        {
            using (process)
            {
                try
                {
                    string? path = ExecutablePaths.ImagePathOfProcess(process.Id);
                    if (path is null || programsByPath.ContainsKey(path))
                    {
                        continue;
                    }

                    programsByPath[path] = new RunningProgram(path, DisplayNameOf(path));
                }
                catch (Exception exception) when (exception is InvalidOperationException or Win32Exception)
                {
                    // Process exited during enumeration.
                }
                catch (Exception exception)
                {
                    Log($"Skipping unreadable running process ({exception.GetType().Name})", isRun: IsLogEnabled);
                }
            }
        }

        return programsByPath.Values
            .OrderBy(static program => program.Name, StringComparer.CurrentCultureIgnoreCase)
            .ThenBy(static program => program.Path, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>
    /// Reads the executable's embedded <see cref="FileVersionInfo.FileDescription"/> when non-empty,
    /// falling back to its file name.
    /// </summary>
    /// <param name="path">Executable path to describe.</param>
    /// <returns>Friendly program title or file name.</returns>
    public static string DisplayNameOf(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                string? description = FileVersionInfo.GetVersionInfo(path).FileDescription?.Trim();
                if (!string.IsNullOrEmpty(description))
                {
                    return description;
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or FileNotFoundException)
        {
            // Fall back to the bare file name when version metadata cannot be read.
        }

        return Path.GetFileName(path);
    }
}
