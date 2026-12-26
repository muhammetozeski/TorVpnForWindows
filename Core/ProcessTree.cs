using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.System.Diagnostics.ToolHelp;

namespace TorVpnForWindows.Core;

/// <summary>
/// Walks a helper process and all of its descendants via ToolHelp32 snapshots so real binaries spawned
/// behind launchers or pluggable-transport sub-processes receive exact-path permissions.
/// </summary>
public static class ProcessTree
{
    const bool IsLogEnabled = true;

    /// <summary>
    /// Collects unique canonical executable image paths for <paramref name="rootProcessId"/> and all
    /// live descendants accepted by <paramref name="includeProcess"/>.
    /// </summary>
    /// <param name="rootProcessId">Root process identifier to traverse from.</param>
    /// <param name="includeProcess">Optional predicate (such as job membership) gating which PIDs are inspected.</param>
    /// <returns>Deduplicated list of readable executable image paths.</returns>
    public static IReadOnlyList<string> GetImagePaths(int rootProcessId, Func<int, bool>? includeProcess = null)
    {
        List<string> paths = [];
        List<int> processIds = CollectTree(rootProcessId);

        foreach (int processId in processIds)
        {
            if (includeProcess is not null && !includeProcess(processId))
            {
                continue;
            }

            try
            {
                string? imagePath = ExecutablePaths.ImagePathOfProcess(processId);
                if (imagePath is not null && !paths.Contains(imagePath, StringComparer.OrdinalIgnoreCase))
                {
                    paths.Add(imagePath);
                }
            }
            catch (Exception exception) when (exception is ArgumentException or InvalidOperationException)
            {
                // Process exited during traversal.
            }
            catch (Exception exception)
            {
                Log($"Could not read the image path of PID {processId}: {exception.GetType().Name}", isRun: IsLogEnabled);
            }
        }

        return paths;
    }

    /// <summary>Collects <paramref name="rootProcessId"/> and all transitive child PIDs from a single ToolHelp32 process table snapshot.</summary>
    /// <param name="rootProcessId">Root process identifier.</param>
    /// <returns>Ordered list of unique process IDs starting with <paramref name="rootProcessId"/>.</returns>
    static List<int> CollectTree(int rootProcessId)
    {
        List<int> result = [rootProcessId];
        Dictionary<int, List<int>> childrenByParent;

        try
        {
            childrenByParent = BuildParentMap();
        }
        catch (Exception exception)
        {
            Log("Could not enumerate the process table", exception, isRun: IsLogEnabled);
            return result;
        }

        var pending = new Queue<int>();
        pending.Enqueue(rootProcessId);

        while (pending.Count > 0)
        {
            int currentProcessId = pending.Dequeue();
            if (!childrenByParent.TryGetValue(currentProcessId, out List<int>? children))
            {
                continue;
            }

            foreach (int childProcessId in children)
            {
                if (result.Contains(childProcessId))
                {
                    continue; // Guard against PID-reuse cycles.
                }

                result.Add(childProcessId);
                pending.Enqueue(childProcessId);
            }
        }

        return result;
    }

    /// <summary>Captures a point-in-time parent-PID to child-PIDs adjacency map across all running Windows processes.</summary>
    /// <returns>Parent-to-children process identifier lookup dictionary.</returns>
    static Dictionary<int, List<int>> BuildParentMap()
    {
        var childrenByParent = new Dictionary<int, List<int>>();
        using SafeFileHandle snapshot = PInvoke.CreateToolhelp32Snapshot_SafeHandle(
            CREATE_TOOLHELP_SNAPSHOT_FLAGS.TH32CS_SNAPPROCESS,
            0);

        if (snapshot.IsInvalid)
        {
            throw new InvalidOperationException(
                $"CreateToolhelp32Snapshot failed (Win32 error {Marshal.GetLastWin32Error()}).");
        }

        var entry = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
        if (!PInvoke.Process32FirstW(snapshot, ref entry))
        {
            return childrenByParent;
        }

        do
        {
            int parentProcessId = (int)entry.th32ParentProcessID;
            int processId = (int)entry.th32ProcessID;

            if (!childrenByParent.TryGetValue(parentProcessId, out List<int>? children))
            {
                children = [];
                childrenByParent[parentProcessId] = children;
            }

            children.Add(processId);
        }
        while (PInvoke.Process32NextW(snapshot, ref entry));

        return childrenByParent;
    }
}
