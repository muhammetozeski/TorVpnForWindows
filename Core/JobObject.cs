using System.Runtime.InteropServices;

namespace TorVpnForWindows.Core;

/// <summary>
/// A Windows job object configured to kill its members when the last handle closes. Every child
/// process is assigned to it, so tor.exe and sing-box.exe cannot outlive the application even if
/// it is terminated from Task Manager. Without this a crash would leave the TUN adapter in place
/// and the machine without working networking.
/// </summary>
public sealed partial class JobObject : IDisposable
{
    const bool IsLogEnabled = true;
    private const int JobObjectExtendedLimitInformationClass = 9;
    private const uint JobObjectLimitKillOnJobClose = 0x2000;

    private readonly Lock _gate = new();
    private nint _handle;
    private bool _disposed;

    public JobObject()
    {
        _handle = CreateConfiguredHandle();
    }

    private static nint CreateConfiguredHandle()
    {
        var handle = CreateJobObjectW(nint.Zero, null);
        if (handle == nint.Zero)
        {
            throw new InvalidOperationException(
                $"CreateJobObject failed (Win32 error {Marshal.GetLastWin32Error()}).");
        }

        var info = new JobObjectExtendedLimitInformation
        {
            BasicLimitInformation = new JobObjectBasicLimitInformation
            {
                LimitFlags = JobObjectLimitKillOnJobClose
            }
        };

        var size = Marshal.SizeOf<JobObjectExtendedLimitInformation>();
        var buffer = Marshal.AllocHGlobal(size);

        try
        {
            Marshal.StructureToPtr(info, buffer, fDeleteOld: false);

            if (!SetInformationJobObject(handle, JobObjectExtendedLimitInformationClass, buffer, (uint)size))
            {
                var error = Marshal.GetLastWin32Error();
                CloseHandle(handle);
                throw new InvalidOperationException($"SetInformationJobObject failed (Win32 error {error}).");
            }

            return handle;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    public bool Assign(System.Diagnostics.Process process)
    {
        lock (_gate)
        {
            if (_disposed || _handle == nint.Zero)
            {
                return false;
            }

            try
            {
                if (AssignProcessToJobObject(_handle, process.Handle))
                {
                    return true;
                }

                Log($"AssignProcessToJobObject failed for PID {process.Id} (Win32 error {Marshal.GetLastWin32Error()}).", isRun: IsLogEnabled);
                return false;
            }
            catch (Exception ex)
            {
                Log($"Could not assign PID {process.Id} to the job object", ex, isRun: IsLogEnabled);
                return false;
            }
        }
    }

    /// <summary>
    /// Terminates all owned helpers if an individual shutdown fails, then replaces the underlying
    /// Win32 job handle because Windows permanently rejects new assignments to a terminated job.
    /// </summary>
    public void TerminateAll()
    {
        lock (_gate)
        {
            if (_disposed || _handle == nint.Zero)
            {
                throw new ObjectDisposedException(nameof(JobObject));
            }

            var previous = _handle;
            _handle = nint.Zero;
            var terminated = TerminateJobObject(previous, 1);
            var win32Error = terminated ? 0 : Marshal.GetLastWin32Error();
            CloseHandle(previous);
            _handle = CreateConfiguredHandle();

            if (!terminated)
            {
                throw new System.ComponentModel.Win32Exception(win32Error, "Could not terminate the application's helper job.");
            }
        }
    }

    /// <summary>Checks native job membership before granting a discovered descendant permission.</summary>
    public bool Contains(int processId)
    {
        lock (_gate)
        {
            try
            {
                if (_disposed || _handle == nint.Zero) return false;
                using var process = Process.GetProcessById(processId);
                return IsProcessInJob(process.Handle, _handle, out bool owned) && owned;
            }
            catch (ArgumentException) { return false; }
            catch (Exception error) { Log($"Could not verify helper PID {processId}", error, isRun: IsLogEnabled); return false; }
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

            _disposed = true;

            if (_handle != nint.Zero)
            {
                CloseHandle(_handle);
                _handle = nint.Zero;
            }
        }

        GC.SuppressFinalize(this);
    }

    ~JobObject() => Dispose();

    [StructLayout(LayoutKind.Sequential)]
    private struct JobObjectBasicLimitInformation
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public nuint MinimumWorkingSetSize;
        public nuint MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public nuint Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoCounters
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobObjectExtendedLimitInformation
    {
        public JobObjectBasicLimitInformation BasicLimitInformation;
        public IoCounters IoInfo;
        public nuint ProcessMemoryLimit;
        public nuint JobMemoryLimit;
        public nuint PeakProcessMemoryUsed;
        public nuint PeakJobMemoryUsed;
    }

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint CreateJobObjectW(nint lpJobAttributes, string? lpName);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetInformationJobObject(nint hJob, int infoClass, nint lpJobObjectInfo, uint cbJobObjectInfoLength);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AssignProcessToJobObject(nint hJob, nint hProcess);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool TerminateJobObject(nint job, uint exitCode);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsProcessInJob(nint process, nint job, [MarshalAs(UnmanagedType.Bool)] out bool owned);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint hObject);
}
