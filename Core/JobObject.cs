using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.JobObjects;

namespace TorVpnForWindows.Core;

/// <summary>
/// Wraps a Windows Job object configured with <c>JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE</c> so helper
/// processes (<c>tor.exe</c>, <c>lyrebird.exe</c>, <c>sing-box.exe</c>) cannot outlive this application
/// even if the host is terminated forcefully.
/// </summary>
public sealed class JobObject : IDisposable
{
    const bool IsLogEnabled = true;
    const uint ForcedJobTerminationExitCode = 1U;

    readonly Lock Gate = new();
    SafeFileHandle? Handle;
    bool Disposed;

    /// <summary>Creates a Windows Job object enforcing automatic termination on handle closure.</summary>
    public JobObject()
    {
        Handle = CreateConfiguredHandle();
    }

    /// <summary>Assigns <paramref name="process"/> to this job object so its lifetime is tied to this host.</summary>
    /// <param name="process">Running helper process to bind.</param>
    /// <returns><c>true</c> when Windows accepted the assignment; otherwise <c>false</c>.</returns>
    public bool Assign(Process process)
    {
        lock (Gate)
        {
            if (Disposed || Handle is null || Handle.IsInvalid)
            {
                return false;
            }

            try
            {
                if (PInvoke.AssignProcessToJobObject(Handle, process.SafeHandle))
                {
                    return true;
                }

                Log($"AssignProcessToJobObject failed for PID {process.Id} (Win32 error {Marshal.GetLastWin32Error()}).", isRun: IsLogEnabled);
                return false;
            }
            catch (Exception exception)
            {
                Log($"Could not assign PID {process.Id} to the job object", exception, isRun: IsLogEnabled);
                return false;
            }
        }
    }

    /// <summary>
    /// Terminates every process currently inside the job and allocates a replacement handle because
    /// Windows permanently rejects new assignments to a terminated job.
    /// </summary>
    public void TerminateAll()
    {
        lock (Gate)
        {
            if (Disposed || Handle is null || Handle.IsInvalid)
            {
                throw new ObjectDisposedException(nameof(JobObject));
            }

            SafeFileHandle previousHandle = Handle;
            Handle = null;
            bool terminated = PInvoke.TerminateJobObject(previousHandle, ForcedJobTerminationExitCode);
            int win32Error = terminated ? 0 : Marshal.GetLastWin32Error();
            previousHandle.Dispose();
            Handle = CreateConfiguredHandle();

            if (!terminated)
            {
                throw new Win32Exception(win32Error, "Could not terminate the application's helper job.");
            }
        }
    }

    /// <summary>Verifies whether <paramref name="processId"/> belongs to this job object before trusting it.</summary>
    /// <param name="processId">OS process identifier to inspect.</param>
    /// <returns><c>true</c> when the process is alive and assigned to this job; otherwise <c>false</c>.</returns>
    public bool Contains(int processId)
    {
        lock (Gate)
        {
            try
            {
                if (Disposed || Handle is null || Handle.IsInvalid)
                {
                    return false;
                }

                using Process process = Process.GetProcessById(processId);
                return PInvoke.IsProcessInJob(process.SafeHandle, Handle, out BOOL isOwned) && isOwned;
            }
            catch (ArgumentException)
            {
                return false;
            }
            catch (Exception error)
            {
                Log($"Could not verify helper PID {processId}", error, isRun: IsLogEnabled);
                return false;
            }
        }
    }

    /// <summary>Closes the underlying Windows Job handle, causing Windows to kill any remaining member processes.</summary>
    public void Dispose()
    {
        lock (Gate)
        {
            if (Disposed)
            {
                return;
            }

            Disposed = true;
            Handle?.Dispose();
            Handle = null;
        }
    }

    /// <summary>Allocates a Win32 Job object handle configured with <c>JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE</c>.</summary>
    /// <returns>Configured <see cref="SafeFileHandle"/> owning the kernel Job object.</returns>
    static SafeFileHandle CreateConfiguredHandle()
    {
        SafeFileHandle handle = PInvoke.CreateJobObject(null, null);
        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            handle.Dispose();
            throw new InvalidOperationException($"CreateJobObject failed (Win32 error {error}).");
        }

        var extendedLimits = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            BasicLimitInformation = new JOBOBJECT_BASIC_LIMIT_INFORMATION
            {
                LimitFlags = JOB_OBJECT_LIMIT.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            }
        };

        ReadOnlySpan<byte> limitBytes = MemoryMarshal.AsBytes(MemoryMarshal.CreateReadOnlySpan(ref extendedLimits, 1));
        if (!PInvoke.SetInformationJobObject(handle, JOBOBJECTINFOCLASS.JobObjectExtendedLimitInformation, limitBytes))
        {
            int error = Marshal.GetLastWin32Error();
            handle.Dispose();
            throw new InvalidOperationException($"SetInformationJobObject failed (Win32 error {error}).");
        }

        return handle;
    }
}
