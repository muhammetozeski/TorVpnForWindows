using Polly.Timeout;

namespace TorVpnForWindows.Core;

/// <summary>
/// Centralizes headless helper-process creation, Windows Job assignment, exit-code inspection,
/// graceful shutdown waits, and resilient process-tree termination for <c>tor.exe</c> and <c>sing-box.exe</c>.
/// </summary>
[ShowInUISection(AdvancedSection.ProcessesAndLogging, Order = 30)]
internal static class ChildProcess
{
    const bool IsLogEnabled = true;

    /// <summary>Maximum time waited for a helper after sending a cooperative shutdown signal such as <c>SIGNAL HALT</c>.</summary>
    [ShowInUI(Min = 0.5, Max = 60, Order = 1)]
    public static TimeSpan GracefulStopTimeout = TimeSpan.FromSeconds(3);

    /// <summary>Per-attempt timeout when forcefully killing a helper process tree.</summary>
    [ShowInUI(Min = 0.5, Max = 60, Order = 2)]
    public static TimeSpan KillAttemptTimeout = TimeSpan.FromSeconds(3);

    /// <summary>Total time budget across retries when forcefully killing a helper process tree.</summary>
    [ShowInUI(Min = 1, Max = 120, Order = 3)]
    public static TimeSpan KillTotalTimeout = TimeSpan.FromSeconds(10);

    /// <summary>Wait budget after terminating the owning Windows Job object as last-resort recovery.</summary>
    [ShowInUI(Min = 0.5, Max = 60, Order = 4)]
    public static TimeSpan JobTerminateTimeout = TimeSpan.FromSeconds(3);

    /// <summary>
    /// Creates a UTF-8 redirected, windowless <see cref="ProcessStartInfo"/> whose working directory
    /// defaults to the executable's own directory.
    /// </summary>
    /// <param name="executablePath">Full path to the helper executable.</param>
    /// <param name="arguments">Ordered command-line arguments appended verbatim to <see cref="ProcessStartInfo.ArgumentList"/>.</param>
    /// <returns>Configured <see cref="ProcessStartInfo"/> ready for <see cref="Start"/> or direct execution.</returns>
    public static ProcessStartInfo CreateHeadlessStartInfo(string executablePath, params ReadOnlySpan<string> arguments)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = executablePath,
            WorkingDirectory = Path.GetDirectoryName(executablePath) ?? AppPaths.Root,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        foreach (string argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        return startInfo;
    }

    /// <summary>
    /// Starts a child process, binds it immediately to <paramref name="job"/>, registers it in
    /// <see cref="ChildProcessRegistry"/>, and begins asynchronous output streaming.
    /// </summary>
    /// <param name="job">Application-owned Windows Job object guaranteeing kill-on-close containment.</param>
    /// <param name="startInfo">Process launch configuration.</param>
    /// <param name="output">Handler receiving both standard output and standard error lines.</param>
    /// <param name="exited">Handler invoked if the process terminates.</param>
    /// <returns>Running, job-contained <see cref="Process"/> instance.</returns>
    public static Process Start(
        JobObject job,
        ProcessStartInfo startInfo,
        DataReceivedEventHandler output,
        EventHandler exited)
    {
        startInfo.UseShellExecute = false;
        startInfo.CreateNoWindow = true;
        startInfo.RedirectStandardOutput = startInfo.RedirectStandardError = true;
        startInfo.StandardOutputEncoding = startInfo.StandardErrorEncoding = Encoding.UTF8;

        var process = new Process { StartInfo = startInfo, EnableRaisingEvents = true };
        process.OutputDataReceived += output;
        process.ErrorDataReceived += output;
        process.Exited += exited;

        bool started = false;
        bool assignedToJob = false;
        int? trackedProcessId = null;

        try
        {
            if (!process.Start())
            {
                throw new IOException($"Could not start {startInfo.FileName}.");
            }

            started = true;
            if (!job.Assign(process))
            {
                throw new IOException($"Could not secure helper PID {process.Id} in the application's job.");
            }

            assignedToJob = true;
            trackedProcessId = process.Id;
            ChildProcessRegistry.Track(process);
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            return process;
        }
        catch
        {
            if (started)
            {
                try
                {
                    if (!process.HasExited)
                    {
                        process.Kill(entireProcessTree: true);
                    }
                }
                catch (Exception cleanupError)
                {
                    Log("Failed helper startup cleanup", cleanupError, isRun: IsLogEnabled);
                    if (assignedToJob)
                    {
                        try
                        {
                            job.TerminateAll();
                        }
                        catch
                        {
                            // Process handle disposal follows below.
                        }
                    }
                }
            }

            if (trackedProcessId is int processId)
            {
                ChildProcessRegistry.Forget(processId);
            }

            process.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Checks whether <paramref name="process"/> has already terminated without throwing on disposed or unstarted handles.
    /// </summary>
    /// <param name="process">Process handle to inspect.</param>
    /// <param name="exitCode">Observed process exit code when available, or <c>-1</c> if unavailable.</param>
    /// <returns><c>true</c> if <paramref name="process"/> is null, disposed, or exited; otherwise <c>false</c>.</returns>
    public static bool TryGetExitCode(Process? process, out int exitCode)
    {
        exitCode = -1;
        if (process is null)
        {
            return true;
        }

        try
        {
            if (!process.HasExited)
            {
                return false;
            }

            exitCode = process.ExitCode;
            return true;
        }
        catch (Exception exception) when (exception is InvalidOperationException or ObjectDisposedException)
        {
            return true;
        }
    }

    /// <summary>Forcefully kills <paramref name="process"/> and its descendants immediately without awaiting graceful teardown.</summary>
    /// <param name="process">Target child process, or <c>null</c> when none is active.</param>
    /// <param name="executableLabel">Human-readable executable name recorded in diagnostic logs.</param>
    public static void KillImmediately(Process? process, string executableLabel)
    {
        if (process is null)
        {
            return;
        }

        try
        {
            if (!process.HasExited)
            {
                Log($"Killing {executableLabel} immediately", isRun: IsLogEnabled);
                process.Kill(entireProcessTree: true);
            }
        }
        catch (Exception exception) when (exception is InvalidOperationException or ObjectDisposedException)
        {
            // Process exited concurrently.
        }
        catch (Exception exception)
        {
            Log($"Killing {executableLabel} immediately failed", exception, isRun: IsLogEnabled);
        }
    }

    /// <summary>
    /// Waits briefly for an already-signaled graceful exit when <paramref name="graceful"/> is <c>true</c>,
    /// otherwise terminates the process tree resiliently and falls back to terminating <paramref name="job"/>.
    /// </summary>
    /// <param name="job">Owning Windows Job object used as final termination fallback.</param>
    /// <param name="process">Child process handle to stop and dispose.</param>
    /// <param name="graceful">Whether a cooperative stop command was already accepted by the helper.</param>
    public static async Task StopAsync(JobObject job, Process? process, bool graceful = false)
    {
        if (process is null)
        {
            return;
        }

        int? trackedProcessId = null;
        try
        {
            trackedProcessId = process.Id;
        }
        catch
        {
            // Handle was never associated with an OS process ID.
        }

        try
        {
            bool alreadyExited = TryGetExitCode(process, out _);
            if (!alreadyExited && graceful)
            {
                using var gracefulCancellation = new CancellationTokenSource(GracefulStopTimeout);
                try
                {
                    await process.WaitForExitAsync(gracefulCancellation.Token).WaitAsync(gracefulCancellation.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    Log($"Helper PID {trackedProcessId} did not finish its graceful shutdown", isRun: IsLogEnabled);
                }
            }

            alreadyExited = TryGetExitCode(process, out _);
            if (!alreadyExited)
            {
                await ExecuteResilientlyAsync(async token =>
                {
                    try
                    {
                        if (!process.HasExited)
                        {
                            process.Kill(entireProcessTree: true);
                        }

                        await process.WaitForExitAsync(token).WaitAsync(token).ConfigureAwait(false);
                    }
                    catch (InvalidOperationException)
                    {
                        // Process exited between HasExited and Kill/WaitForExitAsync.
                    }
                },
                static error => error is Win32Exception or TimeoutRejectedException,
                attemptTimeout: KillAttemptTimeout,
                totalTimeout: KillTotalTimeout).ConfigureAwait(false);
            }

            if (trackedProcessId is int processId)
            {
                ChildProcessRegistry.Forget(processId);
            }
        }
        catch (Exception primaryError)
        {
            Log("Individual helper shutdown failed; terminating its owned job", primaryError, isRun: IsLogEnabled);
            try
            {
                job.TerminateAll();
                using var jobCancellation = new CancellationTokenSource(JobTerminateTimeout);
                try
                {
                    await process.WaitForExitAsync(jobCancellation.Token).WaitAsync(jobCancellation.Token).ConfigureAwait(false);
                }
                catch (Exception waitException) when (waitException is InvalidOperationException or OperationCanceledException)
                {
                    // Process already exited or job wait budget expired.
                }
            }
            catch (Exception recoveryError)
            {
                Log("Helper job termination encountered an error during cleanup", recoveryError, isRun: IsLogEnabled);
            }
        }
        finally
        {
            if (trackedProcessId is int processId)
            {
                ChildProcessRegistry.Forget(processId);
            }

            process.Dispose();
        }
    }
}
