using System.Text;

namespace TorVpnForWindows.Core;

/// <summary>Owns helper start/stop guarantees shared by both networking engines.</summary>
internal static class ChildProcess
{
    const bool IsLogEnabled = true;

    [ShowInUI(Min = 0.5, Max = 60, Order = 1)]
    public static TimeSpan GracefulStopTimeout = TimeSpan.FromSeconds(3);

    [ShowInUI(Min = 0.5, Max = 60, Order = 2)]
    public static TimeSpan KillAttemptTimeout = TimeSpan.FromSeconds(3);

    [ShowInUI(Min = 1, Max = 120, Order = 3)]
    public static TimeSpan KillTotalTimeout = TimeSpan.FromSeconds(10);

    [ShowInUI(Min = 0.5, Max = 60, Order = 4)]
    public static TimeSpan JobTerminateTimeout = TimeSpan.FromSeconds(3);

    /// <summary>Starts only a process whose lifetime is secured by the application's Windows job.</summary>
    public static Process Start(JobObject job, ProcessStartInfo startInfo, DataReceivedEventHandler output, EventHandler exited)
    {
        startInfo.UseShellExecute = false;
        startInfo.CreateNoWindow = true;
        startInfo.RedirectStandardOutput = startInfo.RedirectStandardError = true;
        startInfo.StandardOutputEncoding = startInfo.StandardErrorEncoding = Encoding.UTF8;
        var process = new Process { StartInfo = startInfo, EnableRaisingEvents = true };
        process.OutputDataReceived += output;
        process.ErrorDataReceived += output;
        process.Exited += exited;
        var started = false;
        var assignedToJob = false;
        int? trackedPid = null;
        try
        {
            if (!process.Start()) throw new IOException($"Could not start {startInfo.FileName}.");
            started = true;
            if (!job.Assign(process)) throw new IOException($"Could not secure helper PID {process.Id} in the application's job.");
            assignedToJob = true;
            trackedPid = process.Id;
            ChildProcessRegistry.Track(process);
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            return process;
        }
        catch
        {
            if (started)
            {
                try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
                catch (Exception error)
                {
                    Log("Failed helper startup cleanup", error, isRun: IsLogEnabled);
                    if (assignedToJob)
                    {
                        try { job.TerminateAll(); } catch { }
                    }
                }
            }

            if (trackedPid is int pid)
            {
                ChildProcessRegistry.Forget(pid);
            }

            process.Dispose();
            throw;
        }
    }

    /// <summary>Waits briefly for an already requested graceful shutdown, otherwise terminates the exact owned process.</summary>
    public static async Task StopAsync(JobObject job, Process? process, bool graceful = false)
    {
        if (process is null) return;
        int? trackedPid = null;
        try { trackedPid = process.Id; } catch { }

        try
        {
            bool alreadyExited;
            try { alreadyExited = process.HasExited; }
            catch (InvalidOperationException) { alreadyExited = true; }

            if (!alreadyExited && graceful)
            {
                using var gracefulCts = new CancellationTokenSource(GracefulStopTimeout);
                try { await process.WaitForExitAsync(gracefulCts.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { Log($"Helper PID {trackedPid} did not finish its graceful shutdown", isRun: IsLogEnabled); }
            }

            try { alreadyExited = process.HasExited; }
            catch (InvalidOperationException) { alreadyExited = true; }

            if (!alreadyExited)
            {
                await ExecuteResilientlyAsync(async token =>
                {
                    try
                    {
                        if (!process.HasExited) process.Kill(entireProcessTree: true);
                        await process.WaitForExitAsync(token).ConfigureAwait(false);
                    }
                    catch (InvalidOperationException)
                    {
                        // Process exited between HasExited and Kill/WaitForExitAsync.
                    }
                }, error => error is System.ComponentModel.Win32Exception or Polly.Timeout.TimeoutRejectedException,
                    attemptTimeout: KillAttemptTimeout, totalTimeout: KillTotalTimeout).ConfigureAwait(false);
            }

            if (trackedPid is int pid) ChildProcessRegistry.Forget(pid);
        }
        catch (Exception primaryError)
        {
            Log("Individual helper shutdown failed; terminating its owned job", primaryError, isRun: IsLogEnabled);
            try
            {
                job.TerminateAll();
                using var jobCts = new CancellationTokenSource(JobTerminateTimeout);
                try { await process.WaitForExitAsync(jobCts.Token).ConfigureAwait(false); }
                catch (Exception waitEx) when (waitEx is InvalidOperationException or OperationCanceledException) { }
            }
            catch (Exception recoveryError)
            {
                Log("Helper job termination encountered an error during cleanup", recoveryError, isRun: IsLogEnabled);
            }
        }
        finally
        {
            if (trackedPid is int pid) ChildProcessRegistry.Forget(pid);
            process.Dispose();
        }
    }
}
