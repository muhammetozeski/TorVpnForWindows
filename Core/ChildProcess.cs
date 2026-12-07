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
        try
        {
            if (!process.Start()) throw new IOException($"Could not start {startInfo.FileName}.");
            if (!job.Assign(process)) throw new IOException($"Could not secure helper PID {process.Id} in the application's job.");
            ChildProcessRegistry.Track(process);
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            return process;
        }
        catch
        {
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
            catch (Exception error) { Log("Failed helper startup cleanup", error, isRun: IsLogEnabled); job.TerminateAll(); }
            finally { process.Dispose(); }
            throw;
        }
    }

    /// <summary>Waits briefly for an already requested graceful shutdown, otherwise terminates the exact owned process.</summary>
    public static async Task StopAsync(JobObject job, Process? process, bool graceful = false)
    {
        if (process is null) return;
        try
        {
            if (!process.HasExited && graceful)
            {
                try { await process.WaitForExitAsync().WaitAsync(GracefulStopTimeout).ConfigureAwait(false); }
                catch (TimeoutException) { Log($"Helper PID {process.Id} did not finish its graceful shutdown", isRun: IsLogEnabled); }
            }
            if (!process.HasExited)
                await ExecuteResilientlyAsync(async token =>
                {
                    if (!process.HasExited) process.Kill(entireProcessTree: true);
                    await process.WaitForExitAsync(token).ConfigureAwait(false);
                }, error => error is System.ComponentModel.Win32Exception,
                    attemptTimeout: KillAttemptTimeout, totalTimeout: KillTotalTimeout).ConfigureAwait(false);
            ChildProcessRegistry.Forget(process.Id);
        }
        catch (Exception primaryError)
        {
            Log("Individual helper shutdown failed; terminating its owned job", primaryError, isRun: IsLogEnabled);
            try { job.TerminateAll(); await process.WaitForExitAsync().WaitAsync(JobTerminateTimeout).ConfigureAwait(false); }
            catch (Exception recoveryError) { throw new AggregateException("Helper shutdown recovery failed.", primaryError, recoveryError); }
            ChildProcessRegistry.Forget(process.Id);
        }
        finally { process.Dispose(); }
    }
}
