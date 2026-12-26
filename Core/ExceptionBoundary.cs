namespace TorVpnForWindows.Core;

/// <summary>Represents the terminal outcome of an operation executed inside <see cref="ExceptionBoundary"/>.</summary>
internal enum OperationStatus
{
    /// <summary>The operation exhausted its recovery paths and terminated with an unhandled error.</summary>
    Failed,

    /// <summary>The operation completed normally.</summary>
    Succeeded,

    /// <summary>The operation stopped cooperatively because the caller's cancellation token fired.</summary>
    Canceled
}

/// <summary>Carries the return value or terminal exception produced by <see cref="ExceptionBoundary"/>.</summary>
/// <typeparam name="T">Type of the value returned when <see cref="Status"/> is <see cref="OperationStatus.Succeeded"/>.</typeparam>
/// <param name="Status">Final execution status.</param>
/// <param name="Value">Produced value on success, or <c>default</c> on failure/cancellation.</param>
/// <param name="Error">Captured terminal exception on failure or cancellation, otherwise <c>null</c>.</param>
internal readonly record struct OperationResult<T>(OperationStatus Status, T? Value, Exception? Error)
{
    /// <summary>Whether <see cref="Status"/> equals <see cref="OperationStatus.Succeeded"/>.</summary>
    public bool Succeeded => Status == OperationStatus.Succeeded;
}

/// <summary>
/// Wraps top-level user actions and background tasks so unrecovered exceptions are logged with full
/// stack traces and converted into structured <see cref="OperationResult{T}"/> values.
/// </summary>
internal static class ExceptionBoundary
{
    const bool IsLogEnabled = true;
    internal static readonly Lock EmergencyLogLock = new();

    /// <summary>Executes a synchronous value-returning operation inside the final failure boundary.</summary>
    /// <typeparam name="T">Return type of <paramref name="operation"/>.</typeparam>
    /// <param name="operation">Top-level operation including any domain-specific recovery logic.</param>
    /// <param name="cancellationToken">Optional cooperative cancellation token from the caller.</param>
    /// <param name="operationName">Diagnostic operation name recorded in start/finish log lines.</param>
    /// <returns>Structured result indicating success, cancellation, or contained failure.</returns>
    public static OperationResult<T> RunSafely<T>(
        Func<T> operation,
        CancellationToken cancellationToken = default,
        [CallerMemberName] string operationName = "")
    {
        Stopwatch stopwatch = Stopwatch.StartNew();
        string operationId = Guid.NewGuid().ToString("N");
        OperationStatus status = OperationStatus.Failed;
        LogSafely($"operation={operationName}; id={operationId}; state=started", isRun: IsLogEnabled);

        try
        {
            ArgumentNullException.ThrowIfNull(operation);
            cancellationToken.ThrowIfCancellationRequested();
            T value = operation();
            status = OperationStatus.Succeeded;
            return new(OperationStatus.Succeeded, value, null);
        }
        catch (OperationCanceledException exception) when (cancellationToken.IsCancellationRequested)
        {
            status = OperationStatus.Canceled;
            LogSafely($"operation={operationName}; id={operationId}; state=canceled; error={exception}", isRun: IsLogEnabled);
            return new(OperationStatus.Canceled, default, exception);
        }
        catch (Exception exception)
        {
            LogSafely($"operation={operationName}; id={operationId}; state=failed; error={exception}", isRun: IsLogEnabled);
            return new(OperationStatus.Failed, default, exception);
        }
        finally
        {
            stopwatch.Stop();
            LogSafely($"operation={operationName}; id={operationId}; state=finished; outcome={status}; elapsedMs={stopwatch.Elapsed.TotalMilliseconds:F3}", isRun: IsLogEnabled);
        }
    }

    /// <summary>Executes a synchronous void action inside the final failure boundary.</summary>
    /// <param name="operation">Top-level action including any domain-specific recovery logic.</param>
    /// <param name="cancellationToken">Optional cooperative cancellation token from the caller.</param>
    /// <param name="operationName">Diagnostic operation name recorded in start/finish log lines.</param>
    /// <returns>Structured boolean result where <c>true</c> indicates completion without error.</returns>
    public static OperationResult<bool> RunSafely(
        Action operation,
        CancellationToken cancellationToken = default,
        [CallerMemberName] string operationName = "") =>
        RunSafely(() =>
        {
            ArgumentNullException.ThrowIfNull(operation);
            operation();
            return true;
        }, cancellationToken, operationName);

    /// <summary>Awaits an asynchronous value-returning operation inside the final failure boundary.</summary>
    /// <typeparam name="T">Resolved value type of <paramref name="operation"/>.</typeparam>
    /// <param name="operation">Asynchronous operation receiving the active cancellation token.</param>
    /// <param name="cancellationToken">Optional cooperative cancellation token from the caller.</param>
    /// <param name="operationName">Diagnostic operation name recorded in start/finish log lines.</param>
    /// <returns>Structured result indicating success, cancellation, or contained failure.</returns>
    public static async Task<OperationResult<T>> RunSafelyAsync<T>(
        Func<CancellationToken, Task<T>> operation,
        CancellationToken cancellationToken = default,
        [CallerMemberName] string operationName = "")
    {
        Stopwatch stopwatch = Stopwatch.StartNew();
        string operationId = Guid.NewGuid().ToString("N");
        OperationStatus status = OperationStatus.Failed;
        LogSafely($"operation={operationName}; id={operationId}; state=started", isRun: IsLogEnabled);

        try
        {
            ArgumentNullException.ThrowIfNull(operation);
            cancellationToken.ThrowIfCancellationRequested();
            T value = await operation(cancellationToken).ConfigureAwait(false);
            status = OperationStatus.Succeeded;
            return new(OperationStatus.Succeeded, value, null);
        }
        catch (OperationCanceledException exception) when (cancellationToken.IsCancellationRequested)
        {
            status = OperationStatus.Canceled;
            LogSafely($"operation={operationName}; id={operationId}; state=canceled; error={exception}", isRun: IsLogEnabled);
            return new(OperationStatus.Canceled, default, exception);
        }
        catch (Exception exception)
        {
            LogSafely($"operation={operationName}; id={operationId}; state=failed; error={exception}", isRun: IsLogEnabled);
            return new(OperationStatus.Failed, default, exception);
        }
        finally
        {
            stopwatch.Stop();
            LogSafely($"operation={operationName}; id={operationId}; state=finished; outcome={status}; elapsedMs={stopwatch.Elapsed.TotalMilliseconds:F3}", isRun: IsLogEnabled);
        }
    }

    /// <summary>Awaits an asynchronous task inside the final failure boundary.</summary>
    /// <param name="operation">Asynchronous action receiving the active cancellation token.</param>
    /// <param name="cancellationToken">Optional cooperative cancellation token from the caller.</param>
    /// <param name="operationName">Diagnostic operation name recorded in start/finish log lines.</param>
    /// <returns>Structured boolean result where <c>true</c> indicates completion without error.</returns>
    public static Task<OperationResult<bool>> RunSafelyAsync(
        Func<CancellationToken, Task> operation,
        CancellationToken cancellationToken = default,
        [CallerMemberName] string operationName = "") =>
        RunSafelyAsync(async token =>
        {
            ArgumentNullException.ThrowIfNull(operation);
            await operation(token).ConfigureAwait(false);
            return true;
        }, cancellationToken, operationName);

    /// <summary>
    /// Writes a diagnostic record to <see cref="Logger"/> while falling back to
    /// <see cref="AppPaths.EmergencyLogFile"/> and standard error if logging itself throws.
    /// </summary>
    /// <param name="message">Diagnostic text to record.</param>
    /// <param name="isRun">Class-level logging switch of the caller.</param>
    public static void LogSafely(string message, bool isRun = true)
    {
        if (!isRun)
        {
            return;
        }

        try
        {
            Log(message, isRun: isRun);
        }
        catch (Exception loggingException)
        {
            string emergencyMessage =
                $"{DateTimeOffset.Now:O} {message}{Environment.NewLine}Logging failure: {loggingException}{Environment.NewLine}";

            try
            {
                lock (EmergencyLogLock)
                {
                    Directory.CreateDirectory(AppPaths.LogDir);
                    File.AppendAllText(AppPaths.EmergencyLogFile, emergencyMessage, Encoding.UTF8);
                }
            }
            catch (Exception emergencyException)
            {
                try
                {
                    Console.Error.WriteLine($"{emergencyMessage}Emergency file failure: {emergencyException}");
                }
                catch
                {
                    // All sinks failed; preserve the caller's original control flow without throwing.
                }
            }
        }
    }
}
