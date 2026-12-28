using Polly;
using Polly.Retry;

namespace TorVpnForWindows.Core;

/// <summary>
/// Executes synchronous and asynchronous operations through configurable Polly retry and timeout
/// pipelines, enforcing per-attempt cancellation with <see cref="Task.WaitAsync(CancellationToken)"/>.
/// </summary>
[ShowInUISection(AdvancedSection.ConnectionAndResilience, Order = 3)]
internal static class Resilience
{
    const bool IsLogEnabled = true;
    const double MinPollyTimeoutMilliseconds = 50;
    const double MaxPollyTimeoutHours = 12;
    const double MaxPollyDelayHours = 1;

    /// <summary>Maximum additional attempts for transient synchronous file or OS lock errors.</summary>
    [ShowInUI(Min = 0, Max = 10, Order = 1)]
    public static int SyncMaxRetries = 2;

    /// <summary>Initial exponential backoff delay between synchronous retries.</summary>
    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 10, Max = 5000, Order = 2)]
    public static TimeSpan SyncRetryDelay = TimeSpan.FromMilliseconds(100);

    /// <summary>Default additional retry attempts for asynchronous operations when unspecified.</summary>
    [ShowInUI(Min = 0, Max = 10, Order = 3)]
    public static int AsyncDefaultRetries = 2;

    /// <summary>Default base exponential backoff delay between asynchronous retries.</summary>
    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 20, Max = 10000, Order = 4)]
    public static TimeSpan AsyncRetryDelay = TimeSpan.FromMilliseconds(200);

    /// <summary>Default per-attempt timeout enforced on asynchronous operations.</summary>
    [ShowInUI(Min = 1, Max = 300, Order = 5)]
    public static TimeSpan DefaultAttemptTimeout = TimeSpan.FromSeconds(15);

    /// <summary>Default total time budget covering all attempts and backoff waits of an asynchronous operation.</summary>
    [ShowInUI(Min = 2, Max = 600, Order = 6)]
    public static TimeSpan DefaultTotalTimeout = TimeSpan.FromSeconds(60);

    /// <summary>
    /// Executes a replay-safe synchronous function with exponential backoff for failures matched by <paramref name="shouldRetry"/>.
    /// </summary>
    /// <typeparam name="T">Return type of <paramref name="operation"/>.</typeparam>
    /// <param name="operation">Synchronous work to run and optionally retry.</param>
    /// <param name="shouldRetry">Predicate selecting transient exceptions safe to retry.</param>
    /// <param name="operationName">Caller name logged whenever a retry is scheduled.</param>
    /// <returns>The value returned by the first successful invocation of <paramref name="operation"/>.</returns>
    public static T ExecuteResiliently<T>(
        Func<T> operation,
        Func<Exception, bool> shouldRetry,
        [CallerMemberName] string operationName = "")
    {
        ArgumentNullException.ThrowIfNull(operation);
        ArgumentNullException.ThrowIfNull(shouldRetry);

        var builder = new ResiliencePipelineBuilder();
        int retries = Math.Max(0, SyncMaxRetries);
        if (retries > 0)
        {
            builder.AddRetry(new RetryStrategyOptions
            {
                MaxRetryAttempts = retries,
                Delay = ClampPollyDelay(SyncRetryDelay),
                BackoffType = DelayBackoffType.Exponential,
                ShouldHandle = arguments => ValueTask.FromResult(
                    arguments.Outcome.Exception is Exception error && shouldRetry(error)),
                OnRetry = arguments =>
                {
                    LogSafely($"{operationName}: {arguments.Outcome.Exception}", isRun: IsLogEnabled);
                    return ValueTask.CompletedTask;
                }
            });
        }

        return builder.Build().Execute(operation);
    }

    /// <summary>
    /// Executes a replay-safe asynchronous function inside outer-total and inner-attempt timeouts,
    /// wrapping each attempt with <see cref="Task.WaitAsync(CancellationToken)"/> so unresponsive I/O cannot stall timeout enforcement.
    /// </summary>
    /// <typeparam name="T">Resolved value type of <paramref name="operation"/>.</typeparam>
    /// <param name="operation">Replay-safe asynchronous work honoring the inner attempt token.</param>
    /// <param name="shouldRetry">Predicate selecting transient exceptions safe to retry.</param>
    /// <param name="cancellationToken">Caller cancellation token that aborts retries immediately.</param>
    /// <param name="retryCount">Explicit additional attempt count, or <c>null</c> to use <see cref="AsyncDefaultRetries"/>.</param>
    /// <param name="attemptTimeout">Per-attempt time limit, or <c>null</c> to use <see cref="DefaultAttemptTimeout"/>.</param>
    /// <param name="totalTimeout">Overall pipeline time limit, or <c>null</c> to use <see cref="DefaultTotalTimeout"/>.</param>
    /// <param name="retryDelay">Initial retry backoff delay, or <c>null</c> to use <see cref="AsyncRetryDelay"/>.</param>
    /// <param name="operationName">Operation identifier recorded in attempt and retry logs.</param>
    /// <param name="logRoutineAttempts">
    /// <c>true</c> to log per-attempt start/finish records; <c>false</c> on high-frequency packet paths
    /// so only retries and abandoned-task faults are logged.
    /// </param>
    /// <returns>The value produced by the successful attempt.</returns>
    public static async Task<T> ExecuteResilientlyAsync<T>(
        Func<CancellationToken, Task<T>> operation,
        Func<Exception, bool> shouldRetry,
        CancellationToken cancellationToken = default,
        int? retryCount = null,
        TimeSpan? attemptTimeout = null,
        TimeSpan? totalTimeout = null,
        TimeSpan? retryDelay = null,
        [CallerMemberName] string operationName = "",
        bool logRoutineAttempts = true)
    {
        ArgumentNullException.ThrowIfNull(operation);
        ArgumentNullException.ThrowIfNull(shouldRetry);
        int effectiveRetries = retryCount ?? Math.Max(0, AsyncDefaultRetries);
        ArgumentOutOfRangeException.ThrowIfNegative(effectiveRetries);

        var builder = new ResiliencePipelineBuilder()
            .AddTimeout(ClampPollyTimeout(totalTimeout ?? DefaultTotalTimeout));

        if (effectiveRetries > 0)
        {
            builder.AddRetry(new RetryStrategyOptions
            {
                MaxRetryAttempts = effectiveRetries,
                Delay = ClampPollyDelay(retryDelay ?? AsyncRetryDelay),
                BackoffType = DelayBackoffType.Exponential,
                UseJitter = true,
                ShouldHandle = arguments => ValueTask.FromResult(
                    arguments.Outcome.Exception is Exception exception &&
                    (exception is not OperationCanceledException || !cancellationToken.IsCancellationRequested) &&
                    shouldRetry(exception)),
                OnRetry = arguments =>
                {
                    if (IsLogEnabled)
                    {
                        LogSafely(
                            $"operation={operationName}; state=retry-scheduled; failedAttempt={arguments.AttemptNumber + 1}; delayMs={arguments.RetryDelay.TotalMilliseconds:F3}; error={arguments.Outcome.Exception}",
                            isRun: IsLogEnabled);
                    }

                    return ValueTask.CompletedTask;
                }
            });
        }

        ResiliencePipeline pipeline = builder
            .AddTimeout(ClampPollyTimeout(attemptTimeout ?? DefaultAttemptTimeout))
            .Build();

        int attemptNumber = 0;
        Stopwatch totalStopwatch = Stopwatch.StartNew();
        try
        {
            return await pipeline.ExecuteAsync(async token =>
            {
                int attempt = ++attemptNumber;
                Stopwatch attemptStopwatch = Stopwatch.StartNew();
                bool completed = false;
                try
                {
                    if (IsLogEnabled && logRoutineAttempts)
                    {
                        LogSafely($"operation={operationName}; state=attempt-started; attempt={attempt}", isRun: IsLogEnabled);
                    }

                    Task<T> pendingTask = operation(token);
                    T result;
                    try
                    {
                        result = await pendingTask.WaitAsync(token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (token.IsCancellationRequested)
                    {
                        ObserveLateCompletion(pendingTask, operationName, attempt);
                        throw;
                    }

                    completed = true;
                    return result;
                }
                finally
                {
                    attemptStopwatch.Stop();
                    if (IsLogEnabled && logRoutineAttempts)
                    {
                        LogSafely(
                            $"operation={operationName}; state=attempt-finished; attempt={attempt}; completed={completed}; elapsedMs={attemptStopwatch.Elapsed.TotalMilliseconds:F3}",
                            isRun: IsLogEnabled);
                    }
                }
            }, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            totalStopwatch.Stop();
            if (IsLogEnabled && logRoutineAttempts)
            {
                LogSafely(
                    $"operation={operationName}; state=resilience-finished; attempts={attemptNumber}; elapsedMs={totalStopwatch.Elapsed.TotalMilliseconds:F3}",
                    isRun: IsLogEnabled);
            }
        }
    }

    /// <inheritdoc cref="ExecuteResilientlyAsync{T}(Func{CancellationToken, Task{T}}, Func{Exception, bool}, CancellationToken, int?, TimeSpan?, TimeSpan?, TimeSpan?, string, bool)"/>
    public static Task ExecuteResilientlyAsync(
        Func<CancellationToken, Task> operation,
        Func<Exception, bool> shouldRetry,
        CancellationToken cancellationToken = default,
        int? retryCount = null,
        TimeSpan? attemptTimeout = null,
        TimeSpan? totalTimeout = null,
        TimeSpan? retryDelay = null,
        [CallerMemberName] string operationName = "",
        bool logRoutineAttempts = true)
    {
        ArgumentNullException.ThrowIfNull(operation);
        return ExecuteResilientlyAsync(async token =>
        {
            await operation(token).ConfigureAwait(false);
            return true;
        }, shouldRetry, cancellationToken, retryCount, attemptTimeout, totalTimeout, retryDelay, operationName, logRoutineAttempts);
    }

    /// <summary>Clamps a timeout value into Polly's legal positive duration range.</summary>
    /// <param name="value">Requested timeout duration.</param>
    /// <returns>Clamped positive <see cref="TimeSpan"/> accepted by Polly timeout strategies.</returns>
    static TimeSpan ClampPollyTimeout(TimeSpan value) =>
        TimeSpan.FromMilliseconds(Math.Clamp(
            value.TotalMilliseconds,
            MinPollyTimeoutMilliseconds,
            TimeSpan.FromHours(MaxPollyTimeoutHours).TotalMilliseconds));

    /// <summary>Clamps a retry delay into a non-negative bounded interval.</summary>
    /// <param name="value">Requested base retry delay.</param>
    /// <returns>Clamped non-negative <see cref="TimeSpan"/> accepted by Polly retry strategies.</returns>
    static TimeSpan ClampPollyDelay(TimeSpan value) =>
        TimeSpan.FromMilliseconds(Math.Clamp(
            value.TotalMilliseconds,
            0,
            TimeSpan.FromHours(MaxPollyDelayHours).TotalMilliseconds));

    /// <summary>Observes faulted completion of an abandoned task so it never raises an unobserved task exception.</summary>
    /// <param name="pendingTask">Background task abandoned after timeout or caller cancellation.</param>
    /// <param name="operationName">Diagnostic operation name recorded if the task later faults.</param>
    /// <param name="attempt">1-based attempt number that spawned <paramref name="pendingTask"/>.</param>
    static void ObserveLateCompletion(Task pendingTask, string operationName, int attempt)
    {
        _ = pendingTask.ContinueWith(completed =>
        {
            Exception? exception = completed.Exception;
            if (IsLogEnabled)
            {
                LogSafely(
                    $"operation={operationName}; state=abandoned-task-faulted; attempt={attempt}; status={completed.Status}; error={exception}",
                    isRun: IsLogEnabled);
            }
        }, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
    }
}
