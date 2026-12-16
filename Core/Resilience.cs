using System.Diagnostics;
using System.Runtime.CompilerServices;
using Polly;
using Polly.Retry;

namespace TorVpnForWindows.Core;

/// <summary>Centralizes retries and time budgets while preserving the final failure for the outer boundary.</summary>
internal static class Resilience
{
    const bool IsLogEnabled = true;

    [ShowInUI(Min = 0, Max = 10, Order = 1)]
    public static int SyncMaxRetries = 2;

    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 10, Max = 5000, Order = 2)]
    public static TimeSpan SyncRetryDelay = TimeSpan.FromMilliseconds(100);

    [ShowInUI(Min = 0, Max = 10, Order = 3)]
    public static int AsyncDefaultRetries = 2;

    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 20, Max = 10000, Order = 4)]
    public static TimeSpan AsyncRetryDelay = TimeSpan.FromMilliseconds(200);

    [ShowInUI(Min = 1, Max = 300, Order = 5)]
    public static TimeSpan DefaultAttemptTimeout = TimeSpan.FromSeconds(15);

    [ShowInUI(Min = 2, Max = 600, Order = 6)]
    public static TimeSpan DefaultTotalTimeout = TimeSpan.FromSeconds(60);

    private static TimeSpan ClampPollyTimeout(TimeSpan value) =>
        TimeSpan.FromMilliseconds(Math.Clamp(value.TotalMilliseconds, 50, TimeSpan.FromHours(12).TotalMilliseconds));

    private static TimeSpan ClampPollyDelay(TimeSpan value) =>
        TimeSpan.FromMilliseconds(Math.Clamp(value.TotalMilliseconds, 0, TimeSpan.FromHours(1).TotalMilliseconds));

    /// <summary>Retries replay-safe synchronous operations without abandoning a partially completed write.</summary>
    public static T ExecuteResiliently<T>(Func<T> operation, Func<Exception, bool> shouldRetry,
        [CallerMemberName] string operationName = "")
    {
        var builder = new ResiliencePipelineBuilder();
        var retries = Math.Max(0, SyncMaxRetries);
        if (retries > 0)
        {
            builder.AddRetry(new RetryStrategyOptions
            {
                MaxRetryAttempts = retries,
                Delay = ClampPollyDelay(SyncRetryDelay),
                BackoffType = DelayBackoffType.Exponential,
                ShouldHandle = arguments => ValueTask.FromResult(arguments.Outcome.Exception is Exception error && shouldRetry(error)),
                OnRetry = arguments => { LogSafely($"{operationName}: {arguments.Outcome.Exception}", isRun: IsLogEnabled); return ValueTask.CompletedTask; }
            });
        }

        return builder.Build().Execute(operation);
    }

    /// <summary>Executes an operation whose explicitly selected failures are safe to retry.</summary>
    /// <typeparam name="T">The successful result type.</typeparam>
    /// <param name="operation">The replay-safe operation; it must honor the inner token and must not commit shared state after its wait is abandoned.</param>
    /// <param name="shouldRetry">Selects only failures that are temporary and safe to retry.</param>
    /// <param name="cancellationToken">The caller's cancellation request.</param>
    /// <param name="retryCount">The number of additional attempts; zero disables retry.</param>
    /// <param name="attemptTimeout">The per-attempt budget; defaults to fifteen seconds.</param>
    /// <param name="totalTimeout">The budget including attempts and waits; defaults to sixty seconds.</param>
    /// <param name="retryDelay">The base exponential retry delay; defaults to two hundred milliseconds.</param>
    /// <param name="operationName">The name recorded with each attempt.</param>
    /// <returns>The successful operation value; final failures propagate to the enclosing boundary.</returns>
    public static async Task<T> ExecuteResilientlyAsync<T>(
        Func<CancellationToken, Task<T>> operation,
        Func<Exception, bool> shouldRetry,
        CancellationToken cancellationToken = default,
        int? retryCount = null,
        TimeSpan? attemptTimeout = null,
        TimeSpan? totalTimeout = null,
        TimeSpan? retryDelay = null,
        [CallerMemberName] string operationName = "")
    {
        ArgumentNullException.ThrowIfNull(operation);
        ArgumentNullException.ThrowIfNull(shouldRetry);
        var effectiveRetries = retryCount ?? Math.Max(0, AsyncDefaultRetries);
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
                        LogSafely($"operation={operationName}; state=retry-scheduled; failedAttempt={arguments.AttemptNumber + 1}; delayMs={arguments.RetryDelay.TotalMilliseconds:F3}; error={arguments.Outcome.Exception}", isRun: IsLogEnabled);
                    return ValueTask.CompletedTask;
                }
            });
        }

        ResiliencePipeline pipeline = builder
            .AddTimeout(ClampPollyTimeout(attemptTimeout ?? DefaultAttemptTimeout))
            .Build();

        int attemptNumber = 0;
        Stopwatch total = Stopwatch.StartNew();
        try
        {
            return await pipeline.ExecuteAsync(async token =>
            {
                int attempt = ++attemptNumber;
                Stopwatch stopwatch = Stopwatch.StartNew();
                bool completed = false;
                try
                {
                    if (IsLogEnabled)
                        LogSafely($"operation={operationName}; state=attempt-started; attempt={attempt}", isRun: IsLogEnabled);
                    Task<T> pending = operation(token);
                    T result;
                    try
                    {
                        result = await pending.WaitAsync(token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (token.IsCancellationRequested)
                    {
                        ObserveLateCompletion(pending, operationName, attempt);
                        throw;
                    }
                    completed = true;
                    return result;
                }
                finally
                {
                    stopwatch.Stop();
                    if (IsLogEnabled)
                        LogSafely($"operation={operationName}; state=attempt-finished; attempt={attempt}; completed={completed}; elapsedMs={stopwatch.Elapsed.TotalMilliseconds:F3}", isRun: IsLogEnabled);
                }
            }, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            total.Stop();
            if (IsLogEnabled)
                LogSafely($"operation={operationName}; state=resilience-finished; attempts={attemptNumber}; elapsedMs={total.Elapsed.TotalMilliseconds:F3}", isRun: IsLogEnabled);
        }
    }

    /// <summary>Executes a replay-safe asynchronous action with the shared retry policy.</summary>
    /// <param name="operation">The replay-safe action, which honors the inner token and cannot commit shared state after its wait is abandoned.</param>
    /// <param name="shouldRetry">Selects only failures that are temporary and safe to retry.</param>
    /// <param name="cancellationToken">The caller's cancellation request.</param>
    /// <param name="retryCount">The number of additional attempts; zero disables retry.</param>
    /// <param name="attemptTimeout">The per-attempt budget; defaults to fifteen seconds.</param>
    /// <param name="totalTimeout">The budget including attempts and waits; defaults to sixty seconds.</param>
    /// <param name="retryDelay">The base exponential retry delay; defaults to two hundred milliseconds.</param>
    /// <param name="operationName">The name recorded with each attempt.</param>
    /// <returns>A task which completes successfully or propagates the final failure.</returns>
    public static Task ExecuteResilientlyAsync(
        Func<CancellationToken, Task> operation,
        Func<Exception, bool> shouldRetry,
        CancellationToken cancellationToken = default,
        int? retryCount = null,
        TimeSpan? attemptTimeout = null,
        TimeSpan? totalTimeout = null,
        TimeSpan? retryDelay = null,
        [CallerMemberName] string operationName = "") =>
        ExecuteResilientlyAsync(async token =>
        {
            ArgumentNullException.ThrowIfNull(operation);
            await operation(token).ConfigureAwait(false);
            return true;
        }, shouldRetry, cancellationToken, retryCount, attemptTimeout, totalTimeout, retryDelay, operationName);

    /// <summary>Observes completion of work whose caller stopped waiting, without converting it into a successful operation.</summary>
    /// <param name="pending">The task that may still be completing in isolation.</param>
    /// <param name="operationName">The operation name for the late completion record.</param>
    /// <param name="attempt">The attempt number associated with the task.</param>
    static void ObserveLateCompletion(Task pending, string operationName, int attempt)
    {
        _ = pending.ContinueWith(completed =>
        {
            Exception? exception = completed.Exception;
            if (IsLogEnabled)
                LogSafely($"operation={operationName}; state=abandoned-task-completed; attempt={attempt}; status={completed.Status}; error={exception}", isRun: IsLogEnabled);
        }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
    }
}

