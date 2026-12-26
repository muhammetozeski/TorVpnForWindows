using Windows.Win32.Foundation;

namespace TorVpnForWindows.Core;

/// <summary>
/// Performs resilient atomic file replacement (<c>&lt;target&gt;.tmp</c> followed by <see cref="File.Move(string, string, bool)"/>)
/// with optional write-through disk flushing, read-only attribute clearing, and guaranteed temporary file cleanup.
/// </summary>
public static class AtomicFile
{
    const bool IsLogEnabled = true;
    const int DefaultStreamBufferBytes = 4096;
    const string TempFileSuffix = ".tmp";
    const uint Win32ErrorCodeMask = 0xFFFFU;
    const uint Win32FacilityMask = 0xFFFF0000U;
    const uint Win32FacilityCode = 0x80070000U;

    static readonly UTF8Encoding Utf8WithoutBom = new(encoderShouldEmitUTF8Identifier: false);

    /// <summary>
    /// Checks whether <paramref name="exception"/> is a transient Win32 sharing or byte-range lock violation
    /// (<see cref="WIN32_ERROR.ERROR_SHARING_VIOLATION"/> or <see cref="WIN32_ERROR.ERROR_LOCK_VIOLATION"/>).
    /// </summary>
    /// <param name="exception">Failed file operation exception.</param>
    /// <returns><c>true</c> when retrying after a short backoff can succeed once the external handle closes.</returns>
    public static bool IsSharingViolation(Exception exception)
    {
        if (exception is not IOException)
        {
            return false;
        }

        uint hresult = (uint)exception.HResult;
        if ((hresult & Win32FacilityMask) != Win32FacilityCode)
        {
            return false;
        }

        uint win32Code = hresult & Win32ErrorCodeMask;
        return win32Code == (uint)WIN32_ERROR.ERROR_SHARING_VIOLATION ||
               win32Code == (uint)WIN32_ERROR.ERROR_LOCK_VIOLATION;
    }

    /// <summary>
    /// Checks whether <paramref name="exception"/> is a file-sharing or real-time antivirus access collision
    /// eligible for bounded retry during atomic file replacement.
    /// </summary>
    /// <param name="exception">Failed file operation exception.</param>
    /// <returns><c>true</c> for <see cref="IOException"/> or <see cref="UnauthorizedAccessException"/>.</returns>
    public static bool IsSharingOrAccessCollision(Exception exception) =>
        exception is IOException or UnauthorizedAccessException;

    /// <summary>Clears the <see cref="FileAttributes.ReadOnly"/> flag on <paramref name="path"/> when the file exists.</summary>
    /// <param name="path">Target file path to make writable before replacement or removal.</param>
    public static void ClearReadOnlyIfPresent(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                return;
            }

            FileAttributes attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReadOnly) != 0)
            {
                File.SetAttributes(path, attributes & ~FileAttributes.ReadOnly);
            }
        }
        catch
        {
            // Any genuine permission denial surfaces deterministically on the subsequent write or move.
        }
    }

    /// <summary>Atomically writes <paramref name="content"/> to <paramref name="path"/> using UTF-8 without BOM by default.</summary>
    /// <param name="path">Destination file path.</param>
    /// <param name="content">Complete text payload to persist.</param>
    /// <param name="encoding">Optional text encoding; defaults to UTF-8 without BOM.</param>
    /// <param name="writeThrough">Whether to bypass OS write caching and flush directly to physical storage.</param>
    public static void WriteAllText(string path, string content, Encoding? encoding = null, bool writeThrough = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentNullException.ThrowIfNull(content);

        Encoding activeEncoding = encoding ?? Utf8WithoutBom;
        int byteCount = activeEncoding.GetByteCount(content);
        byte[] bytes = new byte[byteCount];
        activeEncoding.GetBytes(content, bytes);
        WriteAllBytes(path, bytes, writeThrough);
    }

    /// <summary>Atomically writes <paramref name="bytes"/> to <paramref name="path"/> via a sibling temporary file.</summary>
    /// <param name="path">Destination file path.</param>
    /// <param name="bytes">Complete binary payload to persist.</param>
    /// <param name="writeThrough">Whether to open with <see cref="FileOptions.WriteThrough"/> and flush to physical disk.</param>
    public static void WriteAllBytes(string path, ReadOnlySpan<byte> bytes, bool writeThrough = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        string fullPath = Path.GetFullPath(path);
        string? directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        string tempPath = fullPath + TempFileSuffix;
        byte[] buffer = bytes.ToArray();
        FileOptions options = writeThrough ? FileOptions.WriteThrough : FileOptions.None;

        try
        {
            ExecuteResiliently(() =>
            {
                ClearReadOnlyIfPresent(tempPath);
                using (var stream = new FileStream(
                    tempPath,
                    FileMode.Create,
                    FileAccess.Write,
                    FileShare.None,
                    DefaultStreamBufferBytes,
                    options))
                {
                    stream.Write(buffer, 0, buffer.Length);
                    stream.Flush(flushToDisk: writeThrough);
                }

                ClearReadOnlyIfPresent(fullPath);
                File.Move(tempPath, fullPath, overwrite: true);
                return true;
            }, exception => !Directory.Exists(tempPath) && IsSharingOrAccessCollision(exception));
        }
        finally
        {
            TryDeleteTempFile(tempPath);
        }
    }

    /// <summary>Deletes a temporary staging file on a best-effort basis without masking prior exceptions.</summary>
    /// <param name="tempPath">Temporary file path to remove if still present.</param>
    public static void TryDeleteTempFile(string tempPath)
    {
        try
        {
            if (File.Exists(tempPath))
            {
                ClearReadOnlyIfPresent(tempPath);
                File.Delete(tempPath);
            }
        }
        catch (Exception exception)
        {
            Log($"Temporary staging file cleanup skipped for '{tempPath}' ({exception.GetType().Name})", isRun: IsLogEnabled);
        }
    }
}
