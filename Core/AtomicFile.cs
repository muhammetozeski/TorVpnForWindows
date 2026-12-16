using System.Text;

namespace TorVpnForWindows.Core;

/// <summary>
/// Single source of truth for resilient, atomic file replacement (<c>&lt;target&gt;.tmp</c> -&gt; <c>File.Move</c>)
/// with optional write-through disk flushing and automatic temporary-file cleanup.
/// </summary>
public static class AtomicFile
{
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    public static bool IsSharingOrAccessCollision(Exception ex) =>
        ex is IOException or UnauthorizedAccessException;

    public static void ClearReadOnlyIfPresent(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                return;
            }

            var attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReadOnly) != 0)
            {
                File.SetAttributes(path, attributes & ~FileAttributes.ReadOnly);
            }
        }
        catch
        {
            // Subsequent write or move surfaces any real permission failure.
        }
    }

    public static void WriteAllText(string path, string content, Encoding? encoding = null, bool writeThrough = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentNullException.ThrowIfNull(content);

        var activeEncoding = encoding ?? Utf8NoBom;
        var byteCount = activeEncoding.GetByteCount(content);
        var bytes = new byte[byteCount];
        activeEncoding.GetBytes(content, bytes);
        WriteAllBytes(path, bytes, writeThrough);
    }

    public static void WriteAllBytes(string path, ReadOnlySpan<byte> bytes, bool writeThrough = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var tempPath = fullPath + ".tmp";
        var buffer = bytes.ToArray();
        var options = writeThrough ? FileOptions.WriteThrough : FileOptions.None;

        try
        {
            Resilience.ExecuteResiliently(() =>
            {
                ClearReadOnlyIfPresent(tempPath);
                using (var stream = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None, bufferSize: 4096, options))
                {
                    stream.Write(buffer, 0, buffer.Length);
                    stream.Flush(flushToDisk: writeThrough);
                }

                ClearReadOnlyIfPresent(fullPath);
                File.Move(tempPath, fullPath, overwrite: true);
                return true;
            }, ex => !Directory.Exists(tempPath) && IsSharingOrAccessCollision(ex));
        }
        finally
        {
            TryDeleteTempFile(tempPath);
        }
    }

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
        catch
        {
            // Best-effort cleanup of partial temporary file.
        }
    }
}
