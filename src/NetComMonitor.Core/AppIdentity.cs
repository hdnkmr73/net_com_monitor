using System.Security.Cryptography;
using System.Text;

namespace NetComMonitor.Core;

public static class AppIdentity
{
    public static string NormalizePath(string path)
    {
        var full = path.Replace('/', '\\').Trim();
        try
        {
            full = Path.GetFullPath(full);
        }
        catch
        {
            // keep trimmed path
        }

        return full.TrimEnd('\\').ToLowerInvariant();
    }

    public static string ComputeAppId(string normalizedPath, string sha256Hex)
    {
        var raw = normalizedPath + "|" + sha256Hex.ToLowerInvariant();
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(raw));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public static string TemporaryId(int pid, DateTimeOffset? created, DateTimeOffset observed)
    {
        var stamp = created?.UtcTicks ?? observed.UtcTicks;
        return $"tmp-{pid}-{stamp:x}";
    }

    public static string DisplayName(string? path, int pid)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return $"PID {pid}";
        }

        try
        {
            return Path.GetFileName(path);
        }
        catch
        {
            return path;
        }
    }

    public static bool IsUnderUserTemp(string? path, string userTempRoot)
    {
        if (string.IsNullOrWhiteSpace(path) || string.IsNullOrWhiteSpace(userTempRoot))
        {
            return false;
        }

        var file = NormalizePath(path);
        var root = NormalizePath(userTempRoot);
        if (!root.EndsWith('\\'))
        {
            root += "\\";
        }

        return file.StartsWith(root, StringComparison.Ordinal);
    }
}
