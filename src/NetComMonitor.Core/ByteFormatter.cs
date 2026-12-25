namespace NetComMonitor.Core;

public static class ByteFormatter
{
    public static string Mib(double bytes)
    {
        var mib = bytes / (1024d * 1024d);
        if (mib >= 10)
        {
            return $"{mib:0} MiB";
        }

        return $"{mib:0.#} MiB";
    }

    public static string Size(long? bytes)
    {
        if (bytes is null)
        {
            return "未取得";
        }

        var v = bytes.Value;
        if (v < 1024) return $"{v} B";
        if (v < 1024 * 1024) return $"{v / 1024d:0.#} KiB";
        return Mib(v);
    }
}
