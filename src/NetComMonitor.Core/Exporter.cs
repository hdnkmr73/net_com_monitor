using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace NetComMonitor.Core;

public sealed class ExportRequest
{
    public required string DestinationPath { get; init; }
    public bool Json { get; init; }
    public bool Pseudonymize { get; init; } = true;
    public DateTimeOffset? FromUtc { get; init; }
    public DateTimeOffset? ToUtc { get; init; }
}

public sealed class ExportResult
{
    public string Path { get; init; } = "";
    public int Rows { get; init; }
    public bool Pseudonymized { get; init; }
}

public static class Exporter
{
    public static string SanitizeCsv(string? value)
    {
        var text = value ?? "";
        if (text.Length > 0 && text[0] is '=' or '+' or '-' or '@' or '\t' or '\r')
        {
            text = "'" + text;
        }

        if (text.Contains('"') || text.Contains(',') || text.Contains('\n'))
        {
            text = "\"" + text.Replace("\"", "\"\"") + "\"";
        }

        return text;
    }

    public static ExportResult Export(MonitorStore store, ExportRequest request)
    {
        var flows = store.LoadFlows(request.FromUtc ?? DateTimeOffset.MinValue, request.ToUtc ?? DateTimeOffset.MaxValue);
        return Write(flows, request, store.UnprotectPath);
    }

    public static ExportResult ExportInMemory(
        IEnumerable<FlowMinute> flows,
        IEnumerable<AlertRecord> alerts,
        ExportRequest request,
        Func<string, string> unprotect)
    {
        _ = alerts;
        return Write(flows.ToList(), request, unprotect);
    }

    private static ExportResult Write(IReadOnlyList<FlowMinute> flows, ExportRequest request, Func<string, string> unprotect)
    {
        _ = unprotect;
        var ipMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string MapIp(string ip)
        {
            if (!request.Pseudonymize || string.IsNullOrEmpty(ip))
            {
                return ip;
            }

            if (!ipMap.TryGetValue(ip, out var alias))
            {
                alias = "ip-" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("ncm|" + ip)))[..8].ToLowerInvariant();
                ipMap[ip] = alias;
            }

            return alias;
        }

        string MapApp(string appId) => request.Pseudonymize ? "app-" + appId[..Math.Min(8, appId.Length)] : appId;

        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(request.DestinationPath)) ?? ".");
        if (request.Json)
        {
            var payload = flows.Select(f => new
            {
                minuteUtc = f.MinuteUtc,
                appId = MapApp(f.AppId),
                localIp = MapIp(f.LocalIp),
                localPort = f.LocalPort,
                remoteIp = MapIp(f.RemoteIp),
                remotePort = f.RemotePort,
                protocol = f.Protocol.ToString(),
                direction = f.Direction.ToString(),
                sentBytes = f.SentBytes,
                recvBytes = f.RecvBytes,
                mode = f.Mode.ToString()
            });
            File.WriteAllText(request.DestinationPath, JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true }));
        }
        else
        {
            var sb = new StringBuilder();
            sb.AppendLine("minuteUtc,appId,localIp,localPort,remoteIp,remotePort,protocol,direction,sentBytes,recvBytes,mode");
            foreach (var f in flows)
            {
                sb.Append(SanitizeCsv(f.MinuteUtc.ToString("o"))).Append(',');
                sb.Append(SanitizeCsv(MapApp(f.AppId))).Append(',');
                sb.Append(SanitizeCsv(MapIp(f.LocalIp))).Append(',');
                sb.Append(f.LocalPort).Append(',');
                sb.Append(SanitizeCsv(MapIp(f.RemoteIp))).Append(',');
                sb.Append(f.RemotePort).Append(',');
                sb.Append(f.Protocol).Append(',');
                sb.Append(f.Direction).Append(',');
                sb.Append(f.SentBytes).Append(',');
                sb.Append(f.RecvBytes).Append(',');
                sb.Append(f.Mode).AppendLine();
            }

            File.WriteAllText(request.DestinationPath, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
        }

        return new ExportResult { Path = request.DestinationPath, Rows = flows.Count, Pseudonymized = request.Pseudonymize };
    }
}
