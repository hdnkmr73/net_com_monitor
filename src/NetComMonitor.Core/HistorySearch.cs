namespace NetComMonitor.Core;

public sealed class HistoryQuery
{
    public DateTimeOffset? FromUtc { get; set; }
    public DateTimeOffset? ToUtc { get; set; }
    public List<string> Ips { get; set; } = [];
    public List<int> Ports { get; set; } = [];
    public List<string> AppIds { get; set; } = [];
    public List<RuleId> Rules { get; set; } = [];
    public string Name { get; set; } = "";
}

public static class HistorySearch
{
    /// <summary>異なる条件は AND、同一列の複数選択は OR。</summary>
    public static IReadOnlyList<FlowMinute> Apply(IEnumerable<FlowMinute> source, HistoryQuery query)
    {
        IEnumerable<FlowMinute> q = source;
        if (query.FromUtc is not null)
        {
            q = q.Where(f => f.MinuteUtc >= query.FromUtc);
        }

        if (query.ToUtc is not null)
        {
            q = q.Where(f => f.MinuteUtc <= query.ToUtc);
        }

        if (query.Ips.Count > 0)
        {
            q = q.Where(f => query.Ips.Any(ip =>
                string.Equals(f.RemoteIp, ip, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(f.LocalIp, ip, StringComparison.OrdinalIgnoreCase)));
        }

        if (query.Ports.Count > 0)
        {
            q = q.Where(f => query.Ports.Contains(f.RemotePort) || query.Ports.Contains(f.LocalPort));
        }

        if (query.AppIds.Count > 0)
        {
            q = q.Where(f => query.AppIds.Contains(f.AppId));
        }

        return q.OrderByDescending(f => f.MinuteUtc).ToList();
    }
}
