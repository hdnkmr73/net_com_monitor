namespace NetComMonitor.Core;

public sealed class MinuteAggregator
{
    private readonly Dictionary<string, SecondBucket> _seconds = new(StringComparer.Ordinal);
    private readonly List<FlowMinute> _pending = [];
    private DateTimeOffset? _openMinute;

    public int OverflowCount { get; private set; }
    public int UnknownFormatCount { get; set; }

    public void Add(NetworkEvent ev, string appId, FlowDirection direction, CollectMode mode, string localIp, int localPort, string remoteIp, int remotePort)
    {
        if (!ev.CountsTowardBytes || ev.IsRetransmitOnly)
        {
            return;
        }

        var second = TruncateSecond(ev.ObservedAtUtc);
        var key = $"{second.UtcTicks}|{appId}|{localIp}|{localPort}|{remoteIp}|{remotePort}|{ev.Protocol}|{direction}|{mode}";
        if (!_seconds.TryGetValue(key, out var bucket))
        {
            if (_seconds.Count > 200_000)
            {
                OverflowCount++;
                return;
            }

            bucket = new SecondBucket
            {
                SecondUtc = second,
                AppId = appId,
                LocalIp = localIp,
                LocalPort = localPort,
                RemoteIp = remoteIp,
                RemotePort = remotePort,
                Protocol = ev.Protocol,
                Direction = direction,
                Mode = mode
            };
            _seconds[key] = bucket;
        }

        if (ev.IsOutbound)
        {
            bucket.Sent += ev.Size;
        }
        else
        {
            bucket.Recv += ev.Size;
        }
    }

    public IReadOnlyList<FlowMinute> FlushCompleted(DateTimeOffset nowUtc)
    {
        var currentMinute = TruncateMinute(nowUtc);
        _openMinute ??= currentMinute;
        var flushed = new List<FlowMinute>();
        var doneSeconds = _seconds.Where(kv => TruncateMinute(kv.Value.SecondUtc) < currentMinute).ToList();
        foreach (var group in doneSeconds.GroupBy(kv => MinuteKey(kv.Value)))
        {
            var first = group.First().Value;
            var row = new FlowMinute
            {
                MinuteUtc = TruncateMinute(first.SecondUtc),
                AppId = first.AppId,
                LocalIp = first.LocalIp,
                LocalPort = first.LocalPort,
                RemoteIp = first.RemoteIp,
                RemotePort = first.RemotePort,
                Protocol = first.Protocol,
                Direction = first.Direction,
                Mode = first.Mode,
                SentBytes = group.Sum(g => g.Value.Sent),
                RecvBytes = group.Sum(g => g.Value.Recv)
            };
            flushed.Add(row);
            _pending.Add(row);
        }

        foreach (var kv in doneSeconds)
        {
            _seconds.Remove(kv.Key);
        }

        return flushed;
    }

    public IReadOnlyList<FlowMinute> SnapshotOpen() =>
        _seconds.Values
            .GroupBy(MinuteKey)
            .Select(g =>
            {
                var first = g.First();
                return new FlowMinute
                {
                    MinuteUtc = TruncateMinute(first.SecondUtc),
                    AppId = first.AppId,
                    LocalIp = first.LocalIp,
                    LocalPort = first.LocalPort,
                    RemoteIp = first.RemoteIp,
                    RemotePort = first.RemotePort,
                    Protocol = first.Protocol,
                    Direction = first.Direction,
                    Mode = first.Mode,
                    SentBytes = g.Sum(x => x.Sent),
                    RecvBytes = g.Sum(x => x.Recv)
                };
            })
            .Concat(_pending)
            .ToList();

    public (long Sent, long Recv) Totals()
    {
        long sent = 0, recv = 0;
        foreach (var s in _seconds.Values)
        {
            sent += s.Sent;
            recv += s.Recv;
        }

        foreach (var p in _pending)
        {
            sent += p.SentBytes;
            recv += p.RecvBytes;
        }

        return (sent, recv);
    }

    public void ClearPendingCommitted() => _pending.Clear();

    public static DateTimeOffset TruncateMinute(DateTimeOffset t) =>
        new(t.UtcDateTime.Year, t.UtcDateTime.Month, t.UtcDateTime.Day, t.UtcDateTime.Hour, t.UtcDateTime.Minute, 0, TimeSpan.Zero);

    public static DateTimeOffset TruncateSecond(DateTimeOffset t) =>
        new(t.UtcDateTime.Year, t.UtcDateTime.Month, t.UtcDateTime.Day, t.UtcDateTime.Hour, t.UtcDateTime.Minute, t.UtcDateTime.Second, TimeSpan.Zero);

    private static string MinuteKey(SecondBucket b) =>
        $"{TruncateMinute(b.SecondUtc).UtcTicks}|{b.AppId}|{b.LocalIp}|{b.LocalPort}|{b.RemoteIp}|{b.RemotePort}|{b.Protocol}|{b.Direction}|{b.Mode}";

    private sealed class SecondBucket
    {
        public DateTimeOffset SecondUtc { get; init; }
        public string AppId { get; init; } = "";
        public string LocalIp { get; init; } = "";
        public int LocalPort { get; init; }
        public string RemoteIp { get; init; } = "";
        public int RemotePort { get; init; }
        public TransportProtocol Protocol { get; init; }
        public FlowDirection Direction { get; init; }
        public CollectMode Mode { get; init; }
        public long Sent { get; set; }
        public long Recv { get; set; }
    }
}
