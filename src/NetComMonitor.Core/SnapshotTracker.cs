namespace NetComMonitor.Core;

/// <summary>
/// 標準モードの一覧差分。系統が失敗した回は接続終了を保留し、前回成功時刻を残す。
/// 連続2回の正常な一覧から消えたら観測終了とする。
/// </summary>
public sealed class SnapshotTracker
{
    private readonly Dictionary<string, TrackedFlow> _flows = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> _lastSuccess = new(StringComparer.Ordinal);

    public IReadOnlyDictionary<string, DateTimeOffset> LastSuccessUtc => _lastSuccess;

    public IReadOnlyList<ConnectionObservation> Apply(SnapshotBatch batch)
    {
        foreach (var family in batch.Families)
        {
            var key = FamilyKey(family.Family, family.Protocol);
            if (!family.Succeeded)
            {
                continue;
            }

            _lastSuccess[key] = family.AttemptedAtUtc;
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var row in family.Rows)
            {
                seen.Add(row.FlowKey);
                if (_flows.TryGetValue(row.FlowKey, out var existing))
                {
                    existing.Misses = 0;
                    existing.Observation = row;
                    existing.LastSeenUtc = family.AttemptedAtUtc;
                }
                else
                {
                    _flows[row.FlowKey] = new TrackedFlow
                    {
                        Observation = row,
                        LastSeenUtc = family.AttemptedAtUtc
                    };
                }
            }

            foreach (var flow in _flows.Values.Where(f =>
                         f.Observation.Family == family.Family &&
                         f.Observation.Protocol == family.Protocol &&
                         !f.Ended))
            {
                if (seen.Contains(flow.Observation.FlowKey))
                {
                    continue;
                }

                flow.Misses++;
                if (flow.Misses >= 2)
                {
                    flow.Ended = true;
                    flow.Observation.Ended = true;
                }
            }
        }

        return CurrentRows();
    }

    public IReadOnlyList<ConnectionObservation> CurrentRows() =>
        _flows.Values.Where(f => !f.Ended).Select(f => f.Observation).ToList();

    public IReadOnlyList<string> FailureNotes(SnapshotBatch batch)
    {
        var notes = new List<string>();
        foreach (var family in batch.Families.Where(f => !f.Succeeded))
        {
            var key = FamilyKey(family.Family, family.Protocol);
            var last = _lastSuccess.TryGetValue(key, out var t) ? t.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") : "なし";
            notes.Add($"{family.Family} {family.Protocol} の一覧取得に失敗しました。前回成功: {last}。接続終了の判定を保留しています。");
        }

        return notes;
    }

    public void Reset()
    {
        _flows.Clear();
        _lastSuccess.Clear();
    }

    private static string FamilyKey(IpFamily family, TransportProtocol protocol) => $"{family}:{protocol}";

    private sealed class TrackedFlow
    {
        public required ConnectionObservation Observation { get; set; }
        public DateTimeOffset LastSeenUtc { get; set; }
        public int Misses { get; set; }
        public bool Ended { get; set; }
    }
}
