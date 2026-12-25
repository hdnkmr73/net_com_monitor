namespace NetComMonitor.Core;

public sealed class BaselineCalculator
{
    public BaselineResult Compute(
        IReadOnlyList<(DateTimeOffset StartUtc, long SentBytes, bool Gap)> intervals,
        DateTimeOffset nowUtc,
        IReadOnlyCollection<(DateTimeOffset Start, DateTimeOffset End)> unresolvedAlertWindows)
    {
        var windowStart = nowUtc - RuleCatalog.BaselineLookback;
        var currentStart = AlignFiveMinutes(nowUtc);
        var usable = new List<(DateTimeOffset Start, long Sent)>();
        foreach (var item in intervals)
        {
            if (item.Gap || item.SentBytes <= 0)
            {
                continue;
            }

            if (item.StartUtc < windowStart || item.StartUtc >= currentStart)
            {
                continue;
            }

            var end = item.StartUtc.AddMinutes(5);
            if (unresolvedAlertWindows.Any(w => item.StartUtc < w.End && end > w.Start))
            {
                continue;
            }

            usable.Add((item.StartUtc, item.SentBytes));
        }

        var days = usable.Select(u => u.Start.UtcDateTime.Date).Distinct().Count();
        if (days < 7 || usable.Count < 100)
        {
            return new BaselineResult
            {
                Established = false,
                SampleCount = usable.Count,
                DayCount = days,
                Reason = usable.Count == 0
                    ? "履歴が不足しているため通常値は未確立です。"
                    : $"通常値の学習が不足しています（欠測なし送信区間 {usable.Count} / 100、日数 {days} / 7）。"
            };
        }

        var sorted = usable.Select(u => u.Sent).OrderBy(v => v).ToList();
        var rank = (int)Math.Ceiling(0.95 * sorted.Count);
        if (rank < 1) rank = 1;
        if (rank > sorted.Count) rank = sorted.Count;
        var p95 = sorted[rank - 1];
        return new BaselineResult
        {
            Established = true,
            SampleCount = sorted.Count,
            DayCount = days,
            Percentile95 = p95
        };
    }

    public static DateTimeOffset AlignFiveMinutes(DateTimeOffset t)
    {
        var utc = t.UtcDateTime;
        var minute = utc.Minute - utc.Minute % 5;
        return new DateTimeOffset(utc.Year, utc.Month, utc.Day, utc.Hour, minute, 0, TimeSpan.Zero);
    }
}

public sealed class BaselineResult
{
    public bool Established { get; init; }
    public int SampleCount { get; init; }
    public int DayCount { get; init; }
    public long Percentile95 { get; init; }
    public string Reason { get; init; } = "";
}
