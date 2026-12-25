namespace NetComMonitor.Core;

public sealed class AlertManager
{
    private readonly List<AlertRecord> _alerts = [];
    private readonly List<MuteRecord> _mutes = [];
    private readonly Dictionary<string, DateTimeOffset> _lastNotify = new(StringComparer.Ordinal);
    public List<string> EmittedNotifications { get; } = [];
    public bool NotificationsEnabled { get; set; } = true;
    public bool SessionLocked { get; set; }

    public IReadOnlyList<AlertRecord> Alerts => _alerts;
    public IReadOnlyList<MuteRecord> Mutes => _mutes;
    public int UnconfirmedCount => _alerts.Count(a => a.Status == AlertStatus.Unconfirmed);

    public void Load(IEnumerable<AlertRecord> alerts, IEnumerable<MuteRecord> mutes)
    {
        _alerts.Clear();
        _alerts.AddRange(alerts);
        _mutes.Clear();
        _mutes.AddRange(mutes);
    }

    public AlertRecord? Apply(RuleHit hit, string? fileSha256, DateTimeOffset nowUtc)
    {
        if (hit.Rule == RuleId.R1 && !hit.Notify)
        {
            // R1 単独は履歴のみ。通知カードは作らない。
            return RecordHistoryOnly(hit);
        }

        if (IsMuted(hit, fileSha256, nowUtc) && hit.Priority != AlertPriority.High)
        {
            return null;
        }

        var existing = _alerts.FirstOrDefault(a =>
            a.AppId == hit.AppId &&
            a.Rule == hit.Rule &&
            a.Status != AlertStatus.Confirmed &&
            nowUtc - a.LastAtUtc <= RuleCatalog.CoalesceWindow);

        var escalated = false;
        if (existing is null)
        {
            existing = new AlertRecord
            {
                AlertId = Guid.NewGuid().ToString("N"),
                AppId = hit.AppId,
                AppName = hit.AppName,
                Rule = hit.Rule,
                RuleVersion = RuleCatalog.Version,
                Priority = hit.Priority,
                Status = hit.Held ? AlertStatus.Held : AlertStatus.Unconfirmed,
                FirstAtUtc = hit.AtUtc,
                LastAtUtc = hit.AtUtc,
                Count = 1,
                ObservedValue = hit.ObservedValue,
                CompareValue = hit.CompareValue,
                Unit = hit.Unit,
                Message = hit.Message,
                EvidenceJson = System.Text.Json.JsonSerializer.Serialize(hit.Evidence),
                HeldForGap = hit.Held,
                HoldReason = hit.HoldReason
            };
            _alerts.Insert(0, existing);
        }
        else
        {
            existing.Count++;
            existing.LastAtUtc = hit.AtUtc;
            if (hit.ObservedValue > existing.ObservedValue)
            {
                existing.ObservedValue = hit.ObservedValue;
                existing.Message = hit.Message;
                existing.CompareValue = hit.CompareValue;
            }

            if (hit.Priority == AlertPriority.High && existing.Priority != AlertPriority.High)
            {
                existing.Priority = AlertPriority.High;
                escalated = true;
            }

            if (hit.Held)
            {
                existing.HeldForGap = true;
                existing.HoldReason = hit.HoldReason;
                existing.Status = AlertStatus.Held;
            }
        }

        MaybeEscalatePair(hit, nowUtc);

        if (hit.Held)
        {
            return existing;
        }

        var key = hit.AppId + "|" + hit.Rule;
        var shouldNotify = hit.Notify && (existing.Count == 1 || escalated || hit.Priority == AlertPriority.High && existing.Count == 1);
        if (escalated)
        {
            shouldNotify = true;
        }
        else if (existing.Count > 1 && hit.Priority != AlertPriority.High)
        {
            shouldNotify = false;
        }
        else if (hit.Priority == AlertPriority.High && _lastNotify.TryGetValue(key, out var last) && nowUtc - last < RuleCatalog.CoalesceWindow && !escalated && existing.Count > 1)
        {
            shouldNotify = existing.Count == 1;
        }

        if (shouldNotify && hit.Notify)
        {
            _lastNotify[key] = nowUtc;
            EmittedNotifications.Add(FormatNotification(existing, SessionLocked));
        }

        return existing;
    }

    public void Confirm(string alertId)
    {
        var a = _alerts.FirstOrDefault(x => x.AlertId == alertId);
        if (a is not null)
        {
            a.Status = AlertStatus.Confirmed;
        }
    }

    public void Hold(string alertId)
    {
        var a = _alerts.FirstOrDefault(x => x.AlertId == alertId);
        if (a is not null)
        {
            a.Status = AlertStatus.Held;
        }
    }

    public MuteRecord Mute(string appId, RuleId rule, TimeSpan duration, DateTimeOffset nowUtc, string? sha256)
    {
        if (rule == RuleId.R1)
        {
            throw new InvalidOperationException("R1 は通知対象ではないため抑制できません。");
        }

        var mute = new MuteRecord
        {
            MuteId = Guid.NewGuid().ToString("N"),
            AppId = appId,
            Rule = rule,
            UntilUtc = nowUtc.Add(duration),
            FileSha256 = sha256
        };
        _mutes.RemoveAll(m => m.AppId == appId && m.Rule == rule);
        _mutes.Add(mute);
        return mute;
    }

    public void ReleaseExpired(DateTimeOffset nowUtc, Func<string, string?> currentHash)
    {
        _mutes.RemoveAll(m =>
        {
            if (m.UntilUtc <= nowUtc)
            {
                return true;
            }

            var hash = currentHash(m.AppId);
            return m.FileSha256 is not null && hash is not null &&
                   !string.Equals(m.FileSha256, hash, StringComparison.OrdinalIgnoreCase);
        });
    }

    public string FormatNotification(AlertRecord alert, bool locked)
    {
        if (locked)
        {
            return "通信に関する通知があります。詳細はロック解除後に確認してください。";
        }

        return alert.Message;
    }

    private bool IsMuted(RuleHit hit, string? fileSha256, DateTimeOffset nowUtc)
    {
        if (hit.Priority == AlertPriority.High)
        {
            return false;
        }

        return _mutes.Any(m =>
            m.AppId == hit.AppId &&
            m.Rule == hit.Rule &&
            m.UntilUtc > nowUtc &&
            (m.FileSha256 is null || fileSha256 is null ||
             string.Equals(m.FileSha256, fileSha256, StringComparison.OrdinalIgnoreCase)));
    }

    private void MaybeEscalatePair(RuleHit hit, DateTimeOffset nowUtc)
    {
        var recent = _alerts.Where(a => a.AppId == hit.AppId && nowUtc - a.LastAtUtc <= RuleCatalog.HighCorrelationWindow).ToList();
        var hasR2 = recent.Any(a => a.Rule == RuleId.R2) || hit.Rule == RuleId.R2;
        var hasR3orR4 = recent.Any(a => a.Rule is RuleId.R3 or RuleId.R4) || hit.Rule is RuleId.R3 or RuleId.R4;
        if (!hasR2 || !hasR3orR4)
        {
            return;
        }

        foreach (var a in recent.Where(a => a.Rule is RuleId.R2 or RuleId.R3 or RuleId.R4))
        {
            if (a.Priority != AlertPriority.High)
            {
                a.Priority = AlertPriority.High;
                EmittedNotifications.Add(FormatNotification(a, SessionLocked));
            }
        }
    }

    private AlertRecord RecordHistoryOnly(RuleHit hit)
    {
        var existing = _alerts.FirstOrDefault(a => a.AppId == hit.AppId && a.Rule == RuleId.R1 && a.EvidenceJson.Contains(hit.Evidence.GetValueOrDefault("dest", "")));
        if (existing is not null)
        {
            existing.Count++;
            existing.LastAtUtc = hit.AtUtc;
            return existing;
        }

        var rec = new AlertRecord
        {
            AlertId = Guid.NewGuid().ToString("N"),
            AppId = hit.AppId,
            AppName = hit.AppName,
            Rule = RuleId.R1,
            Priority = AlertPriority.Info,
            Status = AlertStatus.Confirmed,
            FirstAtUtc = hit.AtUtc,
            LastAtUtc = hit.AtUtc,
            Count = 1,
            ObservedValue = hit.ObservedValue,
            CompareValue = hit.CompareValue,
            Unit = hit.Unit,
            Message = hit.Message,
            EvidenceJson = System.Text.Json.JsonSerializer.Serialize(hit.Evidence)
        };
        _alerts.Insert(0, rec);
        return rec;
    }
}
