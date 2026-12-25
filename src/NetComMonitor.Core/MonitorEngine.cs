namespace NetComMonitor.Core;

public sealed class EngineOptions
{
    public string CurrentUserSid { get; set; } = "S-1-5-21-local";
    public string UserTempRoot { get; set; } = Path.Combine(Path.GetTempPath(), "user-temp");
    public IReadOnlyList<string> InternalRanges { get; set; } = [];
    public string OsBuild { get; set; } = "";
}

public interface IProcessLookup
{
    ProcessIdentity Resolve(int pid, DateTimeOffset observedAtUtc);
}

public sealed class MonitorEngine
{
    private readonly EngineOptions _options;
    private readonly AddressClassifier _classifier = new();
    private readonly SnapshotTracker _tracker = new();
    private readonly MinuteAggregator _aggregator = new();
    private readonly BaselineCalculator _baseline = new();
    private readonly AlertManager _alerts = new();
    private readonly List<CoverageRecord> _coverage = [];
    private readonly List<FlowMinute> _flows = [];
    private readonly Dictionary<string, AppRecord> _apps = new(StringComparer.Ordinal);
    private readonly HashSet<string> _seenDest = new(StringComparer.Ordinal);
    private readonly List<ConnectStamp> _connects = [];
    private readonly List<(DateTimeOffset At, string AppId, long Bytes)> _sends = [];
    private readonly Dictionary<int, ProcessIdentity> _pidCache = [];
    private readonly List<string> _gapNotes = [];
    private DateTimeOffset? _coverageStart;
    private CollectMode _mode = CollectMode.Standard;
    private string? _degradeReason;
    private DateTimeOffset? _lastUpdate;
    private DateTimeOffset? _lastR3Eval;
    private DateTimeOffset? _lastR4Eval;
    private bool _gapOpen;
    private int _unattributed;
    private bool _historyInsufficient = true;

    public MonitorEngine(EngineOptions options, MonitorStore? store = null)
    {
        _options = options;
        Store = store;
        _classifier.SetInternalRanges(options.InternalRanges);
        if (store is not null)
        {
            store.Open();
            _alerts.Load(store.LoadAlerts(), store.LoadMutes());
            foreach (var app in store.LoadApps())
            {
                _apps[app.AppId] = app;
            }

            foreach (var flow in store.LoadFlows(DateTimeOffset.UtcNow - RuleCatalog.HistoryLookback, DateTimeOffset.UtcNow))
            {
                _flows.Add(flow);
                RememberDest(flow);
            }

            _coverage.AddRange(store.LoadCoverage(DateTimeOffset.UtcNow.AddDays(-90), DateTimeOffset.UtcNow));
            _historyInsufficient = store.CountFlows() == 0;
        }
    }

    public MonitorStore? Store { get; }
    public AlertManager Alerts => _alerts;
    public CollectMode Mode => _mode;
    public MinuteAggregator Aggregator => _aggregator;
    public IReadOnlyList<FlowMinute> Flows => _flows;
    public IReadOnlyList<CoverageRecord> Coverage => _coverage;
    public AddressClassifier Classifier => _classifier;
    public string? DegradationReason => _degradeReason;
    public int UnknownFormatCount { get; private set; }
    public bool StorageFault { get; private set; }

    public void Start(DateTimeOffset nowUtc, CollectMode mode)
    {
        _mode = mode;
        _coverageStart = nowUtc;
        _gapOpen = false;
    }

    public void Stop(DateTimeOffset nowUtc, string reason)
    {
        CloseCoverage(nowUtc, reason, dropped: 0);
        _tracker.Reset();
    }

    public void NoteGap(DateTimeOffset startUtc, DateTimeOffset endUtc, string reason, int dropped = 0)
    {
        var rec = new CoverageRecord
        {
            StartUtc = startUtc,
            EndUtc = endUtc,
            Mode = _mode,
            DroppedEvents = dropped,
            Reason = reason,
            OsBuild = _options.OsBuild
        };
        _coverage.Add(rec);
        _gapNotes.Add($"{startUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} 〜 {endUtc.ToLocalTime():HH:mm:ss} {reason}");
        TryStore(() => Store?.InsertCoverage(rec));
        _gapOpen = true;
    }

    public void ResumeAfterGap(DateTimeOffset nowUtc)
    {
        _coverageStart = nowUtc;
        _gapOpen = false;
    }

    public bool TryEnableDetailed(DateTimeOffset nowUtc, bool serviceAvailable, string? failureReason)
    {
        if (serviceAvailable)
        {
            if (_mode != CollectMode.Detailed)
            {
                CloseCoverage(nowUtc, "方式切替", 0);
                _mode = CollectMode.Detailed;
                _degradeReason = null;
                _coverageStart = nowUtc;
            }

            return true;
        }

        if (_mode == CollectMode.Detailed)
        {
            CloseCoverage(nowUtc, "詳細モード縮退", 0);
        }

        _mode = CollectMode.Standard;
        _degradeReason = failureReason ?? "詳細収集サービスを開始できませんでした。標準モードに戻しました。";
        _coverageStart ??= nowUtc;
        return false;
    }

    public IReadOnlyList<string> DisabledRules =>
        _mode == CollectMode.Standard ? ["R3", "R4"] : [];

    public void ApplySnapshot(SnapshotBatch batch, IProcessLookup lookup)
    {
        _lastUpdate = batch.CapturedAtUtc;
        foreach (var note in _tracker.FailureNotes(batch))
        {
            if (!_gapNotes.Contains(note))
            {
                _gapNotes.Add(note);
            }
        }

        var rows = _tracker.Apply(batch);
        foreach (var row in rows)
        {
            row.Process = Resolve(lookup, row.Pid, batch.CapturedAtUtc);
            if (row.Process.Attribution != AttributionStatus.Owned)
            {
                _unattributed++;
            }
            else
            {
                TouchApp(row.Process, batch.CapturedAtUtc);
                MaybeR1R2FromSnapshot(row, batch.CapturedAtUtc);
            }
        }

        EvaluateR4(batch.CapturedAtUtc);
        EvaluateR3IfDue(batch.CapturedAtUtc);
        PersistMinute(batch.CapturedAtUtc);
        _alerts.ReleaseExpired(batch.CapturedAtUtc, id => _apps.TryGetValue(id, out var a) ? a.Sha256 : null);
    }

    public void ApplyDetailedEvent(NetworkEvent ev, IProcessLookup lookup, bool hasGap)
    {
        if (ev.Kind == NetworkEventKind.Unknown)
        {
            UnknownFormatCount++;
            return;
        }

        var identity = Resolve(lookup, ev.Pid, ev.ObservedAtUtc);
        if (identity.Attribution != AttributionStatus.Owned)
        {
            _unattributed++;
            return;
        }

        TouchApp(identity, ev.ObservedAtUtc);

        var outbound = ev.IsOutbound || ev.Kind is NetworkEventKind.TcpConnect or NetworkEventKind.TcpReconnect;
        var localIp = outbound || ev.Kind is NetworkEventKind.TcpAccept ? ev.SourceIp : ev.DestIp;
        var localPort = outbound || ev.Kind is NetworkEventKind.TcpAccept ? ev.SourcePort : ev.DestPort;
        var remoteIp = outbound || ev.Kind is NetworkEventKind.TcpAccept ? ev.DestIp : ev.SourceIp;
        var remotePort = outbound || ev.Kind is NetworkEventKind.TcpAccept ? ev.DestPort : ev.SourcePort;
        if (ev.Kind is NetworkEventKind.TcpAccept)
        {
            localIp = ev.DestIp;
            localPort = ev.DestPort;
            remoteIp = ev.SourceIp;
            remotePort = ev.SourcePort;
        }

        var direction = ev.Kind switch
        {
            NetworkEventKind.TcpConnect => FlowDirection.Outbound,
            NetworkEventKind.TcpAccept => FlowDirection.Inbound,
            NetworkEventKind.TcpSend or NetworkEventKind.UdpSend => FlowDirection.Outbound,
            NetworkEventKind.TcpRecv or NetworkEventKind.UdpRecv => FlowDirection.Inbound,
            _ => FlowDirection.Unknown
        };

        if (ev.CountsTowardBytes)
        {
            _aggregator.Add(ev, identity.AppId, direction, CollectMode.Detailed, localIp, localPort, remoteIp, remotePort);
            if (ev.IsOutbound && _classifier.IsExternal(remoteIp))
            {
                _sends.Add((ev.ObservedAtUtc, identity.AppId, ev.Size));
            }
        }

        if (ev.IsTcpConnectStart)
        {
            _connects.Add(new ConnectStamp(ev.ObservedAtUtc, identity.AppId, remoteIp, identity));
        }

        var destKey = DestKey(identity.AppId, remoteIp, remotePort, ev.Protocol);
        var first = !_seenDest.Contains(destKey);
        RememberDestKey(destKey);

        if (!hasGap && !_gapOpen)
        {
            EvaluateR1R2(identity, remoteIp, remotePort, ev.Protocol, ev.ObservedAtUtc, first, detailed: true, connectedTcp: ev.Protocol == TransportProtocol.Tcp);
        }

        _lastUpdate = ev.ObservedAtUtc;
        EvaluateR4(ev.ObservedAtUtc);
        EvaluateR3IfDue(ev.ObservedAtUtc);
        PersistMinute(ev.ObservedAtUtc);
    }

    public void NoteUnknownFormat() => UnknownFormatCount++;

    public void ReplayEvents(IEnumerable<NetworkEvent> events, IProcessLookup lookup, bool gap)
    {
        foreach (var ev in events)
        {
            ApplyDetailedEvent(ev, lookup, gap);
        }
    }

    public EngineSnapshot CaptureView()
    {
        var now = _lastUpdate ?? DateTimeOffset.UtcNow;
        var hourStart = MinuteAggregator.TruncateMinute(now.AddHours(-1));
        var hourly = new List<(DateTimeOffset, long?, long?)>();
        for (var t = hourStart; t <= now; t = t.AddMinutes(1))
        {
            if (_coverage.Any(c => c.Reason.Contains("停止") || c.Reason.Contains("欠") || c.DroppedEvents > 0) &&
                _coverage.Any(c => t >= c.StartUtc && t < c.EndUtc && (c.DroppedEvents > 0 || c.Reason.Contains("停止") || c.Reason.Contains("欠測") || c.Reason.Contains("休止"))))
            {
                hourly.Add((t, null, null));
                continue;
            }

            var slice = _flows.Where(f => f.MinuteUtc == t).ToList();
            var open = _aggregator.SnapshotOpen().Where(f => f.MinuteUtc == t).ToList();
            if (slice.Count == 0 && open.Count == 0 && _mode == CollectMode.Standard)
            {
                hourly.Add((t, null, null));
            }
            else
            {
                hourly.Add((t, slice.Sum(s => s.SentBytes) + open.Sum(s => s.SentBytes), slice.Sum(s => s.RecvBytes) + open.Sum(s => s.RecvBytes)));
            }
        }

        return new EngineSnapshot
        {
            Mode = _mode,
            LastUpdateUtc = _lastUpdate,
            DegradationReason = _degradeReason,
            DisabledRules = DisabledRules.ToList(),
            UnconfirmedCount = _alerts.UnconfirmedCount,
            UnattributedCount = _unattributed,
            GapNotes = _gapNotes.TakeLast(20).ToList(),
            Current = OverlayRecentBytes(_tracker.CurrentRows()),
            Alerts = _alerts.Alerts.ToList(),
            HourlyTraffic = hourly,
            HistoryNote = _historyInsufficient ? "履歴が不足しているため、初見判定の精度は限定的です。" : "",
            StorageFault = StorageFault
        };
    }

    private List<ConnectionObservation> OverlayRecentBytes(IReadOnlyList<ConnectionObservation> rows)
    {
        if (_mode != CollectMode.Detailed)
        {
            return rows.ToList();
        }

        var recent = _flows.Concat(_aggregator.SnapshotOpen())
            .Where(f => f.MinuteUtc >= DateTimeOffset.UtcNow.AddMinutes(-5))
            .ToList();
        var result = new List<ConnectionObservation>();
        foreach (var row in rows)
        {
            if (row.Kind == FlowKind.UdpLocal)
            {
                result.Add(row);
                continue;
            }

            var match = recent.Where(f =>
                f.LocalIp == row.LocalIp && f.LocalPort == row.LocalPort &&
                f.RemoteIp == (row.RemoteIp ?? "") && f.RemotePort == (row.RemotePort ?? 0)).ToList();
            result.Add(new ConnectionObservation
            {
                ObservedAtUtc = row.ObservedAtUtc,
                Kind = row.Kind,
                Protocol = row.Protocol,
                Family = row.Family,
                LocalIp = row.LocalIp,
                LocalPort = row.LocalPort,
                RemoteIp = row.RemoteIp,
                RemotePort = row.RemotePort,
                TcpState = row.TcpState,
                Pid = row.Pid,
                Direction = row.Direction,
                SentBytes = match.Count == 0 ? row.SentBytes : match.Sum(m => m.SentBytes),
                RecvBytes = match.Count == 0 ? row.RecvBytes : match.Sum(m => m.RecvBytes),
                Source = row.Source,
                Process = row.Process,
                Ended = row.Ended
            });
        }

        return result;
    }

    public IReadOnlyList<FlowMinute> Search(HistoryQuery query) =>
        HistorySearch.Apply(_flows.Concat(_aggregator.SnapshotOpen()), query);

    public void DeleteHistory(DateTimeOffset fromUtc, DateTimeOffset toUtc)
    {
        _flows.RemoveAll(f => f.MinuteUtc >= fromUtc && f.MinuteUtc <= toUtc);
        Store?.DeleteFlows(fromUtc, toUtc);
        _seenDest.Clear();
        foreach (var f in _flows)
        {
            RememberDest(f);
        }

        _historyInsufficient = _flows.Count == 0;
    }

    public ExportResult Export(ExportRequest request) =>
        Store is null
            ? Exporter.ExportInMemory(_flows, _alerts.Alerts, request, path => path)
            : Exporter.Export(Store, request);

    private void MaybeR1R2FromSnapshot(ConnectionObservation row, DateTimeOffset at)
    {
        if (row.Kind != FlowKind.TcpConnection || row.Process is null)
        {
            return;
        }

        if (!string.Equals(row.TcpState, "ESTABLISHED", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(row.TcpState, "接続済み", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (_classifier.IsHold(row.RemoteIp))
        {
            return;
        }

        var destKey = DestKey(row.Process.AppId, row.RemoteIp ?? "", row.RemotePort ?? 0, row.Protocol);
        var first = !_seenDest.Contains(destKey);
        RememberDestKey(destKey);
        EvaluateR1R2(row.Process, row.RemoteIp ?? "", row.RemotePort ?? 0, row.Protocol, at, first, detailed: false, connectedTcp: true);
    }

    private void EvaluateR1R2(
        ProcessIdentity identity,
        string remoteIp,
        int remotePort,
        TransportProtocol protocol,
        DateTimeOffset at,
        bool first,
        bool detailed,
        bool connectedTcp)
    {
        if (identity.Attribution != AttributionStatus.Owned)
        {
            HoldAll(identity, at, "本人のアプリと確認できないため判定を保留しました。");
            return;
        }

        if (_classifier.IsHold(remoteIp))
        {
            return;
        }

        if (!_classifier.IsExternal(remoteIp))
        {
            return;
        }

        if (first && (detailed || connectedTcp))
        {
            var hit = new RuleHit
            {
                Rule = RuleId.R1,
                AppId = identity.AppId,
                AppName = identity.DisplayName,
                AtUtc = at,
                ObservedValue = 1,
                CompareValue = 0,
                Unit = "初見",
                Priority = AlertPriority.Info,
                Notify = false,
                Message = $"アプリ {identity.DisplayName} が外部宛先を初めて観測しました。単独では通知しません。",
                Evidence = new Dictionary<string, string>
                {
                    ["dest"] = remoteIp,
                    ["port"] = remotePort.ToString(),
                    ["protocol"] = protocol.ToString(),
                    ["history"] = _historyInsufficient ? "履歴不足" : "30日履歴に同一組なし"
                }
            };
            _alerts.Apply(hit, identity.Sha256, at);
            PersistAlert();
        }

        if (AppIdentity.IsUnderUserTemp(identity.ImagePath, _options.UserTempRoot))
        {
            if (identity.Signature == SignatureState.Unverifiable || identity.Signature == SignatureState.Unknown)
            {
                // 検証不能は署名なしに変換しない
                return;
            }

            if (identity.Signature == SignatureState.Unsigned)
            {
                var hit = new RuleHit
                {
                    Rule = RuleId.R2,
                    AppId = identity.AppId,
                    AppName = identity.DisplayName,
                    AtUtc = at,
                    ObservedValue = 1,
                    CompareValue = 0,
                    Unit = "署名なし",
                    Priority = AlertPriority.Attention,
                    Notify = true,
                    Message = $"一時フォルダーの実行ファイル {identity.DisplayName} に埋め込み署名がなく、外部宛先への通信を観測しました。署名の有無だけでは安全性を断定しません。",
                    Evidence = new Dictionary<string, string>
                    {
                        ["path"] = identity.ImagePath ?? "",
                        ["signature"] = "Unsigned",
                        ["dest"] = remoteIp
                    }
                };
                if (!identity.HashFailed)
                {
                    _alerts.Apply(hit, identity.Sha256, at);
                    PersistAlert();
                }
            }
        }
    }

    private void EvaluateR3IfDue(DateTimeOffset now)
    {
        if (_mode != CollectMode.Detailed)
        {
            return;
        }

        if (_lastR3Eval is not null && now - _lastR3Eval < TimeSpan.FromMinutes(1))
        {
            return;
        }

        _lastR3Eval = now;
        var windowStart = now - TimeSpan.FromMinutes(5);
        if (HasGap(windowStart, now))
        {
            return;
        }

        foreach (var appId in _sends.Select(s => s.AppId).Distinct())
        {
            var sent = _sends.Where(s => s.AppId == appId && s.At > windowStart && s.At <= now).Sum(s => s.Bytes);
            if (sent <= 0)
            {
                continue;
            }

            var intervals = BuildFiveMinuteIntervals(appId, now);
            var unresolved = _alerts.Alerts
                .Where(a => a.AppId == appId && a.Rule == RuleId.R3 && a.Status != AlertStatus.Confirmed)
                .Select(a => (a.FirstAtUtc, a.LastAtUtc.AddMinutes(5)))
                .ToList();
            var baseline = _baseline.Compute(intervals, now, unresolved);
            var app = _apps.GetValueOrDefault(appId);
            var name = app?.DisplayName ?? appId;
            bool fire;
            double compare;
            string message;
            if (!baseline.Established)
            {
                fire = sent >= RuleCatalog.R3UnbaselinedBytes;
                compare = RuleCatalog.R3UnbaselinedBytes;
                message = $"外部への送信量が増えました。直近5分で{ByteFormatter.Mib(sent)}、基準未確立時の目安は{ByteFormatter.Mib(compare)}です。送信したアプリを確認してください。";
            }
            else
            {
                compare = baseline.Percentile95;
                fire = sent >= RuleCatalog.R3MinSendBytes && sent >= baseline.Percentile95 * RuleCatalog.R3Multiplier;
                message = $"外部への送信量が増えました。直近5分で{ByteFormatter.Mib(sent)}、通常の上限目安は{ByteFormatter.Mib(compare)}です。送信したアプリを確認してください。";
            }

            if (!fire)
            {
                continue;
            }

            var identityHashFailed = app?.TemporaryId == true;
            if (identityHashFailed)
            {
                continue;
            }

            var hit = new RuleHit
            {
                Rule = RuleId.R3,
                AppId = appId,
                AppName = name,
                AtUtc = now,
                ObservedValue = sent,
                CompareValue = compare,
                Unit = "bytes",
                Priority = AlertPriority.Attention,
                Notify = true,
                Message = message,
                Evidence = new Dictionary<string, string>
                {
                    ["sentBytes"] = sent.ToString(),
                    ["baseline"] = baseline.Established ? baseline.Percentile95.ToString() : "未確立",
                    ["samples"] = baseline.SampleCount.ToString(),
                    ["ruleVersion"] = RuleCatalog.Version.ToString()
                }
            };
            _alerts.Apply(hit, app?.Sha256, now);
            PersistAlert();
        }
    }

    public void EvaluateR3ForTest(DateTimeOffset now, string appId, long sentBytes, long? forcedBaseline)
    {
        _mode = CollectMode.Detailed;
        _lastR3Eval = null;
        _sends.RemoveAll(s => s.AppId == appId);
        _sends.Add((now, appId, sentBytes));
        if (forcedBaseline is not null)
        {
            // 試験用に基準を満たす区間を投入
            SeedBaseline(appId, now, forcedBaseline.Value);
        }

        EvaluateR3IfDue(now.AddMinutes(1));
    }

    public void SeedBaseline(string appId, DateTimeOffset now, long perInterval)
    {
        var start = BaselineCalculator.AlignFiveMinutes(now).AddDays(-14);
        for (var i = 0; i < 14 * 24 * 12; i++)
        {
            var t = start.AddMinutes(i * 5);
            if (t >= BaselineCalculator.AlignFiveMinutes(now))
            {
                break;
            }

            _flows.Add(new FlowMinute
            {
                MinuteUtc = t,
                AppId = appId,
                RemoteIp = "8.8.8.8",
                RemotePort = 443,
                Protocol = TransportProtocol.Tcp,
                Direction = FlowDirection.Outbound,
                SentBytes = perInterval,
                RecvBytes = 0,
                Mode = CollectMode.Detailed
            });
        }
    }

    private void EvaluateR4(DateTimeOffset now)
    {
        if (_mode != CollectMode.Detailed)
        {
            return;
        }

        if (_lastR4Eval is not null && now - _lastR4Eval < TimeSpan.FromSeconds(1))
        {
            return;
        }

        _lastR4Eval = now;
        _connects.RemoveAll(c => now - c.At > TimeSpan.FromMinutes(2));
        if (HasGap(now - RuleCatalog.R4Window, now))
        {
            return;
        }

        foreach (var group in _connects.Where(c => now - c.At <= RuleCatalog.R4Window).GroupBy(c => c.AppId))
        {
            var ips = group.Select(g => g.RemoteIp).Where(ip => _classifier.IsExternal(ip)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (ips.Count < RuleCatalog.R4DistinctIpThreshold)
            {
                continue;
            }

            var identity = group.First().Identity;
            if (identity.HashFailed)
            {
                continue;
            }

            var hit = new RuleHit
            {
                Rule = RuleId.R4,
                AppId = group.Key,
                AppName = identity.DisplayName,
                AtUtc = now,
                ObservedValue = ips.Count,
                CompareValue = RuleCatalog.R4DistinctIpThreshold,
                Unit = "IP",
                Priority = AlertPriority.Attention,
                Notify = true,
                Message = $"短時間に多数の外部IPへ接続を開始しました。直近60秒で{ips.Count}件です。接続したアプリを確認してください。",
                Evidence = new Dictionary<string, string>
                {
                    ["distinctIps"] = ips.Count.ToString(),
                    ["window"] = "60s",
                    ["ruleVersion"] = RuleCatalog.Version.ToString()
                }
            };
            _alerts.Apply(hit, identity.Sha256, now);
            PersistAlert();
        }
    }

    public void ForceR4(DateTimeOffset now) 
    {
        _lastR4Eval = null;
        EvaluateR4(now);
    }

    private List<(DateTimeOffset StartUtc, long SentBytes, bool Gap)> BuildFiveMinuteIntervals(string appId, DateTimeOffset now)
    {
        var list = new List<(DateTimeOffset, long, bool)>();
        var start = now.AddDays(-14);
        var aligned = BaselineCalculator.AlignFiveMinutes(start);
        var end = BaselineCalculator.AlignFiveMinutes(now);
        for (var t = aligned; t < end; t = t.AddMinutes(5))
        {
            var next = t.AddMinutes(5);
            var sent = _flows.Where(f => f.AppId == appId && f.MinuteUtc >= t && f.MinuteUtc < next).Sum(f => f.SentBytes);
            var gap = HasGap(t, next);
            list.Add((t, sent, gap));
        }

        return list;
    }

    private bool HasGap(DateTimeOffset from, DateTimeOffset to) =>
        _coverage.Any(c => c.StartUtc < to && c.EndUtc > from && (c.DroppedEvents > 0 || c.Reason.Contains("欠") || c.Reason.Contains("停止") || c.Reason.Contains("休止") || c.Reason.Contains("失敗")));

    private ProcessIdentity Resolve(IProcessLookup lookup, int pid, DateTimeOffset at)
    {
        var identity = lookup.Resolve(pid, at);
        if (_pidCache.TryGetValue(pid, out var prev) &&
            prev.CreateTimeUtc is not null &&
            identity.CreateTimeUtc is not null &&
            prev.CreateTimeUtc != identity.CreateTimeUtc)
        {
            identity = new ProcessIdentity
            {
                Pid = pid,
                CreateTimeUtc = identity.CreateTimeUtc,
                ImagePath = identity.ImagePath,
                OwnerSid = identity.OwnerSid,
                Sha256 = identity.Sha256,
                Signature = identity.Signature,
                Attribution = identity.Attribution == AttributionStatus.Owned ? AttributionStatus.Owned : identity.Attribution,
                AppId = identity.AppId,
                HashFailed = identity.HashFailed,
                DisplayName = identity.DisplayName
            };
        }

        if (identity.CreateTimeUtc is not null && _pidCache.TryGetValue(pid, out var cached) &&
            cached.CreateTimeUtc is not null && cached.CreateTimeUtc != identity.CreateTimeUtc &&
            cached.AppId != identity.AppId)
        {
            // PID 再利用。別プロセスとして扱う。
        }

        _pidCache[pid] = identity;
        if (identity.OwnerSid is not null &&
            !string.Equals(identity.OwnerSid, _options.CurrentUserSid, StringComparison.OrdinalIgnoreCase))
        {
            return CloneAttribution(identity, AttributionStatus.OtherUser);
        }

        if (identity.Attribution is AttributionStatus.Exited or AttributionStatus.AccessDenied or AttributionStatus.Unknown)
        {
            return identity;
        }

        return identity;
    }

    private static ProcessIdentity CloneAttribution(ProcessIdentity identity, AttributionStatus status) => new()
    {
        Pid = identity.Pid,
        CreateTimeUtc = identity.CreateTimeUtc,
        ImagePath = identity.ImagePath,
        OwnerSid = identity.OwnerSid,
        Sha256 = identity.Sha256,
        Signature = identity.Signature,
        Attribution = status,
        AppId = identity.AppId,
        HashFailed = identity.HashFailed,
        DisplayName = identity.DisplayName
    };

    private void TouchApp(ProcessIdentity identity, DateTimeOffset at)
    {
        if (!_apps.TryGetValue(identity.AppId, out var app))
        {
            app = new AppRecord
            {
                AppId = identity.AppId,
                ProtectedPath = identity.ImagePath ?? "",
                Sha256 = identity.Sha256,
                Signature = identity.Signature,
                FirstSeenUtc = at,
                LastSeenUtc = at,
                DisplayName = identity.DisplayName,
                TemporaryId = identity.HashFailed
            };
            _apps[identity.AppId] = app;
            TryStore(() => Store?.UpsertApp(app));
        }
        else
        {
            app.LastSeenUtc = at;
            app.Signature = identity.Signature;
        }
    }

    private void HoldAll(ProcessIdentity identity, DateTimeOffset at, string reason)
    {
        // 保留は通知せず件数にも誤帰属しない。未確定として残す場合のみ。
        _ = identity;
        _ = at;
        _ = reason;
    }

    private void RememberDest(FlowMinute flow) =>
        RememberDestKey(DestKey(flow.AppId, flow.RemoteIp, flow.RemotePort, flow.Protocol));

    private void RememberDestKey(string key)
    {
        _seenDest.Add(key);
        if (_seenDest.Count > 0)
        {
            _historyInsufficient = false;
        }
    }

    private static string DestKey(string appId, string ip, int port, TransportProtocol protocol) =>
        $"{appId}|{ip}|{port}|{protocol}";

    private void PersistMinute(DateTimeOffset now)
    {
        var flushed = _aggregator.FlushCompleted(now);
        foreach (var row in flushed)
        {
            _flows.Add(row);
            TryStore(() => Store?.InsertFlow(row));
        }

        _aggregator.ClearPendingCommitted();
        TryStore(() => Store?.EnforceRetention(now));
        TryStore(() => Store?.PruneIfNearLimit());
    }

    private void PersistAlert()
    {
        foreach (var alert in _alerts.Alerts)
        {
            TryStore(() => Store?.UpsertAlert(alert));
        }
    }

    private void CloseCoverage(DateTimeOffset now, string reason, int dropped)
    {
        if (_coverageStart is null)
        {
            return;
        }

        var rec = new CoverageRecord
        {
            StartUtc = _coverageStart.Value,
            EndUtc = now,
            Mode = _mode,
            DroppedEvents = dropped,
            Reason = reason,
            OsBuild = _options.OsBuild
        };
        _coverage.Add(rec);
        TryStore(() => Store?.InsertCoverage(rec));
        _coverageStart = null;
    }

    private void TryStore(Action action)
    {
        if (Store is null || StorageFault)
        {
            return;
        }

        try
        {
            action();
        }
        catch (Exception)
        {
            StorageFault = true;
        }
    }

    private readonly record struct ConnectStamp(DateTimeOffset At, string AppId, string RemoteIp, ProcessIdentity Identity);
}

public sealed class MapProcessLookup : IProcessLookup
{
    private readonly Dictionary<int, ProcessIdentity> _map;

    public MapProcessLookup(Dictionary<int, ProcessIdentity> map) => _map = map;

    public ProcessIdentity Resolve(int pid, DateTimeOffset observedAtUtc) =>
        _map.TryGetValue(pid, out var id)
            ? id
            : new ProcessIdentity
            {
                Pid = pid,
                Attribution = AttributionStatus.Unknown,
                AppId = AppIdentity.TemporaryId(pid, null, observedAtUtc),
                DisplayName = $"PID {pid}",
                HashFailed = true
            };
}
