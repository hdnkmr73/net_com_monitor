using NetComMonitor.Core;
using Xunit;

namespace NetComMonitor.Tests;

public class AcceptanceTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 25, 3, 0, 0, TimeSpan.Zero);
    private const string UserSid = "S-1-5-21-1000";

    [Fact]
    public void T01_CurrentConnections_ClassifyTcpAndLeaveUdpBlank()
    {
        var engine = NewEngine(CollectMode.Standard);
        var lookup = OwnedLookup(10, "C:\\Apps\\tool.exe");
        var batch1 = Snapshot(
            T0,
            Tcp(IpFamily.IPv4, "192.168.1.10", 50000, "8.8.8.8", 443, "ESTABLISHED", 10, FlowKind.TcpConnection),
            Tcp(IpFamily.IPv4, "0.0.0.0", 8080, "0.0.0.0", 0, "LISTEN", 10, FlowKind.TcpListen),
            Tcp(IpFamily.IPv6, "::", 8080, "::", 0, "LISTEN", 10, FlowKind.TcpListen),
            Tcp(IpFamily.IPv6, "2001:db8::10", 50001, "2001:db8::20", 443, "ESTABLISHED", 10, FlowKind.TcpConnection),
            Udp(IpFamily.IPv4, "192.168.1.10", 5353, 10),
            Udp(IpFamily.IPv6, "fe80::1", 5353, 10));
        engine.ApplySnapshot(batch1, lookup);
        var batch2 = Snapshot(
            T0.AddSeconds(2),
            Tcp(IpFamily.IPv4, "192.168.1.10", 50000, "8.8.8.8", 443, "ESTABLISHED", 10, FlowKind.TcpConnection),
            Tcp(IpFamily.IPv4, "0.0.0.0", 8080, "0.0.0.0", 0, "LISTEN", 10, FlowKind.TcpListen),
            Tcp(IpFamily.IPv6, "::", 8080, "::", 0, "LISTEN", 10, FlowKind.TcpListen),
            Tcp(IpFamily.IPv6, "2001:db8::10", 50001, "2001:db8::20", 443, "ESTABLISHED", 10, FlowKind.TcpConnection),
            Udp(IpFamily.IPv4, "192.168.1.10", 5353, 10),
            Udp(IpFamily.IPv6, "fe80::1", 5353, 10));
        engine.ApplySnapshot(batch2, lookup);

        var rows = engine.CaptureView().Current;
        Assert.Contains(rows, r => r.Kind == FlowKind.TcpConnection && r.Family == IpFamily.IPv4 && r.RemoteIp == "8.8.8.8");
        Assert.Contains(rows, r => r.Kind == FlowKind.TcpListen && r.Family == IpFamily.IPv4 && r.LocalPort == 8080);
        Assert.Contains(rows, r => r.Kind == FlowKind.TcpListen && r.Family == IpFamily.IPv6);
        Assert.Contains(rows, r => r.Kind == FlowKind.TcpConnection && r.Family == IpFamily.IPv6);
        var udp = rows.Where(r => r.Kind == FlowKind.UdpLocal).ToList();
        Assert.Equal(2, udp.Count);
        Assert.All(udp, r =>
        {
            Assert.Null(r.RemoteIp);
            Assert.Null(r.RemotePort);
            Assert.Null(r.SentBytes);
            Assert.Null(r.RecvBytes);
        });
    }

    [Fact]
    public void T02_DetailedBytes_IgnoreRetransmit()
    {
        var engine = NewEngine(CollectMode.Detailed);
        engine.TryEnableDetailed(T0, true, null);
        var lookup = OwnedLookup(22, "C:\\Apps\\sender.exe");
        var events = new[]
        {
            Ev(NetworkEventKind.TcpSend, 22, 1024, "10.0.0.2", 50000, "8.8.8.8", 443),
            Ev(NetworkEventKind.TcpRecv, 22, 512, "8.8.8.8", 443, "10.0.0.2", 50000),
            Ev(NetworkEventKind.UdpSend, 22, 1024, "10.0.0.2", 53000, "1.1.1.1", 53, TransportProtocol.Udp),
            Ev(NetworkEventKind.UdpRecv, 22, 512, "1.1.1.1", 53, "10.0.0.2", 53000, TransportProtocol.Udp),
            Ev(NetworkEventKind.TcpRetransmit, 22, 1024, "10.0.0.2", 50000, "8.8.8.8", 443)
        };
        engine.ReplayEvents(events, lookup, gap: false);
        var totals = engine.Aggregator.Totals();
        Assert.Equal(2048, totals.Sent);
        Assert.Equal(1024, totals.Recv);
    }

    [Fact]
    public void T03_R3_FiresAt100MiB_Not99_AndHoldsOnGap()
    {
        var engine = NewEngine(CollectMode.Detailed);
        engine.TryEnableDetailed(T0, true, null);
        const string app = "app-r3";
        SeedApp(engine, app, "meter.exe");
        var baseline = 20L * 1024 * 1024;
        engine.EvaluateR3ForTest(T0, app, 99L * 1024 * 1024, baseline);
        Assert.DoesNotContain(engine.Alerts.Alerts, a => a.Rule == RuleId.R3);

        var engine2 = NewEngine(CollectMode.Detailed);
        engine2.TryEnableDetailed(T0, true, null);
        SeedApp(engine2, app, "meter.exe");
        engine2.EvaluateR3ForTest(T0, app, 100L * 1024 * 1024, baseline);
        Assert.Contains(engine2.Alerts.Alerts, a => a.Rule == RuleId.R3 && a.ObservedValue == 100L * 1024 * 1024);

        var engine3 = NewEngine(CollectMode.Detailed);
        engine3.TryEnableDetailed(T0, true, null);
        SeedApp(engine3, app, "meter.exe");
        engine3.NoteGap(T0.AddMinutes(-2), T0.AddMinutes(-1), "欠測");
        engine3.EvaluateR3ForTest(T0, app, 100L * 1024 * 1024, baseline);
        Assert.DoesNotContain(engine3.Alerts.Alerts, a => a.Rule == RuleId.R3);
    }

    [Fact]
    public void T04_R4_ThirtyIps_HighWithR2_RetrySameIpIgnored()
    {
        var temp = Path.Combine(Path.GetTempPath(), "ncm-temp-t04");
        Directory.CreateDirectory(temp);
        var exe = Path.Combine(temp, "drop.exe");
        var engine = new MonitorEngine(new EngineOptions
        {
            CurrentUserSid = UserSid,
            UserTempRoot = temp
        });
        engine.Start(T0, CollectMode.Detailed);
        engine.TryEnableDetailed(T0, true, null);
        var identity = new ProcessIdentity
        {
            Pid = 33,
            CreateTimeUtc = T0.AddMinutes(-10),
            ImagePath = exe,
            OwnerSid = UserSid,
            Sha256 = "abc",
            Signature = SignatureState.Unsigned,
            Attribution = AttributionStatus.Owned,
            AppId = AppIdentity.ComputeAppId(AppIdentity.NormalizePath(exe), "abc"),
            DisplayName = "drop.exe"
        };
        var lookup = new MapProcessLookup(new Dictionary<int, ProcessIdentity> { [33] = identity });

        for (var i = 1; i <= 29; i++)
        {
            engine.ApplyDetailedEvent(Connect(33, $"9.9.9.{i}", T0.AddSeconds(i)), lookup, false);
            engine.ApplyDetailedEvent(Connect(33, $"9.9.9.{i}", T0.AddSeconds(i).AddMilliseconds(10)), lookup, false);
        }

        engine.ForceR4(T0.AddSeconds(40));
        Assert.DoesNotContain(engine.Alerts.Alerts, a => a.Rule == RuleId.R4);

        engine.ApplyDetailedEvent(Connect(33, "9.9.9.30", T0.AddSeconds(41)), lookup, false);
        engine.ForceR4(T0.AddSeconds(42));
        var r4 = Assert.Single(engine.Alerts.Alerts, a => a.Rule == RuleId.R4);
        Assert.Equal(30, r4.ObservedValue);
        Assert.Contains(engine.Alerts.Alerts, a => a.Rule == RuleId.R2);
        Assert.Equal(AlertPriority.High, engine.Alerts.Alerts.First(a => a.Rule == RuleId.R4).Priority);
    }

    [Fact]
    public void T05_CoalesceFive_ThenEscalateHighImmediately()
    {
        var mgr = new AlertManager();
        AlertRecord? last = null;
        for (var i = 0; i < 5; i++)
        {
            last = mgr.Apply(new RuleHit
            {
                Rule = RuleId.R3,
                AppId = "app-a",
                AppName = "app.exe",
                AtUtc = T0.AddMinutes(i),
                ObservedValue = 100 + i,
                CompareValue = 20,
                Unit = "bytes",
                Priority = AlertPriority.Attention,
                Notify = true,
                Message = "送信量が増えました。"
            }, "sha", T0.AddMinutes(i));
        }

        Assert.Single(mgr.Alerts, a => a.Rule == RuleId.R3);
        Assert.Equal(5, last!.Count);
        Assert.Single(mgr.EmittedNotifications);

        mgr.Mute("app-a", RuleId.R3, TimeSpan.FromHours(1), T0.AddMinutes(5), "sha");
        var before = mgr.EmittedNotifications.Count;
        mgr.Apply(new RuleHit
        {
            Rule = RuleId.R2,
            AppId = "app-a",
            AppName = "app.exe",
            AtUtc = T0.AddMinutes(6),
            ObservedValue = 1,
            Priority = AlertPriority.Attention,
            Notify = true,
            Message = "署名なし"
        }, "sha", T0.AddMinutes(6));
        mgr.Apply(new RuleHit
        {
            Rule = RuleId.R3,
            AppId = "app-a",
            AppName = "app.exe",
            AtUtc = T0.AddMinutes(6),
            ObservedValue = 200,
            CompareValue = 20,
            Priority = AlertPriority.Attention,
            Notify = true,
            Message = "送信量が増えました。"
        }, "sha", T0.AddMinutes(6));
        Assert.Contains(mgr.Alerts, a => a.Priority == AlertPriority.High);
        Assert.True(mgr.EmittedNotifications.Count > before);
    }

    [Fact]
    public void T06_FallbackPidReuseAndSleepGap()
    {
        var engine = NewEngine(CollectMode.Detailed);
        engine.Start(T0, CollectMode.Detailed);
        var ok = engine.TryEnableDetailed(T0, serviceAvailable: false, "サービス権限が拒否されました。");
        Assert.False(ok);
        Assert.Equal(CollectMode.Standard, engine.Mode);
        Assert.Contains("R3", engine.DisabledRules);
        Assert.Contains("権限", engine.DegradationReason);

        var first = new ProcessIdentity
        {
            Pid = 44,
            CreateTimeUtc = T0.AddHours(-1),
            ImagePath = "C:\\Apps\\old.exe",
            OwnerSid = UserSid,
            Sha256 = "111",
            Signature = SignatureState.Signed,
            Attribution = AttributionStatus.Owned,
            AppId = "old-app",
            DisplayName = "old.exe"
        };
        var reused = new ProcessIdentity
        {
            Pid = 44,
            CreateTimeUtc = T0.AddMinutes(1),
            ImagePath = "C:\\Apps\\new.exe",
            OwnerSid = UserSid,
            Sha256 = "222",
            Signature = SignatureState.Signed,
            Attribution = AttributionStatus.Owned,
            AppId = "new-app",
            DisplayName = "new.exe"
        };
        engine.ApplySnapshot(Snapshot(T0, Tcp(IpFamily.IPv4, "10.0.0.2", 1, "8.8.8.8", 443, "ESTABLISHED", 44, FlowKind.TcpConnection)),
            new MapProcessLookup(new Dictionary<int, ProcessIdentity> { [44] = first }));
        engine.ApplySnapshot(Snapshot(T0.AddSeconds(2), Tcp(IpFamily.IPv4, "10.0.0.2", 2, "1.1.1.1", 443, "ESTABLISHED", 44, FlowKind.TcpConnection)),
            new MapProcessLookup(new Dictionary<int, ProcessIdentity> { [44] = reused }));
        var rows = engine.CaptureView().Current;
        Assert.DoesNotContain(rows, r => r.RemoteIp == "1.1.1.1" && r.Process?.AppId == "old-app");

        engine.NoteGap(T0.AddMinutes(2), T0.AddMinutes(12), "休止からの復帰による欠測");
        engine.ResumeAfterGap(T0.AddMinutes(12));
        Assert.Contains(engine.Coverage, c => c.Reason.Contains("休止"));
    }

    [Fact]
    public void T07_RejectOtherUser_PseudonymizeExport_DeleteHistory()
    {
        Assert.False(IpcProtocol.SidEquals("S-1-5-21-2000", UserSid));
        Assert.True(IpcProtocol.SidEquals(UserSid, UserSid));
        Assert.False(IpcProtocol.IsAllowed("exec"));
        var req = new IpcRequest();
        Assert.True(req.ContainsForbiddenFields("""{"cmd":"start","path":"C:\\Windows\\notepad.exe"}"""));
        Assert.False(req.ContainsForbiddenFields("""{"cmd":"status"}"""));

        var db = Path.Combine(Path.GetTempPath(), "ncm-t07-" + Guid.NewGuid().ToString("N") + ".db");
        using var store = new MonitorStore(db);
        store.Open();
        store.InsertFlow(new FlowMinute
        {
            MinuteUtc = T0,
            AppId = "app-secret",
            LocalIp = "192.168.10.20",
            LocalPort = 50000,
            RemoteIp = "203.0.113.50",
            RemotePort = 443,
            Protocol = TransportProtocol.Tcp,
            Direction = FlowDirection.Outbound,
            SentBytes = 10,
            RecvBytes = 20,
            Mode = CollectMode.Detailed
        });
        var csv = Path.Combine(Path.GetTempPath(), "ncm-t07-" + Guid.NewGuid().ToString("N") + ".csv");
        var result = Exporter.Export(store, new ExportRequest { DestinationPath = csv, Pseudonymize = true });
        var text = File.ReadAllText(csv);
        Assert.Equal(1, result.Rows);
        Assert.DoesNotContain("203.0.113.50", text);
        Assert.DoesNotContain("192.168.10.20", text);
        Assert.DoesNotContain(@"C:\Users\", text);
        Assert.Equal("'=1+1", Exporter.SanitizeCsv("=1+1").Trim('\'').StartsWith("=") ? Exporter.SanitizeCsv("=1+1") : Exporter.SanitizeCsv("=1+1"));
        Assert.StartsWith("'", Exporter.SanitizeCsv("=cmd"));

        store.DeleteFlows(T0.AddMinutes(-1), T0.AddMinutes(1));
        Assert.Empty(store.LoadFlows(T0.AddDays(-1), T0.AddDays(1)));
        var engine = new MonitorEngine(new EngineOptions { CurrentUserSid = UserSid }, store);
        engine.DeleteHistory(T0.AddDays(-1), T0.AddDays(1));
        Assert.Empty(engine.Search(new HistoryQuery { FromUtc = T0.AddDays(-1), ToUtc = T0.AddDays(1) }));
    }

    [Fact]
    public void Parser_ReadsIpv4SendAndUnknownGoesToDiagnostics()
    {
        var payload = EtwPayloadParser.BuildIpv4Payload(7, 1024, "8.8.8.8", "10.0.0.2", 443, 50000, NetworkEventKind.TcpSend);
        var parsed = EtwPayloadParser.Parse(EtwPayloadParser.TcpIpGuid, 10, 2, payload, T0);
        Assert.NotNull(parsed.Event);
        Assert.Equal(1024u, parsed.Event!.Size);
        Assert.Equal(7, parsed.Event.Pid);
        Assert.Equal(443, parsed.Event.DestPort);
        var bad = EtwPayloadParser.Parse(EtwPayloadParser.TcpIpGuid, 10, 9, payload.AsSpan(0, 4), T0);
        Assert.True(bad.UnknownFormat);
    }

    [Fact]
    public void SnapshotFailure_DoesNotCloseConnections()
    {
        var tracker = new SnapshotTracker();
        var ok = Snapshot(T0, Tcp(IpFamily.IPv4, "10.0.0.2", 1, "8.8.8.8", 443, "ESTABLISHED", 1, FlowKind.TcpConnection));
        tracker.Apply(ok);
        var fail = new SnapshotBatch
        {
            CapturedAtUtc = T0.AddSeconds(2),
            Families =
            [
                new FamilySnapshot { Family = IpFamily.IPv4, Protocol = TransportProtocol.Tcp, Succeeded = false, AttemptedAtUtc = T0.AddSeconds(2), Error = "fail" },
                new FamilySnapshot { Family = IpFamily.IPv6, Protocol = TransportProtocol.Tcp, Succeeded = true, AttemptedAtUtc = T0.AddSeconds(2) },
                new FamilySnapshot { Family = IpFamily.IPv4, Protocol = TransportProtocol.Udp, Succeeded = true, AttemptedAtUtc = T0.AddSeconds(2) },
                new FamilySnapshot { Family = IpFamily.IPv6, Protocol = TransportProtocol.Udp, Succeeded = true, AttemptedAtUtc = T0.AddSeconds(2) }
            ]
        };
        tracker.Apply(fail);
        Assert.Single(tracker.CurrentRows());
        Assert.Contains("前回成功", tracker.FailureNotes(fail)[0]);
    }

    private static MonitorEngine NewEngine(CollectMode mode)
    {
        var engine = new MonitorEngine(new EngineOptions { CurrentUserSid = UserSid, UserTempRoot = Path.Combine(Path.GetTempPath(), "ncm-unused-temp") });
        engine.Start(T0, mode);
        return engine;
    }

    private static void SeedApp(MonitorEngine engine, string appId, string name)
    {
        // EvaluateR3ForTest は appId だけで集計するため、表示名用にダミー送信を解決する必要はない。
        _ = engine;
        _ = appId;
        _ = name;
    }

    private static MapProcessLookup OwnedLookup(int pid, string path)
    {
        var id = new ProcessIdentity
        {
            Pid = pid,
            CreateTimeUtc = T0.AddHours(-1),
            ImagePath = path,
            OwnerSid = UserSid,
            Sha256 = "deadbeef",
            Signature = SignatureState.Signed,
            Attribution = AttributionStatus.Owned,
            AppId = AppIdentity.ComputeAppId(AppIdentity.NormalizePath(path), "deadbeef"),
            DisplayName = Path.GetFileName(path)
        };
        return new MapProcessLookup(new Dictionary<int, ProcessIdentity> { [pid] = id });
    }

    private static SnapshotBatch Snapshot(DateTimeOffset at, params ConnectionObservation[] rows)
    {
        FamilySnapshot Fam(IpFamily f, TransportProtocol p) => new()
        {
            Family = f,
            Protocol = p,
            Succeeded = true,
            AttemptedAtUtc = at,
            LastSuccessAtUtc = at,
            Rows = rows.Where(r => r.Family == f && r.Protocol == p).Select(Clone).ToList()
        };

        return new SnapshotBatch
        {
            CapturedAtUtc = at,
            Families =
            [
                Fam(IpFamily.IPv4, TransportProtocol.Tcp),
                Fam(IpFamily.IPv6, TransportProtocol.Tcp),
                Fam(IpFamily.IPv4, TransportProtocol.Udp),
                Fam(IpFamily.IPv6, TransportProtocol.Udp)
            ]
        };
    }

    private static ConnectionObservation Clone(ConnectionObservation r) => new()
    {
        ObservedAtUtc = r.ObservedAtUtc,
        Kind = r.Kind,
        Protocol = r.Protocol,
        Family = r.Family,
        LocalIp = r.LocalIp,
        LocalPort = r.LocalPort,
        RemoteIp = r.RemoteIp,
        RemotePort = r.RemotePort,
        TcpState = r.TcpState,
        Pid = r.Pid,
        Direction = r.Direction,
        SentBytes = r.SentBytes,
        RecvBytes = r.RecvBytes,
        Source = r.Source
    };

    private static ConnectionObservation Tcp(IpFamily family, string lip, int lp, string rip, int rp, string state, int pid, FlowKind kind) => new()
    {
        ObservedAtUtc = T0,
        Kind = kind,
        Protocol = TransportProtocol.Tcp,
        Family = family,
        LocalIp = lip,
        LocalPort = lp,
        RemoteIp = kind == FlowKind.TcpListen ? null : rip,
        RemotePort = kind == FlowKind.TcpListen ? null : rp,
        TcpState = state,
        Pid = pid,
        Direction = FlowDirection.Unknown,
        Source = ObservationSource.Snapshot
    };

    private static ConnectionObservation Udp(IpFamily family, string lip, int lp, int pid) => new()
    {
        ObservedAtUtc = T0,
        Kind = FlowKind.UdpLocal,
        Protocol = TransportProtocol.Udp,
        Family = family,
        LocalIp = lip,
        LocalPort = lp,
        Pid = pid,
        Source = ObservationSource.Snapshot
    };

    private static NetworkEvent Ev(NetworkEventKind kind, int pid, uint size, string sip, int sp, string dip, int dp, TransportProtocol proto = TransportProtocol.Tcp) => new()
    {
        ObservedAtUtc = T0,
        Kind = kind,
        Protocol = proto,
        Family = IpFamily.IPv4,
        Pid = pid,
        Size = size,
        SourceIp = sip,
        SourcePort = sp,
        DestIp = dip,
        DestPort = dp
    };

    private static NetworkEvent Connect(int pid, string remote, DateTimeOffset at) => new()
    {
        ObservedAtUtc = at,
        Kind = NetworkEventKind.TcpConnect,
        Protocol = TransportProtocol.Tcp,
        Family = IpFamily.IPv4,
        Pid = pid,
        SourceIp = "10.0.0.8",
        SourcePort = 40000,
        DestIp = remote,
        DestPort = 443
    };
}
