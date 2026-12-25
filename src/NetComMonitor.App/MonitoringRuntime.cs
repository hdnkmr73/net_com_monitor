using System.IO;
using System.Security.Principal;
using NetComMonitor.Core;
using NetComMonitor.Windows;

namespace NetComMonitor.App;

public sealed class MonitoringRuntime : IDisposable
{
    private readonly IpHelperCollector _collector = new();
    private readonly WindowsProcessLookup _lookup;
    private readonly CollectorPipeClient _pipe = new();
    private readonly MonitorStore _store;
    private readonly MonitorEngine _engine;
    private readonly System.Timers.Timer _timer;
    private CancellationTokenSource? _detailCts;
    private DateTimeOffset? _suspendAt;
    public event Action? Updated;
    public bool SessionLocked { get; set; }

    public MonitoringRuntime()
    {
        var sid = WindowsIdentity.GetCurrent().User?.Value ?? "";
        _lookup = new WindowsProcessLookup(sid);
        _store = UserStorage.OpenStore();
        _store.Open();
        _engine = new MonitorEngine(new EngineOptions
        {
            CurrentUserSid = sid,
            UserTempRoot = Path.GetTempPath(),
            OsBuild = Environment.OSVersion.VersionString,
            InternalRanges = LoadInternalRanges()
        }, _store);
        _engine.Start(DateTimeOffset.UtcNow, CollectMode.Standard);
        _timer = new System.Timers.Timer(2000);
        _timer.Elapsed += (_, _) => Tick();
        Microsoft.Win32.SystemEvents.PowerModeChanged += OnPower;
        Microsoft.Win32.SystemEvents.SessionSwitch += OnSession;
    }

    public MonitorEngine Engine => _engine;
    public MonitorStore Store => _store;

    public void Start() => _timer.Start();

    public async Task<string> SetDetailedAsync(bool enabled)
    {
        if (!enabled)
        {
            _detailCts?.Cancel();
            await _pipe.SendAsync("stop");
            _engine.TryEnableDetailed(DateTimeOffset.UtcNow, false, "利用者が詳細モードを停止しました。標準モードで継続します。");
            return "標準モードに戻しました。R3 と R4 は無効です。";
        }

        var status = await _pipe.SendAsync("start");
        if (!status.Ok)
        {
            _engine.TryEnableDetailed(DateTimeOffset.UtcNow, false, status.Error ?? status.Reason ?? "詳細収集サービスを開始できません。");
            return _engine.DegradationReason ?? "標準モードに縮退しました。";
        }

        _engine.TryEnableDetailed(DateTimeOffset.UtcNow, true, null);
        _detailCts = new CancellationTokenSource();
        _ = Task.Run(() => _pipe.SubscribeAsync(OnDetailEvent, _detailCts.Token));
        return "詳細モードを開始しました。";
    }

    public void StopByUser()
    {
        _timer.Stop();
        _detailCts?.Cancel();
        _engine.Stop(DateTimeOffset.UtcNow, "利用者による停止");
        _engine.NoteGap(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, "利用者による終了までの欠測");
    }

    public void Dispose()
    {
        _timer.Dispose();
        _detailCts?.Cancel();
        Microsoft.Win32.SystemEvents.PowerModeChanged -= OnPower;
        Microsoft.Win32.SystemEvents.SessionSwitch -= OnSession;
        _store.Dispose();
    }

    private void Tick()
    {
        try
        {
            var batch = _collector.Capture();
            _engine.ApplySnapshot(batch, _lookup);
            _engine.Alerts.SessionLocked = SessionLocked;
            Updated?.Invoke();
        }
        catch
        {
            _engine.NoteGap(DateTimeOffset.UtcNow.AddSeconds(-2), DateTimeOffset.UtcNow, "標準モード取得失敗による欠測");
        }
    }

    private Task OnDetailEvent(IpcEventMessage msg)
    {
        if (!Enum.TryParse<NetworkEventKind>(msg.Kind, out var kind))
        {
            _engine.NoteUnknownFormat();
            return Task.CompletedTask;
        }

        var ev = new NetworkEvent
        {
            ObservedAtUtc = msg.ObservedAtUtc,
            Kind = kind,
            Protocol = Enum.Parse<TransportProtocol>(msg.Protocol),
            Family = Enum.Parse<IpFamily>(msg.Family),
            Pid = msg.Pid,
            Size = msg.Size,
            SourceIp = msg.SourceIp,
            SourcePort = msg.SourcePort,
            DestIp = msg.DestIp,
            DestPort = msg.DestPort
        };
        _engine.ApplyDetailedEvent(ev, _lookup, hasGap: false);
        return Task.CompletedTask;
    }

    private void OnPower(object sender, Microsoft.Win32.PowerModeChangedEventArgs e)
    {
        if (e.Mode == Microsoft.Win32.PowerModes.Suspend)
        {
            _suspendAt = DateTimeOffset.UtcNow;
            _engine.Stop(DateTimeOffset.UtcNow, "休止");
        }
        else if (e.Mode == Microsoft.Win32.PowerModes.Resume)
        {
            var start = _suspendAt ?? DateTimeOffset.UtcNow;
            _engine.NoteGap(start, DateTimeOffset.UtcNow, "休止からの復帰による欠測");
            _engine.ResumeAfterGap(DateTimeOffset.UtcNow);
            _engine.Start(DateTimeOffset.UtcNow, _engine.Mode);
            _suspendAt = null;
        }
    }

    private void OnSession(object sender, Microsoft.Win32.SessionSwitchEventArgs e)
    {
        SessionLocked = e.Reason == Microsoft.Win32.SessionSwitchReason.SessionLock;
        _engine.Alerts.SessionLocked = SessionLocked;
    }

    private static IReadOnlyList<string> LoadInternalRanges()
    {
        var path = Path.Combine(UserStorage.RootDirectory, "internal-ranges.txt");
        return File.Exists(path) ? File.ReadAllLines(path).Where(l => !string.IsNullOrWhiteSpace(l)).ToArray() : [];
    }
}
