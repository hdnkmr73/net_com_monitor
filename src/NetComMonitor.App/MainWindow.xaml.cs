using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;
using NetComMonitor.Core;
using WinForms = System.Windows.Forms;

namespace NetComMonitor.App;

public partial class MainWindow : Window
{
    private readonly MonitoringRuntime _runtime = new();
    private readonly WinForms.NotifyIcon _tray;
    private readonly DispatcherTimer _uiTimer;
    private AlertRecord? _selectedAlert;
    private bool _suppressDetailEvent;
    private DateTimeOffset? _chartFrom;
    private DateTimeOffset? _chartTo;

    public MainWindow()
    {
        InitializeComponent();
        _tray = new WinForms.NotifyIcon
        {
            Visible = true,
            Text = "通信監視",
            Icon = System.Drawing.SystemIcons.Shield
        };
        _tray.DoubleClick += (_, _) => { Show(); Activate(); };
        var menu = new WinForms.ContextMenuStrip();
        menu.Items.Add("開く", null, (_, _) => { Show(); Activate(); });
        menu.Items.Add("終了", null, (_, _) => ExitApp(this, new RoutedEventArgs()));
        _tray.ContextMenuStrip = menu;

        _runtime.Updated += () => Dispatcher.Invoke(RefreshAll);
        _runtime.Start();
        _uiTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        _uiTimer.Tick += (_, _) => RefreshAll();
        _uiTimer.Start();
        FromBox.Text = DateTime.Now.AddHours(-1).ToString("yyyy-MM-dd HH:mm");
        ToBox.Text = DateTime.Now.ToString("yyyy-MM-dd HH:mm");
        var rangePath = System.IO.Path.Combine(NetComMonitor.Windows.UserStorage.RootDirectory, "internal-ranges.txt");
        if (System.IO.File.Exists(rangePath))
        {
            RangeBox.Text = System.IO.File.ReadAllText(rangePath);
        }

        RefreshAll();
    }

    protected override void OnClosing(System.ComponentModel.CancelEventArgs e)
    {
        e.Cancel = true;
        Hide();
    }

    private void RefreshAll()
    {
        var view = _runtime.Engine.CaptureView();
        ModeText.Text = view.Mode == CollectMode.Detailed ? "詳細" : "標準";
        UpdatedText.Text = view.LastUpdateUtc?.ToLocalTime().ToString("HH:mm:ss") ?? "未更新";
        UnconfirmedText.Text = view.UnconfirmedCount.ToString();
        UnknownText.Text = view.UnattributedCount + " 件";
        var gaps = new List<string>();
        if (!string.IsNullOrEmpty(view.DegradationReason)) gaps.Add(view.DegradationReason);
        if (view.DisabledRules.Count > 0) gaps.Add("無効な判定: " + string.Join("、", view.DisabledRules));
        if (!string.IsNullOrEmpty(view.HistoryNote)) gaps.Add(view.HistoryNote);
        if (view.StorageFault) gaps.Add("保存領域に書き込めないため、新規保存を停止しています。");
        gaps.AddRange(view.GapNotes);
        GapText.Text = gaps.Count == 0 ? "欠落区間はありません。" : string.Join(Environment.NewLine, gaps);
        StatusText.Text = $"{ModeText.Text}モード  未確認 {view.UnconfirmedCount}  最終更新 {UpdatedText.Text}";
        DrawChart(view);
        CurrentGrid.ItemsSource = view.Current.Select(ToCurrentRow).ToList();
        AlertGrid.ItemsSource = view.Alerts.Where(a => a.Rule != RuleId.R1 || a.Priority != AlertPriority.Info || true)
            .Select(a => new AlertRow(a)).ToList();
        MaybeToast(view);
    }

    private int _lastToastCount;
    private void MaybeToast(EngineSnapshot view)
    {
        var notes = _runtime.Engine.Alerts.EmittedNotifications;
        if (notes.Count <= _lastToastCount)
        {
            return;
        }

        var text = notes[^1];
        _lastToastCount = notes.Count;
        _tray.ShowBalloonTip(5000, "通信監視", text, WinForms.ToolTipIcon.Warning);
    }

    private void DrawChart(EngineSnapshot view)
    {
        ChartCanvas.Children.Clear();
        var w = ChartCanvas.ActualWidth;
        var h = ChartCanvas.ActualHeight;
        if (w < 10 || h < 10) return;
        var points = view.HourlyTraffic;
        if (points.Count == 0) return;
        var max = points.Max(p => Math.Max(p.Sent ?? 0, p.Recv ?? 0));
        if (max <= 0) max = 1;
        DrawSeries(points.Select(p => p.Sent).ToList(), w, h, max, System.Windows.Media.Color.FromRgb(61, 220, 151));
        DrawSeries(points.Select(p => p.Recv).ToList(), w, h, max, System.Windows.Media.Color.FromRgb(90, 170, 255));
    }

    private void DrawSeries(List<long?> values, double w, double h, long max, System.Windows.Media.Color color)
    {
        Polyline? line = null;
        for (var i = 0; i < values.Count; i++)
        {
            if (values[i] is null)
            {
                line = null;
                continue;
            }

            line ??= new Polyline { Stroke = new SolidColorBrush(color), StrokeThickness = 2 };
            if (!ChartCanvas.Children.Contains(line)) ChartCanvas.Children.Add(line);
            var x = values.Count == 1 ? 0 : i * (w - 8) / (values.Count - 1);
            var y = h - 8 - values[i]!.Value * (h - 16) / max;
            line.Points.Add(new System.Windows.Point(x + 4, y));
        }
    }

    private void ChartClicked(object sender, MouseButtonEventArgs e)
    {
        var view = _runtime.Engine.CaptureView();
        if (view.HourlyTraffic.Count == 0) return;
        var x = e.GetPosition(ChartCanvas).X;
        var idx = (int)Math.Clamp(x / Math.Max(1, ChartCanvas.ActualWidth) * view.HourlyTraffic.Count, 0, view.HourlyTraffic.Count - 1);
        var minute = view.HourlyTraffic[idx].Minute;
        _chartFrom = minute.AddMinutes(-5);
        _chartTo = minute.AddMinutes(5);
        FromBox.Text = _chartFrom.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
        ToBox.Text = _chartTo.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
        ShowHistory(sender, e);
        SearchHistory(sender, e);
    }

    private void ShowOverview(object sender, RoutedEventArgs e) => ShowPanel(OverviewPanel);
    private void ShowCurrent(object sender, RoutedEventArgs e) => ShowPanel(CurrentPanel);
    private void ShowHistory(object sender, RoutedEventArgs e) => ShowPanel(HistoryPanel);
    private void ShowAlerts(object sender, RoutedEventArgs e) => ShowPanel(AlertPanel);
    private void ShowSettings(object sender, RoutedEventArgs e) => ShowPanel(SettingsPanel);

    private void ShowPanel(UIElement panel)
    {
        OverviewPanel.Visibility = Visibility.Collapsed;
        CurrentPanel.Visibility = Visibility.Collapsed;
        HistoryPanel.Visibility = Visibility.Collapsed;
        AlertPanel.Visibility = Visibility.Collapsed;
        SettingsPanel.Visibility = Visibility.Collapsed;
        panel.Visibility = Visibility.Visible;
    }

    private void CurrentSelected(object sender, SelectionChangedEventArgs e)
    {
        if (CurrentGrid.SelectedItem is not CurrentRow row)
        {
            return;
        }

        var same = _runtime.Engine.Search(new HistoryQuery
        {
            Ips = string.IsNullOrEmpty(row.RemoteIp) ? [] : [row.RemoteIp],
            FromUtc = DateTimeOffset.UtcNow.AddDays(-30)
        }).Take(8).ToList();
        CurrentDetail.Text =
            $"署名: {row.Signature}\nパス: {row.Path}\n同じ宛先の履歴: {same.Count} 件\n" +
            string.Join(Environment.NewLine, same.Select(s => $"{s.MinuteUtc.ToLocalTime():MM-dd HH:mm} 送信 {ByteFormatter.Size(s.SentBytes)} 受信 {ByteFormatter.Size(s.RecvBytes)}"));
    }

    private void SearchHistory(object sender, RoutedEventArgs e)
    {
        var query = ReadQuery();
        var rows = _runtime.Engine.Search(query);
        HistoryGrid.ItemsSource = rows.Select(f => new HistoryRow(f)).ToList();
        var byApp = rows.GroupBy(r => r.AppId).Select(g => $"{g.Key[..Math.Min(8, g.Key.Length)]}: 送信 {ByteFormatter.Size(g.Sum(x => x.SentBytes))}");
        var byDest = rows.GroupBy(r => r.RemoteIp).Select(g => $"{g.Key}: {g.Count()} 件");
        HistorySummary.Text = $"件数 {rows.Count}\nアプリ別: {string.Join(" / ", byApp.Take(8))}\n宛先別: {string.Join(" / ", byDest.Take(8))}";
    }

    private HistoryQuery ReadQuery()
    {
        DateTimeOffset? Parse(string text) => DateTime.TryParse(text, out var d) ? new DateTimeOffset(d) : null;
        return new HistoryQuery
        {
            FromUtc = Parse(FromBox.Text)?.ToUniversalTime(),
            ToUtc = Parse(ToBox.Text)?.ToUniversalTime(),
            Ips = IpBox.Text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList(),
            Ports = PortBox.Text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(p => int.TryParse(p, out var n) ? n : -1).Where(n => n >= 0).ToList()
        };
    }

    private void SaveFilter(object sender, RoutedEventArgs e)
    {
        var query = ReadQuery();
        _runtime.Store.SaveFilter("last", JsonSerializer.Serialize(query));
        StatusText.Text = "表示条件を保存しました。";
    }

    private void ExportCsv(object sender, RoutedEventArgs e) => Export(false);
    private void ExportJson(object sender, RoutedEventArgs e) => Export(true);

    private void Export(bool json)
    {
        var dlg = new WinForms.SaveFileDialog
        {
            Filter = json ? "JSON|*.json" : "CSV|*.csv",
            FileName = json ? "通信履歴.json" : "通信履歴.csv"
        };
        if (dlg.ShowDialog() != WinForms.DialogResult.OK) return;
        var query = ReadQuery();
        var result = _runtime.Engine.Export(new ExportRequest
        {
            DestinationPath = dlg.FileName,
            Json = json,
            Pseudonymize = true,
            FromUtc = query.FromUtc,
            ToUtc = query.ToUtc
        });
        StatusText.Text = $"書き出しました（{result.Rows} 件、既定で仮名化）。";
    }

    private void AlertSelected(object sender, SelectionChangedEventArgs e)
    {
        if (AlertGrid.SelectedItem is not AlertRow row) return;
        _selectedAlert = row.Source;
        var from = row.Source.FirstAtUtc.AddMinutes(-5);
        var to = row.Source.LastAtUtc.AddMinutes(5);
        var around = _runtime.Engine.Search(new HistoryQuery { FromUtc = from, ToUtc = to, AppIds = [row.Source.AppId] });
        AlertDetail.Text =
            $"{row.Source.Message}\n\n規則 {row.Source.Rule} 版 {row.Source.RuleVersion}\n" +
            $"観測値: {row.Source.ObservedValue} {row.Source.Unit}\n比較値: {row.Source.CompareValue}\n" +
            $"対象: {row.Source.FirstAtUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} 〜 {row.Source.LastAtUtc.ToLocalTime():HH:mm:ss}\n" +
            $"前後5分の記録: {around.Count} 件\n未確定: {row.Source.HoldReason ?? (row.Source.HeldForGap ? "欠測のため保留" : "なし")}\n\n" +
            "実行元と更新履歴、同期・バックアップの予定を照合してください。確認済みにしても将来の判定は変わりません。";
    }

    private void ConfirmAlert(object sender, RoutedEventArgs e)
    {
        if (_selectedAlert is null) return;
        _runtime.Engine.Alerts.Confirm(_selectedAlert.AlertId);
        _runtime.Store.UpsertAlert(_selectedAlert);
        RefreshAll();
    }

    private void HoldAlert(object sender, RoutedEventArgs e)
    {
        if (_selectedAlert is null) return;
        _runtime.Engine.Alerts.Hold(_selectedAlert.AlertId);
        _runtime.Store.UpsertAlert(_selectedAlert);
        RefreshAll();
    }

    private void MuteHour(object sender, RoutedEventArgs e) => Mute(TimeSpan.FromHours(1));
    private void MuteDay(object sender, RoutedEventArgs e) => Mute(TimeSpan.FromHours(24));

    private void Mute(TimeSpan duration)
    {
        if (_selectedAlert is null) return;
        if (_selectedAlert.Priority == AlertPriority.High)
        {
            System.Windows.MessageBox.Show("抑制できるのは注意の通知だけです。", "通信監視");
            return;
        }

        var mute = _runtime.Engine.Alerts.Mute(_selectedAlert.AppId, _selectedAlert.Rule, duration, DateTimeOffset.UtcNow, null);
        _runtime.Store.UpsertMute(mute);
        StatusText.Text = "通知を一時停止しました。期限切れまたは実行ファイルの変更で解除します。";
    }

    private void ExportAlert(object sender, RoutedEventArgs e)
    {
        if (_selectedAlert is null) return;
        FromBox.Text = _selectedAlert.FirstAtUtc.AddMinutes(-5).ToLocalTime().ToString("yyyy-MM-dd HH:mm");
        ToBox.Text = _selectedAlert.LastAtUtc.AddMinutes(5).ToLocalTime().ToString("yyyy-MM-dd HH:mm");
        Export(false);
    }

    private async void DetailedChanged(object sender, RoutedEventArgs e)
    {
        if (_suppressDetailEvent || !IsLoaded) return;
        _suppressDetailEvent = true;
        var message = await _runtime.SetDetailedAsync(DetailedBox.IsChecked == true);
        DetailStatus.Text = message;
        if (_runtime.Engine.Mode != CollectMode.Detailed)
        {
            DetailedBox.IsChecked = false;
        }

        _suppressDetailEvent = false;
        RefreshAll();
    }

    private void SaveRanges(object sender, RoutedEventArgs e)
    {
        var path = System.IO.Path.Combine(NetComMonitor.Windows.UserStorage.RootDirectory, "internal-ranges.txt");
        System.IO.File.WriteAllLines(path, RangeBox.Text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        _runtime.Engine.Classifier.SetInternalRanges(RangeBox.Text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        DetailStatus.Text = "内部範囲を保存しました。";
    }

    private void DeleteHistory(object sender, RoutedEventArgs e)
    {
        var query = ReadQuery();
        var from = query.FromUtc ?? DateTimeOffset.UtcNow.AddDays(-30);
        var to = query.ToUtc ?? DateTimeOffset.UtcNow;
        var count = _runtime.Engine.Search(new HistoryQuery { FromUtc = from, ToUtc = to }).Count;
        if (System.Windows.MessageBox.Show($"{from.ToLocalTime():yyyy-MM-dd HH:mm} 〜 {to.ToLocalTime():yyyy-MM-dd HH:mm} の {count} 件を消去します。よろしいですか。", "履歴の消去", MessageBoxButton.YesNo) != MessageBoxResult.Yes)
        {
            return;
        }

        _runtime.Engine.DeleteHistory(from, to);
        SearchHistory(sender, e);
    }

    private void ExitApp(object sender, RoutedEventArgs e)
    {
        _uiTimer.Stop();
        _runtime.StopByUser();
        _runtime.Dispose();
        _tray.Visible = false;
        _tray.Dispose();
        System.Windows.Application.Current.Shutdown();
    }

    private static CurrentRow ToCurrentRow(ConnectionObservation r) => new()
    {
        App = r.Process?.DisplayName ?? $"PID {r.Pid}",
        Pid = r.Pid,
        Kind = r.Kind switch { FlowKind.TcpListen => "待受", FlowKind.UdpLocal => "UDP", _ => "TCP接続" },
        State = string.IsNullOrEmpty(r.TcpState) ? "—" : r.TcpState,
        Local = $"{r.LocalIp}:{r.LocalPort}",
        Remote = r.Kind == FlowKind.UdpLocal ? "未取得" : r.RemoteIp is null ? "—" : $"{r.RemoteIp}:{r.RemotePort}",
        Direction = r.Direction == NetComMonitor.Core.FlowDirection.Unknown ? "不明" : r.Direction.ToString(),
        Sent = r.Kind == FlowKind.UdpLocal ? "未取得" : ByteFormatter.Size(r.SentBytes),
        Recv = r.Kind == FlowKind.UdpLocal ? "未取得" : ByteFormatter.Size(r.RecvBytes),
        Signature = r.Process?.Signature.ToString() ?? "不明",
        Path = r.Process?.ImagePath ?? "取得できません",
        RemoteIp = r.RemoteIp
    };
}

public sealed class CurrentRow
{
    public string App { get; set; } = "";
    public int Pid { get; set; }
    public string Kind { get; set; } = "";
    public string State { get; set; } = "";
    public string Local { get; set; } = "";
    public string Remote { get; set; } = "";
    public string Direction { get; set; } = "";
    public string Sent { get; set; } = "";
    public string Recv { get; set; } = "";
    public string Signature { get; set; } = "";
    public string Path { get; set; } = "";
    public string? RemoteIp { get; set; }
}

public sealed class HistoryRow
{
    public HistoryRow(FlowMinute f)
    {
        Minute = f.MinuteUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
        App = f.AppId.Length > 12 ? f.AppId[..12] : f.AppId;
        Remote = $"{f.RemoteIp}:{f.RemotePort}";
        Protocol = f.Protocol.ToString();
        Sent = ByteFormatter.Size(f.SentBytes);
        Recv = ByteFormatter.Size(f.RecvBytes);
        Mode = f.Mode == CollectMode.Detailed ? "詳細" : "標準";
    }

    public string Minute { get; }
    public string App { get; }
    public string Remote { get; }
    public string Protocol { get; }
    public string Sent { get; }
    public string Recv { get; }
    public string Mode { get; }
}

public sealed class AlertRow
{
    public AlertRow(AlertRecord a)
    {
        Source = a;
        Priority = a.Priority switch { AlertPriority.High => "高", AlertPriority.Attention => "注意", _ => "履歴" };
        Rule = a.Rule.ToString();
        App = a.AppName;
        Count = a.Count;
        Status = a.Status switch { AlertStatus.Confirmed => "確認済み", AlertStatus.Held => "保留", _ => "未確認" };
        Last = a.LastAtUtc.ToLocalTime().ToString("MM-dd HH:mm:ss");
    }

    public AlertRecord Source { get; }
    public string Priority { get; }
    public string Rule { get; }
    public string App { get; }
    public int Count { get; }
    public string Status { get; }
    public string Last { get; }
}
