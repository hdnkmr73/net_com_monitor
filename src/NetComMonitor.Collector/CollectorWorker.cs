using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using NetComMonitor.Core;
using NetComMonitor.Windows;

namespace NetComMonitor.Collector;

public sealed class CollectorWorker : BackgroundService
{
    private readonly ILogger<CollectorWorker> _logger;
    private readonly EtwTraceSession _session = new();
    private readonly object _gate = new();
    private readonly Dictionary<string, Subscriber> _subscribers = new(StringComparer.OrdinalIgnoreCase);
    private CancellationTokenSource? _pump;

    public CollectorWorker(ILogger<CollectorWorker> logger) => _logger = logger;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("収集サービスを開始しました。待受ポートは開きません。");
        while (!stoppingToken.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                server = NamedPipeServerStreamAcl.Create(
                    IpcProtocol.PipeName,
                    PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    0,
                    0,
                    PipeSecurityFactory.Create());
                await server.WaitForConnectionAsync(stoppingToken);
                var connected = server;
                server = null;
                _ = Task.Run(() => HandleClientAsync(connected, stoppingToken), stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "パイプ待受でエラー");
                server?.Dispose();
                await Task.Delay(500, stoppingToken);
            }
        }

        StopSession();
    }

    private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        string? sid = null;
        try
        {
            pipe.RunAsClient(() =>
            {
                sid = WindowsIdentity.GetCurrent().User?.Value;
            });

            if (string.IsNullOrEmpty(sid))
            {
                await WriteAsync(pipe, new IpcStatus { Ok = false, Error = "呼び出し元の SID を確認できません。" }, ct);
                return;
            }

            using var reader = new StreamReader(pipe, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 1024, leaveOpen: true);
            var line = await reader.ReadLineAsync(ct);
            if (string.IsNullOrWhiteSpace(line))
            {
                return;
            }

            var request = new IpcRequest();
            if (request.ContainsForbiddenFields(line))
            {
                await WriteAsync(pipe, new IpcStatus { Ok = false, Error = "要求に許可されていない項目があります。" }, ct);
                return;
            }

            var parsed = JsonSerializer.Deserialize<IpcRequest>(line);
            if (parsed is null || !IpcProtocol.IsAllowed(parsed.Cmd))
            {
                await WriteAsync(pipe, new IpcStatus { Ok = false, Error = "許可されていない要求です。" }, ct);
                return;
            }

            switch (parsed.Cmd.ToLowerInvariant())
            {
                case "start":
                    await WriteAsync(pipe, StartSession(), ct);
                    break;
                case "status":
                    await WriteAsync(pipe, Status(), ct);
                    break;
                case "stop":
                    StopSubscriber(sid);
                    if (!HasSubscribers())
                    {
                        StopSession();
                    }

                    await WriteAsync(pipe, new IpcStatus { Ok = true, Running = _session.IsRunning }, ct);
                    break;
                case "subscribe":
                    await SubscribeAsync(pipe, sid, ct);
                    break;
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "クライアント処理を終了");
        }
        finally
        {
            if (sid is not null)
            {
                StopSubscriber(sid);
            }

            await pipe.DisposeAsync();
        }
    }

    private IpcStatus StartSession()
    {
        lock (_gate)
        {
            if (_session.IsRunning)
            {
                return StatusUnlocked();
            }

            if (!_session.TryStart(out var error))
            {
                return new IpcStatus { Ok = false, Error = error, Reason = error };
            }

            _pump = new CancellationTokenSource();
            _ = Task.Run(() => PumpAsync(_pump.Token));
            return StatusUnlocked();
        }
    }

    private IpcStatus Status()
    {
        lock (_gate) return StatusUnlocked();
    }

    private IpcStatus StatusUnlocked() => new()
    {
        Ok = true,
        Running = _session.IsRunning,
        EventsLost = _session.EventsLost,
        QueueOverflow = _session.QueueOverflow,
        UnknownFormat = _session.UnknownFormat,
        Reason = _session.LastError
    };

    private async Task SubscribeAsync(NamedPipeServerStream pipe, string sid, CancellationToken ct)
    {
        var start = StartSession();
        await WriteAsync(pipe, start, ct);
        if (!start.Ok)
        {
            return;
        }

        var sub = new Subscriber(sid);
        lock (_gate)
        {
            if (_subscribers.TryGetValue(sid, out var old))
            {
                old.Dispose();
            }

            _subscribers[sid] = sub;
        }

        try
        {
            while (!ct.IsCancellationRequested && pipe.IsConnected)
            {
                var batch = sub.Take(200);
                if (batch.Count == 0)
                {
                    await Task.Delay(200, ct);
                    continue;
                }

                foreach (var ev in batch)
                {
                    var json = JsonSerializer.Serialize(ev);
                    var bytes = Encoding.UTF8.GetBytes(json + "\n");
                    await pipe.WriteAsync(bytes, ct);
                }

                await pipe.FlushAsync(ct);
            }
        }
        finally
        {
            StopSubscriber(sid);
        }
    }

    private async Task PumpAsync(CancellationToken ct)
    {
        var lookupCache = new Dictionary<int, string?>();
        while (!ct.IsCancellationRequested && _session.IsRunning)
        {
            var events = _session.Drain();
            if (events.Count == 0)
            {
                await Task.Delay(100, ct);
                continue;
            }

            List<Subscriber> targets;
            lock (_gate) targets = _subscribers.Values.ToList();
            foreach (var ev in events)
            {
                var owner = ResolveOwner(ev.Pid, lookupCache);
                if (owner is null)
                {
                    continue;
                }

                foreach (var sub in targets)
                {
                    if (!IpcProtocol.SidEquals(sub.Sid, owner))
                    {
                        continue;
                    }

                    sub.Enqueue(new IpcEventMessage
                    {
                        ObservedAtUtc = ev.ObservedAtUtc,
                        Kind = ev.Kind.ToString(),
                        Protocol = ev.Protocol.ToString(),
                        Family = ev.Family.ToString(),
                        Pid = ev.Pid,
                        Size = ev.Size,
                        SourceIp = ev.SourceIp,
                        SourcePort = ev.SourcePort,
                        DestIp = ev.DestIp,
                        DestPort = ev.DestPort,
                        OwnerSid = owner
                    });
                }
            }
        }
    }

    private static string? ResolveOwner(int pid, Dictionary<int, string?> cache)
    {
        if (cache.TryGetValue(pid, out var sid))
        {
            return sid;
        }

        var identity = new WindowsProcessLookup("").Resolve(pid, DateTimeOffset.UtcNow);
        sid = identity.OwnerSid;
        if (cache.Count > 4000) cache.Clear();
        cache[pid] = sid;
        return sid;
    }

    private void StopSubscriber(string sid)
    {
        lock (_gate)
        {
            if (_subscribers.Remove(sid, out var sub))
            {
                sub.Dispose();
            }
        }
    }

    private bool HasSubscribers()
    {
        lock (_gate) return _subscribers.Count > 0;
    }

    private void StopSession()
    {
        lock (_gate)
        {
            _pump?.Cancel();
            _session.Stop();
        }
    }

    private static async Task WriteAsync(Stream pipe, IpcStatus status, CancellationToken ct)
    {
        var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(status) + "\n");
        await pipe.WriteAsync(bytes, ct);
        await pipe.FlushAsync(ct);
    }

    private sealed class Subscriber : IDisposable
    {
        private readonly Queue<IpcEventMessage> _queue = new();
        public Subscriber(string sid) => Sid = sid;
        public string Sid { get; }

        public void Enqueue(IpcEventMessage ev)
        {
            lock (_queue)
            {
                if (_queue.Count > 5000)
                {
                    _queue.Dequeue();
                }

                _queue.Enqueue(ev);
            }
        }

        public List<IpcEventMessage> Take(int max)
        {
            lock (_queue)
            {
                var list = new List<IpcEventMessage>();
                while (list.Count < max && _queue.Count > 0)
                {
                    list.Add(_queue.Dequeue());
                }

                return list;
            }
        }

        public void Dispose()
        {
            lock (_queue) _queue.Clear();
        }
    }
}
