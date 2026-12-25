using NetComMonitor.Core;

// Linux 上でも仕様の判定ロジックを再生検証するための自己試験。
var failed = 0;
failed += Check("T02 bytes", () =>
{
    var engine = new MonitorEngine(new EngineOptions { CurrentUserSid = "S-1" });
    engine.Start(DateTimeOffset.UtcNow, CollectMode.Detailed);
    engine.TryEnableDetailed(DateTimeOffset.UtcNow, true, null);
    var lookup = new MapProcessLookup(new()
    {
        [1] = new ProcessIdentity
        {
            Pid = 1, OwnerSid = "S-1", Attribution = AttributionStatus.Owned, AppId = "a",
            DisplayName = "a", Sha256 = "x", Signature = SignatureState.Signed, ImagePath = "/a"
        }
    });
    var t = DateTimeOffset.UtcNow;
    engine.ReplayEvents(
    [
        new NetworkEvent { ObservedAtUtc = t, Kind = NetworkEventKind.TcpSend, Protocol = TransportProtocol.Tcp, Family = IpFamily.IPv4, Pid = 1, Size = 1024, SourceIp = "10.0.0.1", DestIp = "8.8.8.8", SourcePort = 1, DestPort = 443 },
        new NetworkEvent { ObservedAtUtc = t, Kind = NetworkEventKind.TcpRecv, Protocol = TransportProtocol.Tcp, Family = IpFamily.IPv4, Pid = 1, Size = 512, SourceIp = "8.8.8.8", DestIp = "10.0.0.1", SourcePort = 443, DestPort = 1 },
        new NetworkEvent { ObservedAtUtc = t, Kind = NetworkEventKind.UdpSend, Protocol = TransportProtocol.Udp, Family = IpFamily.IPv4, Pid = 1, Size = 1024, SourceIp = "10.0.0.1", DestIp = "1.1.1.1", SourcePort = 2, DestPort = 53 },
        new NetworkEvent { ObservedAtUtc = t, Kind = NetworkEventKind.UdpRecv, Protocol = TransportProtocol.Udp, Family = IpFamily.IPv4, Pid = 1, Size = 512, SourceIp = "1.1.1.1", DestIp = "10.0.0.1", SourcePort = 53, DestPort = 2 },
        new NetworkEvent { ObservedAtUtc = t, Kind = NetworkEventKind.TcpRetransmit, Protocol = TransportProtocol.Tcp, Family = IpFamily.IPv4, Pid = 1, Size = 1024, SourceIp = "10.0.0.1", DestIp = "8.8.8.8", SourcePort = 1, DestPort = 443 }
    ], lookup, false);
    var tot = engine.Aggregator.Totals();
    return tot.Sent == 2048 && tot.Recv == 1024;
});

Console.WriteLine(failed == 0 ? "自己試験に成功しました。" : $"自己試験に失敗しました: {failed}");
return failed == 0 ? 0 : 1;

static int Check(string name, Func<bool> body)
{
    try
    {
        var ok = body();
        Console.WriteLine((ok ? "PASS " : "FAIL ") + name);
        return ok ? 0 : 1;
    }
    catch (Exception ex)
    {
        Console.WriteLine("FAIL " + name + " " + ex.Message);
        return 1;
    }
}
