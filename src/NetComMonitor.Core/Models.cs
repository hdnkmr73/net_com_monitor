namespace NetComMonitor.Core;

public enum CollectMode
{
    Standard,
    Detailed
}

public enum TransportProtocol
{
    Tcp,
    Udp
}

public enum IpFamily
{
    IPv4,
    IPv6
}

public enum FlowKind
{
    TcpListen,
    TcpConnection,
    UdpLocal
}

public enum FlowDirection
{
    Unknown,
    Outbound,
    Inbound,
    Listen
}

public enum SignatureState
{
    Unknown,
    Signed,
    Unsigned,
    Unverifiable
}

public enum AddressClass
{
    ExternalUnicast,
    Loopback,
    Private,
    LinkLocal,
    Multicast,
    Broadcast,
    Unspecified,
    Unclassifiable
}

public enum ObservationSource
{
    Snapshot,
    DetailedEvent
}

public enum NetworkEventKind
{
    TcpSend,
    TcpRecv,
    TcpConnect,
    TcpAccept,
    TcpDisconnect,
    TcpRetransmit,
    TcpReconnect,
    TcpCopy,
    TcpFail,
    UdpSend,
    UdpRecv,
    UdpFail,
    Unknown
}

public enum RuleId
{
    R1,
    R2,
    R3,
    R4
}

public enum AlertPriority
{
    Info,
    Attention,
    High
}

public enum AlertStatus
{
    Unconfirmed,
    Confirmed,
    Held
}

public enum AttributionStatus
{
    Owned,
    OtherUser,
    Exited,
    PidReuse,
    AccessDenied,
    Unknown
}

public sealed class ProcessIdentity
{
    public int Pid { get; init; }
    public DateTimeOffset? CreateTimeUtc { get; init; }
    public string? ImagePath { get; init; }
    public string? OwnerSid { get; init; }
    public string? Sha256 { get; init; }
    public SignatureState Signature { get; init; }
    public AttributionStatus Attribution { get; init; }
    public string AppId { get; init; } = "";
    public bool HashFailed { get; init; }
    public string DisplayName { get; init; } = "";
}

public sealed class ConnectionObservation
{
    public DateTimeOffset ObservedAtUtc { get; init; }
    public FlowKind Kind { get; init; }
    public TransportProtocol Protocol { get; init; }
    public IpFamily Family { get; init; }
    public string LocalIp { get; init; } = "";
    public int LocalPort { get; init; }
    public string? RemoteIp { get; init; }
    public int? RemotePort { get; init; }
    public string TcpState { get; init; } = "";
    public int Pid { get; init; }
    public FlowDirection Direction { get; init; } = FlowDirection.Unknown;
    public long? SentBytes { get; init; }
    public long? RecvBytes { get; init; }
    public ObservationSource Source { get; init; }
    public ProcessIdentity? Process { get; set; }
    public bool Ended { get; set; }

    public string FlowKey =>
        $"{Pid}|{Family}|{Protocol}|{LocalIp}|{LocalPort}|{RemoteIp}|{RemotePort}|{Kind}";
}

public sealed class FamilySnapshot
{
    public IpFamily Family { get; init; }
    public TransportProtocol Protocol { get; init; }
    public bool Succeeded { get; init; }
    public DateTimeOffset AttemptedAtUtc { get; init; }
    public DateTimeOffset? LastSuccessAtUtc { get; init; }
    public string? Error { get; init; }
    public List<ConnectionObservation> Rows { get; init; } = [];
}

public sealed class SnapshotBatch
{
    public DateTimeOffset CapturedAtUtc { get; init; }
    public List<FamilySnapshot> Families { get; init; } = [];
}

public sealed class NetworkEvent
{
    public DateTimeOffset ObservedAtUtc { get; init; }
    public NetworkEventKind Kind { get; init; }
    public TransportProtocol Protocol { get; init; }
    public IpFamily Family { get; init; }
    public int Pid { get; init; }
    public uint Size { get; init; }
    public string SourceIp { get; init; } = "";
    public int SourcePort { get; init; }
    public string DestIp { get; init; } = "";
    public int DestPort { get; init; }
    public uint ConnId { get; init; }
    public byte EventVersion { get; init; }
    public byte Opcode { get; init; }
    public bool CountsTowardBytes =>
        Kind is NetworkEventKind.TcpSend or NetworkEventKind.TcpRecv
            or NetworkEventKind.UdpSend or NetworkEventKind.UdpRecv;
    public bool IsRetransmitOnly => Kind == NetworkEventKind.TcpRetransmit;
    public bool IsOutbound => Kind is NetworkEventKind.TcpSend or NetworkEventKind.UdpSend;
    public bool IsTcpConnectStart => Kind == NetworkEventKind.TcpConnect;
}

public sealed class AppRecord
{
    public string AppId { get; set; } = "";
    public string ProtectedPath { get; set; } = "";
    public string? Sha256 { get; set; }
    public SignatureState Signature { get; set; }
    public DateTimeOffset FirstSeenUtc { get; set; }
    public DateTimeOffset LastSeenUtc { get; set; }
    public string DisplayName { get; set; } = "";
    public bool TemporaryId { get; set; }
}

public sealed class FlowMinute
{
    public DateTimeOffset MinuteUtc { get; set; }
    public string AppId { get; set; } = "";
    public string LocalIp { get; set; } = "";
    public int LocalPort { get; set; }
    public string RemoteIp { get; set; } = "";
    public int RemotePort { get; set; }
    public TransportProtocol Protocol { get; set; }
    public FlowDirection Direction { get; set; }
    public long SentBytes { get; set; }
    public long RecvBytes { get; set; }
    public CollectMode Mode { get; set; }
    public bool Gap { get; set; }
}

public sealed class AlertRecord
{
    public string AlertId { get; set; } = "";
    public string AppId { get; set; } = "";
    public string AppName { get; set; } = "";
    public RuleId Rule { get; set; }
    public int RuleVersion { get; set; } = RuleCatalog.Version;
    public AlertPriority Priority { get; set; }
    public AlertStatus Status { get; set; }
    public DateTimeOffset FirstAtUtc { get; set; }
    public DateTimeOffset LastAtUtc { get; set; }
    public int Count { get; set; }
    public double ObservedValue { get; set; }
    public double CompareValue { get; set; }
    public string Unit { get; set; } = "";
    public string Message { get; set; } = "";
    public string EvidenceJson { get; set; } = "{}";
    public bool HeldForGap { get; set; }
    public string? HoldReason { get; set; }
    public DateTimeOffset? MuteUntilUtc { get; set; }
}

public sealed class MuteRecord
{
    public string MuteId { get; set; } = "";
    public string AppId { get; set; } = "";
    public RuleId Rule { get; set; }
    public DateTimeOffset UntilUtc { get; set; }
    public string? FileSha256 { get; set; }
}

public sealed class CoverageRecord
{
    public long Id { get; set; }
    public DateTimeOffset StartUtc { get; set; }
    public DateTimeOffset EndUtc { get; set; }
    public CollectMode Mode { get; set; }
    public int DroppedEvents { get; set; }
    public string Reason { get; set; } = "";
    public string OsBuild { get; set; } = "";
}

public sealed class RuleHit
{
    public RuleId Rule { get; init; }
    public string AppId { get; init; } = "";
    public string AppName { get; init; } = "";
    public DateTimeOffset AtUtc { get; init; }
    public double ObservedValue { get; init; }
    public double CompareValue { get; init; }
    public string Unit { get; init; } = "";
    public AlertPriority Priority { get; init; }
    public bool Notify { get; init; }
    public bool Held { get; init; }
    public string? HoldReason { get; init; }
    public string Message { get; init; } = "";
    public Dictionary<string, string> Evidence { get; init; } = new();
}

public sealed class EngineSnapshot
{
    public CollectMode Mode { get; set; }
    public DateTimeOffset? LastUpdateUtc { get; set; }
    public string? DegradationReason { get; set; }
    public List<string> DisabledRules { get; set; } = [];
    public int UnconfirmedCount { get; set; }
    public int UnattributedCount { get; set; }
    public List<string> GapNotes { get; set; } = [];
    public List<ConnectionObservation> Current { get; set; } = [];
    public List<AlertRecord> Alerts { get; set; } = [];
    public List<(DateTimeOffset Minute, long? Sent, long? Recv)> HourlyTraffic { get; set; } = [];
    public string HistoryNote { get; set; } = "";
    public bool StorageFault { get; set; }
}

public static class RuleCatalog
{
    public const int Version = 1;
    public const long R3MinSendBytes = 100L * 1024 * 1024;
    public const long R3UnbaselinedBytes = 500L * 1024 * 1024;
    public const double R3Multiplier = 5.0;
    public const int R4DistinctIpThreshold = 30;
    public static readonly TimeSpan R4Window = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan CoalesceWindow = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan HighCorrelationWindow = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan HistoryLookback = TimeSpan.FromDays(30);
    public static readonly TimeSpan BaselineLookback = TimeSpan.FromDays(14);
}
