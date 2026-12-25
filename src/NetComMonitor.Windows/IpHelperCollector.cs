using System.Net;
using System.Runtime.InteropServices;
using NetComMonitor.Core;

namespace NetComMonitor.Windows;

public sealed class IpHelperCollector
{
    private readonly Dictionary<string, DateTimeOffset> _lastSuccess = new(StringComparer.Ordinal);

    public SnapshotBatch Capture()
    {
        var now = DateTimeOffset.UtcNow;
        return new SnapshotBatch
        {
            CapturedAtUtc = now,
            Families =
            [
                QueryTcp(IpFamily.IPv4, now),
                QueryTcp(IpFamily.IPv6, now),
                QueryUdp(IpFamily.IPv4, now),
                QueryUdp(IpFamily.IPv6, now)
            ]
        };
    }

    private FamilySnapshot QueryTcp(IpFamily family, DateTimeOffset now)
    {
        var af = family == IpFamily.IPv4 ? NativeMethods.AF_INET : NativeMethods.AF_INET6;
        try
        {
            var rows = family == IpFamily.IPv4 ? ReadTcp4(now) : ReadTcp6(now);
            _lastSuccess[Key(family, TransportProtocol.Tcp)] = now;
            return Ok(family, TransportProtocol.Tcp, now, rows);
        }
        catch (Exception ex)
        {
            return Fail(family, TransportProtocol.Tcp, now, ex.Message);
        }
    }

    private FamilySnapshot QueryUdp(IpFamily family, DateTimeOffset now)
    {
        var af = family == IpFamily.IPv4 ? NativeMethods.AF_INET : NativeMethods.AF_INET6;
        try
        {
            var rows = family == IpFamily.IPv4 ? ReadUdp4(now) : ReadUdp6(now);
            _lastSuccess[Key(family, TransportProtocol.Udp)] = now;
            return Ok(family, TransportProtocol.Udp, now, rows);
        }
        catch (Exception ex)
        {
            return Fail(family, TransportProtocol.Udp, now, ex.Message);
        }
    }

    private FamilySnapshot Ok(IpFamily family, TransportProtocol protocol, DateTimeOffset now, List<ConnectionObservation> rows) => new()
    {
        Family = family,
        Protocol = protocol,
        Succeeded = true,
        AttemptedAtUtc = now,
        LastSuccessAtUtc = now,
        Rows = rows
    };

    private FamilySnapshot Fail(IpFamily family, TransportProtocol protocol, DateTimeOffset now, string error)
    {
        _lastSuccess.TryGetValue(Key(family, protocol), out var last);
        return new FamilySnapshot
        {
            Family = family,
            Protocol = protocol,
            Succeeded = false,
            AttemptedAtUtc = now,
            LastSuccessAtUtc = last == default ? null : last,
            Error = error
        };
    }

    private static string Key(IpFamily family, TransportProtocol protocol) => family + ":" + protocol;

    private static List<ConnectionObservation> ReadTcp4(DateTimeOffset now)
    {
        var buffer = QueryTable((IntPtr ptr, ref int size) => NativeMethods.GetExtendedTcpTable(ptr, ref size, true, NativeMethods.AF_INET, NativeMethods.TCP_TABLE_OWNER_PID_ALL, 0));
        var count = Marshal.ReadInt32(buffer);
        var list = new List<ConnectionObservation>(count);
        var offset = 4;
        var rowSize = Marshal.SizeOf<NativeMethods.MIB_TCPROW_OWNER_PID>();
        for (var i = 0; i < count; i++)
        {
            var row = Marshal.PtrToStructure<NativeMethods.MIB_TCPROW_OWNER_PID>(buffer + offset);
            offset += rowSize;
            var listen = row.dwState == 2;
            list.Add(new ConnectionObservation
            {
                ObservedAtUtc = now,
                Kind = listen ? FlowKind.TcpListen : FlowKind.TcpConnection,
                Protocol = TransportProtocol.Tcp,
                Family = IpFamily.IPv4,
                LocalIp = new IPAddress(row.dwLocalAddr).ToString(),
                LocalPort = Port(row.dwLocalPort),
                RemoteIp = listen ? null : new IPAddress(row.dwRemoteAddr).ToString(),
                RemotePort = listen ? null : Port(row.dwRemotePort),
                TcpState = TcpStateName(row.dwState),
                Pid = (int)row.dwOwningPid,
                Direction = FlowDirection.Unknown,
                Source = ObservationSource.Snapshot
            });
        }

        Marshal.FreeHGlobal(buffer);
        return list;
    }

    private static List<ConnectionObservation> ReadTcp6(DateTimeOffset now)
    {
        var buffer = QueryTable((IntPtr ptr, ref int size) => NativeMethods.GetExtendedTcpTable(ptr, ref size, true, NativeMethods.AF_INET6, NativeMethods.TCP_TABLE_OWNER_PID_ALL, 0));
        var count = Marshal.ReadInt32(buffer);
        var list = new List<ConnectionObservation>(count);
        var offset = 4;
        var rowSize = Marshal.SizeOf<NativeMethods.MIB_TCP6ROW_OWNER_PID>();
        for (var i = 0; i < count; i++)
        {
            var row = Marshal.PtrToStructure<NativeMethods.MIB_TCP6ROW_OWNER_PID>(buffer + offset);
            offset += rowSize;
            var listen = row.dwState == 2;
            list.Add(new ConnectionObservation
            {
                ObservedAtUtc = now,
                Kind = listen ? FlowKind.TcpListen : FlowKind.TcpConnection,
                Protocol = TransportProtocol.Tcp,
                Family = IpFamily.IPv6,
                LocalIp = new IPAddress(row.ucLocalAddr, row.dwLocalScopeId).ToString(),
                LocalPort = Port(row.dwLocalPort),
                RemoteIp = listen ? null : new IPAddress(row.ucRemoteAddr, row.dwRemoteScopeId).ToString(),
                RemotePort = listen ? null : Port(row.dwRemotePort),
                TcpState = TcpStateName(row.dwState),
                Pid = (int)row.dwOwningPid,
                Direction = FlowDirection.Unknown,
                Source = ObservationSource.Snapshot
            });
        }

        Marshal.FreeHGlobal(buffer);
        return list;
    }

    private static List<ConnectionObservation> ReadUdp4(DateTimeOffset now)
    {
        var buffer = QueryTable((IntPtr ptr, ref int size) => NativeMethods.GetExtendedUdpTable(ptr, ref size, true, NativeMethods.AF_INET, NativeMethods.UDP_TABLE_OWNER_PID, 0));
        var count = Marshal.ReadInt32(buffer);
        var list = new List<ConnectionObservation>(count);
        var offset = 4;
        var rowSize = Marshal.SizeOf<NativeMethods.MIB_UDPROW_OWNER_PID>();
        for (var i = 0; i < count; i++)
        {
            var row = Marshal.PtrToStructure<NativeMethods.MIB_UDPROW_OWNER_PID>(buffer + offset);
            offset += rowSize;
            list.Add(new ConnectionObservation
            {
                ObservedAtUtc = now,
                Kind = FlowKind.UdpLocal,
                Protocol = TransportProtocol.Udp,
                Family = IpFamily.IPv4,
                LocalIp = new IPAddress(row.dwLocalAddr).ToString(),
                LocalPort = Port(row.dwLocalPort),
                Pid = (int)row.dwOwningPid,
                Source = ObservationSource.Snapshot
            });
        }

        Marshal.FreeHGlobal(buffer);
        return list;
    }

    private static List<ConnectionObservation> ReadUdp6(DateTimeOffset now)
    {
        var buffer = QueryTable((IntPtr ptr, ref int size) => NativeMethods.GetExtendedUdpTable(ptr, ref size, true, NativeMethods.AF_INET6, NativeMethods.UDP_TABLE_OWNER_PID, 0));
        var count = Marshal.ReadInt32(buffer);
        var list = new List<ConnectionObservation>(count);
        var offset = 4;
        var rowSize = Marshal.SizeOf<NativeMethods.MIB_UDP6ROW_OWNER_PID>();
        for (var i = 0; i < count; i++)
        {
            var row = Marshal.PtrToStructure<NativeMethods.MIB_UDP6ROW_OWNER_PID>(buffer + offset);
            offset += rowSize;
            list.Add(new ConnectionObservation
            {
                ObservedAtUtc = now,
                Kind = FlowKind.UdpLocal,
                Protocol = TransportProtocol.Udp,
                Family = IpFamily.IPv6,
                LocalIp = new IPAddress(row.ucLocalAddr, row.dwLocalScopeId).ToString(),
                LocalPort = Port(row.dwLocalPort),
                Pid = (int)row.dwOwningPid,
                Source = ObservationSource.Snapshot
            });
        }

        Marshal.FreeHGlobal(buffer);
        return list;
    }

    private delegate uint TableQuery(IntPtr ptr, ref int size);

    private static IntPtr QueryTable(TableQuery query)
    {
        var size = 0;
        query(IntPtr.Zero, ref size);
        for (var attempt = 0; attempt < 3; attempt++)
        {
            if (size <= 0)
            {
                size = 64 * 1024;
            }

            var buffer = Marshal.AllocHGlobal(size);
            var rc = query(buffer, ref size);
            if (rc == NativeMethods.NO_ERROR)
            {
                return buffer;
            }

            Marshal.FreeHGlobal(buffer);
            if (rc != NativeMethods.ERROR_INSUFFICIENT_BUFFER)
            {
                throw new InvalidOperationException("テーブル取得に失敗しました: " + rc);
            }
        }

        throw new InvalidOperationException("テーブルが列挙中に拡大し、再試行上限に達しました。");
    }

    public static int Port(uint packed)
    {
        var low = packed & 0xFFFF;
        return (int)(((low & 0xFF) << 8) | ((low >> 8) & 0xFF));
    }

    public static string TcpStateName(uint state) => state switch
    {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => state.ToString()
    };
}
