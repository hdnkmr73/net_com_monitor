using System.Buffers.Binary;
using System.Net;

namespace NetComMonitor.Core;

public sealed class EtwParseResult
{
    public NetworkEvent? Event { get; init; }
    public bool UnknownFormat { get; init; }
    public string? Reason { get; init; }
}

/// <summary>
/// MOF TcpIp / UdpIp ペイロードを解釈する。未知の版や長さは集計せず診断に回す。
/// </summary>
public static class EtwPayloadParser
{
    public static readonly Guid TcpIpGuid = Guid.Parse("9a280ac0-c8e0-11d1-84e2-00c04fb998a2");
    public static readonly Guid UdpIpGuid = Guid.Parse("bf3a50c5-a9c9-4988-a005-2df0b7c80f80");

    public static EtwParseResult Parse(Guid provider, byte opcode, byte version, ReadOnlySpan<byte> payload, DateTimeOffset at)
    {
        if (provider == TcpIpGuid)
        {
            return ParseTcp(opcode, version, payload, at);
        }

        if (provider == UdpIpGuid)
        {
            return ParseUdp(opcode, version, payload, at);
        }

        return new EtwParseResult { UnknownFormat = true, Reason = "provider" };
    }

    private static EtwParseResult ParseTcp(byte opcode, byte version, ReadOnlySpan<byte> payload, DateTimeOffset at)
    {
        var kind = opcode switch
        {
            10 => NetworkEventKind.TcpSend,
            11 => NetworkEventKind.TcpRecv,
            12 => NetworkEventKind.TcpConnect,
            13 => NetworkEventKind.TcpDisconnect,
            14 => NetworkEventKind.TcpRetransmit,
            15 => NetworkEventKind.TcpAccept,
            16 => NetworkEventKind.TcpReconnect,
            17 => NetworkEventKind.TcpFail,
            18 => NetworkEventKind.TcpCopy,
            26 => NetworkEventKind.TcpSend,
            27 => NetworkEventKind.TcpRecv,
            28 => NetworkEventKind.TcpConnect,
            29 => NetworkEventKind.TcpDisconnect,
            30 => NetworkEventKind.TcpRetransmit,
            31 => NetworkEventKind.TcpAccept,
            32 => NetworkEventKind.TcpReconnect,
            34 => NetworkEventKind.TcpCopy,
            _ => NetworkEventKind.Unknown
        };

        if (kind == NetworkEventKind.Unknown)
        {
            return new EtwParseResult { UnknownFormat = true, Reason = $"tcp-opcode-{opcode}" };
        }

        var ipv6 = opcode >= 26;
        var min = ipv6 ? Ipv6MinLength(kind) : Ipv4MinLength(kind);
        if (payload.Length < min)
        {
            return new EtwParseResult { UnknownFormat = true, Reason = $"tcp-len-{payload.Length}-v{version}" };
        }

        if (!TryReadEndpoints(payload, ipv6, out var pid, out var size, out var daddr, out var saddr, out var dport, out var sport, out var connid, kind))
        {
            return new EtwParseResult { UnknownFormat = true, Reason = "tcp-fields" };
        }

        return new EtwParseResult
        {
            Event = new NetworkEvent
            {
                ObservedAtUtc = at,
                Kind = kind,
                Protocol = TransportProtocol.Tcp,
                Family = ipv6 ? IpFamily.IPv6 : IpFamily.IPv4,
                Pid = pid,
                Size = size,
                DestIp = daddr,
                SourceIp = saddr,
                DestPort = dport,
                SourcePort = sport,
                ConnId = connid,
                EventVersion = version,
                Opcode = opcode
            }
        };
    }

    private static EtwParseResult ParseUdp(byte opcode, byte version, ReadOnlySpan<byte> payload, DateTimeOffset at)
    {
        var kind = opcode switch
        {
            10 => NetworkEventKind.UdpSend,
            11 => NetworkEventKind.UdpRecv,
            17 => NetworkEventKind.UdpFail,
            26 => NetworkEventKind.UdpSend,
            27 => NetworkEventKind.UdpRecv,
            _ => NetworkEventKind.Unknown
        };

        if (kind == NetworkEventKind.Unknown)
        {
            return new EtwParseResult { UnknownFormat = true, Reason = $"udp-opcode-{opcode}" };
        }

        var ipv6 = opcode >= 26;
        var min = ipv6 ? 8 + 16 + 16 + 2 + 2 + 4 + 4 : 8 + 4 + 4 + 2 + 2 + 4 + 4;
        if (payload.Length < min)
        {
            return new EtwParseResult { UnknownFormat = true, Reason = $"udp-len-{payload.Length}-v{version}" };
        }

        if (!TryReadEndpoints(payload, ipv6, out var pid, out var size, out var daddr, out var saddr, out var dport, out var sport, out var connid, kind))
        {
            return new EtwParseResult { UnknownFormat = true, Reason = "udp-fields" };
        }

        return new EtwParseResult
        {
            Event = new NetworkEvent
            {
                ObservedAtUtc = at,
                Kind = kind,
                Protocol = TransportProtocol.Udp,
                Family = ipv6 ? IpFamily.IPv6 : IpFamily.IPv4,
                Pid = pid,
                Size = size,
                DestIp = daddr,
                SourceIp = saddr,
                DestPort = dport,
                SourcePort = sport,
                ConnId = connid,
                EventVersion = version,
                Opcode = opcode
            }
        };
    }

    private static int Ipv4MinLength(NetworkEventKind kind) =>
        kind is NetworkEventKind.TcpConnect or NetworkEventKind.TcpAccept ? 48 : 32;

    private static int Ipv6MinLength(NetworkEventKind kind) =>
        kind is NetworkEventKind.TcpConnect or NetworkEventKind.TcpAccept ? 72 : 56;

    private static bool TryReadEndpoints(
        ReadOnlySpan<byte> payload,
        bool ipv6,
        out int pid,
        out uint size,
        out string daddr,
        out string saddr,
        out int dport,
        out int sport,
        out uint connid,
        NetworkEventKind kind)
    {
        pid = 0;
        size = 0;
        daddr = "";
        saddr = "";
        dport = 0;
        sport = 0;
        connid = 0;

        var o = 0;
        pid = BinaryPrimitives.ReadInt32LittleEndian(payload[o..]);
        o += 4;
        size = BinaryPrimitives.ReadUInt32LittleEndian(payload[o..]);
        o += 4;

        if (ipv6)
        {
            daddr = new IPAddress(payload.Slice(o, 16)).ToString();
            o += 16;
            saddr = new IPAddress(payload.Slice(o, 16)).ToString();
            o += 16;
        }
        else
        {
            daddr = new IPAddress(payload.Slice(o, 4)).ToString();
            o += 4;
            saddr = new IPAddress(payload.Slice(o, 4)).ToString();
            o += 4;
        }

        dport = ReadPort(payload[o..]);
        o += 2;
        sport = ReadPort(payload[o..]);
        o += 2;

        if (kind is NetworkEventKind.TcpConnect or NetworkEventKind.TcpAccept)
        {
            // mss, sackopt, tsopt, wsopt, rcvwin, rcvwinscale, sndwinscale, seqnum, connid
            if (payload.Length < o + 8 + 4 + 2 + 2 + 4 + 4)
            {
                return false;
            }

            o += 8; // 4 x uint16
            o += 4; // rcvwin
            o += 2; // rcvwinscale
            o += 2; // sndwinscale
            o += 4; // seqnum
            connid = BinaryPrimitives.ReadUInt32LittleEndian(payload[o..]);
        }
        else if (kind == NetworkEventKind.TcpSend)
        {
            // startime, endtime, seqnum, connid
            if (payload.Length < o + 16)
            {
                connid = 0;
                return true;
            }

            o += 12;
            connid = BinaryPrimitives.ReadUInt32LittleEndian(payload[o..]);
        }
        else
        {
            // seqnum, connid (TCP type group 1 / UDP)
            if (payload.Length >= o + 8)
            {
                o += 4;
                connid = BinaryPrimitives.ReadUInt32LittleEndian(payload[o..]);
            }
        }

        return true;
    }

    /// <summary>MOF Port はネットワークバイトオーダー。</summary>
    public static int ReadPort(ReadOnlySpan<byte> twoBytes)
    {
        return (twoBytes[0] << 8) | twoBytes[1];
    }

    public static byte[] BuildIpv4Payload(
        int pid,
        uint size,
        string daddr,
        string saddr,
        int dport,
        int sport,
        NetworkEventKind kind,
        uint connid = 1)
    {
        var connect = kind is NetworkEventKind.TcpConnect or NetworkEventKind.TcpAccept;
        var send = kind == NetworkEventKind.TcpSend;
        var len = connect ? 48 : send ? 40 : 32;
        var buf = new byte[len];
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(0), pid);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4), size);
        IPAddress.Parse(daddr).GetAddressBytes().CopyTo(buf, 8);
        IPAddress.Parse(saddr).GetAddressBytes().CopyTo(buf, 12);
        buf[16] = (byte)(dport >> 8);
        buf[17] = (byte)(dport & 0xFF);
        buf[18] = (byte)(sport >> 8);
        buf[19] = (byte)(sport & 0xFF);
        if (connect)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(44), connid);
        }
        else if (send)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(36), connid);
        }
        else
        {
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(28), connid);
        }

        return buf;
    }
}
