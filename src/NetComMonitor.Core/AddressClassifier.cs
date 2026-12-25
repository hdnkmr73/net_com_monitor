using System.Net;
using System.Net.Sockets;

namespace NetComMonitor.Core;

public sealed class AddressClassifier
{
    private readonly List<Cidr> _internal = [];

    public IReadOnlyList<string> InternalRanges => _internal.Select(c => c.Text).ToList();

    public void SetInternalRanges(IEnumerable<string> ranges)
    {
        _internal.Clear();
        foreach (var raw in ranges)
        {
            if (Cidr.TryParse(raw, out var cidr))
            {
                _internal.Add(cidr);
            }
        }
    }

    public AddressClass Classify(string? ipText)
    {
        if (string.IsNullOrWhiteSpace(ipText) || !IPAddress.TryParse(ipText, out var ip))
        {
            return AddressClass.Unclassifiable;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (IPAddress.IsLoopback(ip))
        {
            return AddressClass.Loopback;
        }

        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
        {
            return AddressClass.Unspecified;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            if (b[0] == 10) return AddressClass.Private;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return AddressClass.Private;
            if (b[0] == 192 && b[1] == 168) return AddressClass.Private;
            if (b[0] == 169 && b[1] == 254) return AddressClass.LinkLocal;
            if (b[0] >= 224 && b[0] <= 239) return AddressClass.Multicast;
            if (b[0] == 255 && b[1] == 255 && b[2] == 255 && b[3] == 255) return AddressClass.Broadcast;
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return AddressClass.Private; // CGNAT
            if (b[0] == 0) return AddressClass.Unspecified;
            if (b[0] >= 240) return AddressClass.Unclassifiable;
        }
        else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv6LinkLocal) return AddressClass.LinkLocal;
            if (ip.IsIPv6Multicast) return AddressClass.Multicast;
            if (ip.IsIPv6SiteLocal) return AddressClass.Private;
            var b = ip.GetAddressBytes();
            if ((b[0] & 0xFE) == 0xFC) return AddressClass.Private; // ULA fc00::/7
        }
        else
        {
            return AddressClass.Unclassifiable;
        }

        foreach (var cidr in _internal)
        {
            if (cidr.Contains(ip))
            {
                return AddressClass.Private;
            }
        }

        return AddressClass.ExternalUnicast;
    }

    public bool IsExternal(string? ipText) => Classify(ipText) == AddressClass.ExternalUnicast;

    public bool IsHold(string? ipText)
    {
        var c = Classify(ipText);
        return c is AddressClass.Unclassifiable or AddressClass.Unspecified;
    }

    private readonly struct Cidr
    {
        public string Text { get; }
        private readonly byte[] _network;
        private readonly int _prefix;
        private readonly AddressFamily _family;

        private Cidr(string text, byte[] network, int prefix, AddressFamily family)
        {
            Text = text;
            _network = network;
            _prefix = prefix;
            _family = family;
        }

        public static bool TryParse(string text, out Cidr cidr)
        {
            cidr = default;
            var parts = text.Split('/', 2, StringSplitOptions.TrimEntries);
            if (parts.Length == 0 || !IPAddress.TryParse(parts[0], out var ip))
            {
                return false;
            }

            var bytes = ip.GetAddressBytes();
            var max = bytes.Length * 8;
            var prefix = max;
            if (parts.Length == 2 && (!int.TryParse(parts[1], out prefix) || prefix < 0 || prefix > max))
            {
                return false;
            }

            cidr = new Cidr(text.Trim(), bytes, prefix, ip.AddressFamily);
            return true;
        }

        public bool Contains(IPAddress ip)
        {
            if (ip.AddressFamily != _family)
            {
                return false;
            }

            var bytes = ip.GetAddressBytes();
            var bits = _prefix;
            for (var i = 0; i < bytes.Length; i++)
            {
                if (bits <= 0) break;
                var mask = bits >= 8 ? 0xFF : (byte)(0xFF << (8 - bits));
                if ((bytes[i] & mask) != (_network[i] & mask))
                {
                    return false;
                }

                bits -= 8;
            }

            return true;
        }
    }
}
