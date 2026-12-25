using System.Text.Json;
using System.Text.Json.Serialization;

namespace NetComMonitor.Core;

public static class IpcProtocol
{
    public const string PipeName = "NetComMonitor.Collector";
    public const string SessionName = "NetComMonitor.SystemTrace";

    public static readonly HashSet<string> AllowedCommands = new(StringComparer.OrdinalIgnoreCase)
    {
        "start", "status", "subscribe", "stop"
    };

    public static bool IsAllowed(string? command) =>
        command is not null && AllowedCommands.Contains(command);

    public static bool SidEquals(string? callerSid, string? expectedSid) =>
        !string.IsNullOrWhiteSpace(callerSid) &&
        !string.IsNullOrWhiteSpace(expectedSid) &&
        string.Equals(callerSid, expectedSid, StringComparison.OrdinalIgnoreCase);
}

public sealed class IpcRequest
{
    [JsonPropertyName("cmd")]
    public string Cmd { get; set; } = "";

    public bool ContainsForbiddenFields(string rawJson)
    {
        using var doc = JsonDocument.Parse(string.IsNullOrWhiteSpace(rawJson) ? "{}" : rawJson);
        foreach (var prop in doc.RootElement.EnumerateObject())
        {
            if (!prop.Name.Equals("cmd", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}

public sealed class IpcStatus
{
    public bool Ok { get; set; }
    public string? Error { get; set; }
    public bool Running { get; set; }
    public int EventsLost { get; set; }
    public int QueueOverflow { get; set; }
    public int UnknownFormat { get; set; }
    public string? Reason { get; set; }
}

public sealed class IpcEventMessage
{
    public string Type { get; set; } = "event";
    public DateTimeOffset ObservedAtUtc { get; set; }
    public string Kind { get; set; } = "";
    public string Protocol { get; set; } = "";
    public string Family { get; set; } = "";
    public int Pid { get; set; }
    public uint Size { get; set; }
    public string SourceIp { get; set; } = "";
    public int SourcePort { get; set; }
    public string DestIp { get; set; } = "";
    public int DestPort { get; set; }
    public string? OwnerSid { get; set; }
}
