using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using NetComMonitor.Core;

namespace NetComMonitor.Windows;

public sealed class CollectorPipeClient
{
    public async Task<IpcStatus> SendAsync(string command, CancellationToken ct = default)
    {
        if (!IpcProtocol.IsAllowed(command))
        {
            return new IpcStatus { Ok = false, Error = "許可されていない要求です。" };
        }

        try
        {
            await using var pipe = new NamedPipeClientStream(".", IpcProtocol.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(1500, ct);
            var payload = JsonSerializer.Serialize(new IpcRequest { Cmd = command });
            await WriteAsync(pipe, payload, ct);
            var line = await ReadAsync(pipe, ct);
            return JsonSerializer.Deserialize<IpcStatus>(line) ?? new IpcStatus { Ok = false, Error = "応答を解釈できません。" };
        }
        catch (Exception ex)
        {
            return new IpcStatus { Ok = false, Error = "収集サービスに接続できません: " + ex.Message };
        }
    }

    public async Task SubscribeAsync(Func<IpcEventMessage, Task> onEvent, CancellationToken ct)
    {
        await using var pipe = new NamedPipeClientStream(".", IpcProtocol.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(1500, ct);
        await WriteAsync(pipe, JsonSerializer.Serialize(new IpcRequest { Cmd = "subscribe" }), ct);
        while (!ct.IsCancellationRequested && pipe.IsConnected)
        {
            var line = await ReadAsync(pipe, ct);
            if (string.IsNullOrWhiteSpace(line))
            {
                break;
            }

            if (line.Contains("\"cmd\"", StringComparison.Ordinal) || line.Contains("\"Ok\"", StringComparison.Ordinal) || line.Contains("\"ok\"", StringComparison.Ordinal))
            {
                continue;
            }

            var ev = JsonSerializer.Deserialize<IpcEventMessage>(line);
            if (ev is not null && ev.Type == "event")
            {
                await onEvent(ev);
            }
        }
    }

    private static async Task WriteAsync(Stream stream, string text, CancellationToken ct)
    {
        var bytes = Encoding.UTF8.GetBytes(text + "\n");
        await stream.WriteAsync(bytes, ct);
        await stream.FlushAsync(ct);
    }

    private static async Task<string> ReadAsync(Stream stream, CancellationToken ct)
    {
        var buffer = new byte[1];
        var sb = new StringBuilder();
        while (true)
        {
            var n = await stream.ReadAsync(buffer, ct);
            if (n == 0) break;
            if (buffer[0] == (byte)'\n') break;
            sb.Append((char)buffer[0]);
            if (sb.Length > 1_000_000) break;
        }

        return sb.ToString();
    }
}

public static class PipeSecurityFactory
{
    public static PipeSecurity Create()
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        return security;
    }
}
