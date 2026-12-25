using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using NetComMonitor.Core;

namespace NetComMonitor.Windows;

public sealed class EtwTraceSession : IDisposable
{
    public static readonly Guid SessionGuid = Guid.Parse("3f8c2a11-6b47-4d91-9c5e-7a1b0e4d82f6");
    private readonly ConcurrentQueue<NetworkEvent> _queue = new();
    private NativeMethods.EventRecordCallback? _callback;
    private ulong _session;
    private ulong _trace = NativeMethods.INVALID_PROCESSTRACE_HANDLE;
    private Thread? _thread;
    private volatile bool _running;
    private IntPtr _propsPtr;
    public int UnknownFormat { get; private set; }
    public int QueueOverflow { get; private set; }
    public int EventsLost { get; private set; }
    public string? LastError { get; private set; }
    public bool IsRunning => _running;

    public bool TryStart(out string error)
    {
        error = "";
        try
        {
            StopOurSessionIfPresent();
            var name = IpcProtocol.SessionName;
            var nameBytes = (name.Length + 1) * 2;
            var size = Marshal.SizeOf<NativeMethods.EVENT_TRACE_PROPERTIES>() + nameBytes + 2;
            _propsPtr = Marshal.AllocHGlobal(size);
            Zero(_propsPtr, size);
            var props = new NativeMethods.EVENT_TRACE_PROPERTIES
            {
                Wnode = new NativeMethods.WNODE_HEADER
                {
                    BufferSize = (uint)size,
                    Guid = SessionGuid,
                    ClientContext = 1,
                    Flags = NativeMethods.WNODE_FLAG_TRACED_GUID
                },
                BufferSize = 64,
                MinimumBuffers = 8,
                MaximumBuffers = 64,
                LogFileMode = NativeMethods.EVENT_TRACE_REAL_TIME_MODE | NativeMethods.EVENT_TRACE_SYSTEM_LOGGER_MODE,
                FlushTimer = 1,
                EnableFlags = NativeMethods.EVENT_TRACE_FLAG_NETWORK_TCPIP | NativeMethods.EVENT_TRACE_FLAG_NO_SYSCONFIG,
                LoggerNameOffset = (uint)Marshal.SizeOf<NativeMethods.EVENT_TRACE_PROPERTIES>()
            };
            Marshal.StructureToPtr(props, _propsPtr, false);
            var rc = NativeMethods.StartTraceW(out _session, name, _propsPtr);
            if (rc == NativeMethods.ERROR_ACCESS_DENIED)
            {
                error = "詳細収集に必要な権限がありません。";
                return false;
            }

            if (rc != 0)
            {
                error = "ETW セッションを開始できませんでした: " + rc;
                return false;
            }

            _callback = OnEvent;
            var logfile = new NativeMethods.EVENT_TRACE_LOGFILEW
            {
                LoggerName = name,
                ProcessTraceMode = NativeMethods.PROCESS_TRACE_MODE_REAL_TIME | NativeMethods.PROCESS_TRACE_MODE_EVENT_RECORD,
                EventRecordCallback = _callback
            };
            _trace = NativeMethods.OpenTraceW(ref logfile);
            if (_trace == NativeMethods.INVALID_PROCESSTRACE_HANDLE || _trace == 0)
            {
                error = "OpenTrace に失敗しました。";
                Stop();
                return false;
            }

            _running = true;
            _thread = new Thread(Consume) { IsBackground = true, Name = "NetComMonitor.ETW" };
            _thread.Start();
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            LastError = error;
            return false;
        }
    }

    public List<NetworkEvent> Drain(int max = 4000)
    {
        var list = new List<NetworkEvent>();
        while (list.Count < max && _queue.TryDequeue(out var ev))
        {
            list.Add(ev);
        }

        RefreshLost();
        return list;
    }

    public void Stop()
    {
        _running = false;
        if (_trace != 0 && _trace != NativeMethods.INVALID_PROCESSTRACE_HANDLE)
        {
            NativeMethods.CloseTrace(_trace);
            _trace = NativeMethods.INVALID_PROCESSTRACE_HANDLE;
        }

        if (_session != 0 && _propsPtr != IntPtr.Zero)
        {
            NativeMethods.ControlTraceW(_session, IpcProtocol.SessionName, _propsPtr, NativeMethods.EVENT_TRACE_CONTROL_STOP);
            _session = 0;
        }

        _thread?.Join(2000);
        if (_propsPtr != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(_propsPtr);
            _propsPtr = IntPtr.Zero;
        }
    }

    public void Dispose() => Stop();

    private void Consume()
    {
        try
        {
            NativeMethods.ProcessTrace([_trace], 1, IntPtr.Zero, IntPtr.Zero);
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
        }
        finally
        {
            _running = false;
        }
    }

    private void OnEvent(ref NativeMethods.EVENT_RECORD record)
    {
        try
        {
            if (record.UserData == IntPtr.Zero || record.UserDataLength == 0)
            {
                return;
            }

            var payload = new byte[record.UserDataLength];
            Marshal.Copy(record.UserData, payload, 0, payload.Length);
            var at = DateTimeOffset.FromFileTime(record.EventHeader.TimeStamp);
            var parsed = EtwPayloadParser.Parse(
                record.EventHeader.ProviderId,
                record.EventHeader.EventDescriptor.Opcode,
                record.EventHeader.EventDescriptor.Version,
                payload,
                at);
            if (parsed.UnknownFormat)
            {
                UnknownFormat++;
                return;
            }

            if (parsed.Event is null)
            {
                return;
            }

            if (_queue.Count > 20000)
            {
                QueueOverflow++;
                return;
            }

            _queue.Enqueue(parsed.Event);
        }
        catch
        {
            UnknownFormat++;
        }
    }

    private void RefreshLost()
    {
        if (_propsPtr == IntPtr.Zero || _session == 0)
        {
            return;
        }

        NativeMethods.ControlTraceW(_session, IpcProtocol.SessionName, _propsPtr, NativeMethods.EVENT_TRACE_CONTROL_QUERY);
        var props = Marshal.PtrToStructure<NativeMethods.EVENT_TRACE_PROPERTIES>(_propsPtr);
        EventsLost = (int)props.EventsLost;
    }

    /// <summary>自セッション名の残骸だけを停止する。他セッションや上限は変更しない。</summary>
    private void StopOurSessionIfPresent()
    {
        var name = IpcProtocol.SessionName;
        var nameBytes = (name.Length + 1) * 2;
        var size = Marshal.SizeOf<NativeMethods.EVENT_TRACE_PROPERTIES>() + nameBytes + 2;
        var ptr = Marshal.AllocHGlobal(size);
        try
        {
            Zero(ptr, size);
            var props = new NativeMethods.EVENT_TRACE_PROPERTIES
            {
                Wnode = new NativeMethods.WNODE_HEADER
                {
                    BufferSize = (uint)size,
                    Flags = NativeMethods.WNODE_FLAG_TRACED_GUID
                },
                LoggerNameOffset = (uint)Marshal.SizeOf<NativeMethods.EVENT_TRACE_PROPERTIES>()
            };
            Marshal.StructureToPtr(props, ptr, false);
            NativeMethods.ControlTraceW(0, name, ptr, NativeMethods.EVENT_TRACE_CONTROL_STOP);
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }
    }

    private static void Zero(IntPtr ptr, int size)
    {
        for (var i = 0; i < size; i++)
        {
            Marshal.WriteByte(ptr, i, 0);
        }
    }
}
