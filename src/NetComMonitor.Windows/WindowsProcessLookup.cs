using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using NetComMonitor.Core;

namespace NetComMonitor.Windows;

public sealed class WindowsProcessLookup : IProcessLookup
{
    private readonly string _currentSid;
    private readonly Dictionary<string, (string Hash, SignatureState Sig)> _fileCache = new(StringComparer.OrdinalIgnoreCase);

    public WindowsProcessLookup(string? currentSid = null)
    {
        _currentSid = currentSid ?? WindowsIdentity.GetCurrent().User?.Value ?? "";
    }

    public ProcessIdentity Resolve(int pid, DateTimeOffset observedAtUtc)
    {
        if (pid <= 0)
        {
            return Unknown(pid, observedAtUtc, AttributionStatus.Unknown);
        }

        var handle = NativeMethods.OpenProcess(NativeMethods.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle == IntPtr.Zero)
        {
            var err = Marshal.GetLastWin32Error();
            return Unknown(pid, observedAtUtc, err == 5 ? AttributionStatus.AccessDenied : AttributionStatus.Exited);
        }

        try
        {
            if (!NativeMethods.GetProcessTimes(handle, out var created, out var exited, out _, out _))
            {
                return Unknown(pid, observedAtUtc, AttributionStatus.Unknown);
            }

            if (exited != 0)
            {
                return Unknown(pid, observedAtUtc, AttributionStatus.Exited);
            }

            var createTime = DateTimeOffset.FromFileTime(created);
            var path = QueryPath(handle);
            var sid = QueryOwnerSid(handle);
            var (hash, hashFailed) = HashFile(path);
            var signature = string.IsNullOrEmpty(path) ? SignatureState.Unverifiable : VerifySignature(path);
            var appId = hashFailed || string.IsNullOrEmpty(path) || hash is null
                ? AppIdentity.TemporaryId(pid, createTime, observedAtUtc)
                : AppIdentity.ComputeAppId(AppIdentity.NormalizePath(path), hash);

            var attribution = AttributionStatus.Owned;
            if (sid is null)
            {
                attribution = AttributionStatus.AccessDenied;
            }
            else if (!string.Equals(sid, _currentSid, StringComparison.OrdinalIgnoreCase))
            {
                attribution = AttributionStatus.OtherUser;
            }

            return new ProcessIdentity
            {
                Pid = pid,
                CreateTimeUtc = createTime,
                ImagePath = path,
                OwnerSid = sid,
                Sha256 = hash,
                Signature = signature,
                Attribution = attribution,
                AppId = appId,
                HashFailed = hashFailed,
                DisplayName = AppIdentity.DisplayName(path, pid)
            };
        }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }
    }

    private static string? QueryPath(IntPtr handle)
    {
        var sb = new StringBuilder(1024);
        var size = sb.Capacity;
        return NativeMethods.QueryFullProcessImageNameW(handle, 0, sb, ref size) ? sb.ToString() : null;
    }

    private static string? QueryOwnerSid(IntPtr process)
    {
        if (!NativeMethods.OpenProcessToken(process, NativeMethods.TOKEN_QUERY, out var token))
        {
            return null;
        }

        try
        {
            NativeMethods.GetTokenInformation(token, NativeMethods.TokenUser, IntPtr.Zero, 0, out var needed);
            var buffer = Marshal.AllocHGlobal(needed);
            try
            {
                if (!NativeMethods.GetTokenInformation(token, NativeMethods.TokenUser, buffer, needed, out _))
                {
                    return null;
                }

                var user = Marshal.PtrToStructure<NativeMethods.TOKEN_USER>(buffer);
                if (!NativeMethods.ConvertSidToStringSidW(user.User.Sid, out var sidPtr))
                {
                    return null;
                }

                try
                {
                    return Marshal.PtrToStringUni(sidPtr);
                }
                finally
                {
                    NativeMethods.LocalFree(sidPtr);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        finally
        {
            NativeMethods.CloseHandle(token);
        }
    }

    private (string? Hash, bool Failed) HashFile(string? path)
    {
        if (string.IsNullOrEmpty(path) || !File.Exists(path))
        {
            return (null, true);
        }

        try
        {
            if (_fileCache.TryGetValue(path, out var cached))
            {
                return (cached.Hash, false);
            }

            using var stream = File.OpenRead(path);
            var hash = Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
            _fileCache[path] = (hash, SignatureState.Unknown);
            return (hash, false);
        }
        catch
        {
            return (null, true);
        }
    }

    public static SignatureState VerifySignature(string path)
    {
        var fileInfo = new NativeMethods.WINTRUST_FILE_INFO
        {
            cbStruct = (uint)Marshal.SizeOf<NativeMethods.WINTRUST_FILE_INFO>(),
            pcwszFilePath = path,
            hFile = IntPtr.Zero,
            pgKnownSubject = IntPtr.Zero
        };
        var filePtr = Marshal.AllocHGlobal(Marshal.SizeOf<NativeMethods.WINTRUST_FILE_INFO>());
        var dataPtr = Marshal.AllocHGlobal(Marshal.SizeOf<NativeMethods.WINTRUST_DATA>());
        try
        {
            Marshal.StructureToPtr(fileInfo, filePtr, false);
            var data = new NativeMethods.WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<NativeMethods.WINTRUST_DATA>(),
                dwUIChoice = NativeMethods.WTD_UI_NONE,
                fdwRevocationChecks = NativeMethods.WTD_REVOKE_NONE,
                dwUnionChoice = NativeMethods.WTD_CHOICE_FILE,
                pFile = filePtr,
                dwStateAction = NativeMethods.WTD_STATEACTION_VERIFY,
                dwProvFlags = NativeMethods.WTD_CACHE_ONLY_URL_RETRIEVAL | NativeMethods.WTD_REVOCATION_CHECK_NONE
            };
            Marshal.StructureToPtr(data, dataPtr, false);
            var result = NativeMethods.WinVerifyTrust(new IntPtr(-1), NativeMethods.WINTRUST_ACTION_GENERIC_VERIFY_V2, dataPtr);
            data = Marshal.PtrToStructure<NativeMethods.WINTRUST_DATA>(dataPtr);
            data.dwStateAction = NativeMethods.WTD_STATEACTION_CLOSE;
            Marshal.StructureToPtr(data, dataPtr, false);
            NativeMethods.WinVerifyTrust(new IntPtr(-1), NativeMethods.WINTRUST_ACTION_GENERIC_VERIFY_V2, dataPtr);

            if (result == 0)
            {
                return SignatureState.Signed;
            }

            // TRUST_E_NOSIGNATURE
            if ((uint)result == 0x800B0100)
            {
                return SignatureState.Unsigned;
            }

            return SignatureState.Unverifiable;
        }
        catch
        {
            return SignatureState.Unverifiable;
        }
        finally
        {
            Marshal.FreeHGlobal(filePtr);
            Marshal.FreeHGlobal(dataPtr);
        }
    }

    private static ProcessIdentity Unknown(int pid, DateTimeOffset at, AttributionStatus status) => new()
    {
        Pid = pid,
        Attribution = status,
        AppId = AppIdentity.TemporaryId(pid, null, at),
        DisplayName = $"PID {pid}",
        HashFailed = true,
        Signature = SignatureState.Unknown
    };
}
