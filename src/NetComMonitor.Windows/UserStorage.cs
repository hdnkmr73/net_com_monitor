using System.Security.AccessControl;
using System.Security.Principal;
using NetComMonitor.Core;

namespace NetComMonitor.Windows;

public static class UserStorage
{
    public static string RootDirectory
    {
        get
        {
            var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetComMonitor");
            Directory.CreateDirectory(root);
            RestrictToCurrentUser(root);
            return root;
        }
    }

    public static string DatabasePath => Path.Combine(RootDirectory, "monitor.db");

    public static MonitorStore OpenStore() => new(DatabasePath, new DpapiPathProtector());

    public static void RestrictToCurrentUser(string path)
    {
        try
        {
            var sid = WindowsIdentity.GetCurrent().User;
            if (sid is null)
            {
                return;
            }

            var info = new DirectoryInfo(path);
            var security = info.GetAccessControl();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            info.SetAccessControl(security);
        }
        catch
        {
            // ACL 設定に失敗しても監視自体は継続する
        }
    }
}
