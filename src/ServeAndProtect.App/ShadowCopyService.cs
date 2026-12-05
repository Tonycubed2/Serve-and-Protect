using System.Management;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>Volume Shadow Copy through WMI (Win32_ShadowCopy) with System.Management. No PowerShell.</summary>
internal static class ShadowCopyService
{
    private static readonly ManagementScope Scope = new(@"\\.\root\cimv2");

    public sealed record ShadowInfo(string Id, string DeviceObject, string VolumeName, DateTimeOffset CreatedAt);

    /// <summary>Creates a client-accessible snapshot of a volume such as "C:\". Synchronous; Windows usually takes 1-10 seconds.</summary>
    public static ShadowInfo Create(string volume)
    {
        var root = SnapshotPolicy.DriveRoot(volume) ?? throw new ArgumentException("A drive letter is required.", nameof(volume));
        using var shadowClass = new ManagementClass(Scope, new ManagementPath("Win32_ShadowCopy"), null);
        using var input = shadowClass.GetMethodParameters("Create");
        input["Volume"] = root;
        input["Context"] = "ClientAccessible";
        using var output = shadowClass.InvokeMethod("Create", input, null);
        var code = Convert.ToUInt32(output["ReturnValue"], System.Globalization.CultureInfo.InvariantCulture);
        if (code != 0)
            throw new InvalidOperationException("Windows did not create a snapshot of " + root + ": " + Explain(code) + " (code " + code + ").");
        var id = output["ShadowID"]?.ToString() ?? throw new InvalidOperationException("Windows did not return a snapshot ID.");
        return Find(id) ?? throw new InvalidOperationException("The new snapshot " + id + " could not be read back.");
    }

    public static ShadowInfo? Find(string id)
    {
        if (!IsSafeId(id))
            return null;
        using var searcher = new ManagementObjectSearcher(Scope, new ObjectQuery("SELECT * FROM Win32_ShadowCopy WHERE ID='" + id + "'"));
        using var results = searcher.Get();
        foreach (ManagementObject item in results)
        {
            using (item)
                return ToInfo(item);
        }

        return null;
    }

    public static List<ShadowInfo> List()
    {
        var list = new List<ShadowInfo>();
        using var searcher = new ManagementObjectSearcher(Scope, new ObjectQuery("SELECT * FROM Win32_ShadowCopy"));
        using var results = searcher.Get();
        foreach (ManagementObject item in results)
        {
            using (item)
                list.Add(ToInfo(item));
        }

        return list;
    }

    /// <summary>Deletes one snapshot by ID. Callers pass only IDs this app created.</summary>
    public static bool Delete(string id)
    {
        if (!IsSafeId(id))
            return false;
        using var searcher = new ManagementObjectSearcher(Scope, new ObjectQuery("SELECT * FROM Win32_ShadowCopy WHERE ID='" + id + "'"));
        using var results = searcher.Get();
        foreach (ManagementObject item in results)
        {
            using (item)
            {
                item.Delete();
                return true;
            }
        }

        return false;
    }

    /// <summary>Maximum shadow storage and capacity of a drive, or null when Windows has no storage area for it yet.</summary>
    public static (ulong MaxSpace, ulong Capacity)? ReadStorage(string volume)
    {
        var root = SnapshotPolicy.DriveRoot(volume);
        if (root is null)
            return null;
        string? deviceId = null;
        ulong capacity = 0;
        using (var volumes = new ManagementObjectSearcher(Scope, new ObjectQuery("SELECT DeviceID, Capacity FROM Win32_Volume WHERE DriveLetter='" + root[..2] + "'")))
        using (var results = volumes.Get())
        {
            foreach (ManagementObject item in results)
            {
                using (item)
                {
                    deviceId = item["DeviceID"]?.ToString();
                    capacity = Convert.ToUInt64(item["Capacity"] ?? 0UL, System.Globalization.CultureInfo.InvariantCulture);
                }
            }
        }

        var guid = VolumeGuid(deviceId);
        if (guid is null)
            return null;
        using var storage = new ManagementObjectSearcher(Scope, new ObjectQuery("SELECT * FROM Win32_ShadowStorage"));
        using var rows = storage.Get();
        foreach (ManagementObject item in rows)
        {
            using (item)
            {
                var forVolume = item["Volume"]?.ToString() ?? "";
                if (forVolume.Contains(guid, StringComparison.OrdinalIgnoreCase))
                    return (Convert.ToUInt64(item["MaxSpace"] ?? 0UL, System.Globalization.CultureInfo.InvariantCulture), capacity);
            }
        }

        return null;
    }

    private static string? VolumeGuid(string? deviceId)
    {
        if (string.IsNullOrEmpty(deviceId))
            return null;
        var start = deviceId.IndexOf('{');
        var end = deviceId.IndexOf('}');
        return start >= 0 && end > start ? deviceId[start..(end + 1)] : null;
    }

    private static ShadowInfo ToInfo(ManagementObject item)
    {
        var created = DateTimeOffset.Now;
        var install = item["InstallDate"]?.ToString();
        if (!string.IsNullOrEmpty(install))
        {
            try
            {
                created = new DateTimeOffset(ManagementDateTimeConverter.ToDateTime(install));
            }
            catch
            {
                // Keep now.
            }
        }

        return new ShadowInfo(
            item["ID"]?.ToString() ?? "",
            item["DeviceObject"]?.ToString() ?? "",
            item["VolumeName"]?.ToString() ?? "",
            created);
    }

    public static bool IsSafeId(string? id) => SnapshotPolicy.IsSafeShadowId(id);

    private static string Explain(uint code) => code switch
    {
        1 => "access denied (Serve and Protect must run as administrator)",
        2 => "invalid parameter",
        3 => "the drive was not found",
        4 => "the drive does not support snapshots",
        5 => "this snapshot type is not supported",
        6 => "not enough shadow-copy storage",
        7 => "the drive is in use",
        8 => "the maximum number of snapshots was reached",
        9 => "another snapshot is being made",
        10 => "a snapshot provider refused",
        11 => "the snapshot provider is not registered",
        12 => "the snapshot provider failed",
        _ => "unknown error",
    };
}
