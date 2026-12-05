using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

namespace ServeAndProtect.Core;

/// <summary>
/// Restart Manager layouts. These must match restartmanager.h exactly: RmGetList writes
/// sizeof(RM_PROCESS_INFO) bytes per entry, so a short managed struct overruns the buffer
/// and corrupts the heap (crash 0xc0000374 on free).
/// </summary>
public static class RestartManagerInterop
{
    /// <summary>CCH_RM_SESSION_KEY + 1. RmStartSession writes the key into this buffer.</summary>
    public const int SessionKeyChars = 33;

    public const int MaxAppNameChars = 256;
    public const int MaxServiceNameChars = 64;
    public const int ErrorMoreData = 234;

    /// <summary>sizeof(RM_PROCESS_INFO) on Windows: 12 + 512 + 128 + 4 * 4.</summary>
    public const int NativeProcessInfoSize = 668;

    [StructLayout(LayoutKind.Sequential)]
    public struct RmUniqueProcess
    {
        public int ProcessId;
        public FILETIME StartTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct RmProcessInfo
    {
        public RmUniqueProcess Process;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = MaxAppNameChars)]
        public string AppName;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = MaxServiceNameChars)]
        public string ServiceShortName;

        /// <summary>RM_APP_TYPE. This field was missing before, which made the struct 4 bytes short.</summary>
        public int ApplicationType;

        public uint AppStatus;
        public uint SessionId;

        [MarshalAs(UnmanagedType.Bool)]
        public bool Restartable;
    }
}
