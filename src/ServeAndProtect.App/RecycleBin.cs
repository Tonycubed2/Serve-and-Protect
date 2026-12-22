using System.Runtime.InteropServices;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>Sends a file to the Recycle Bin of the current user. Used by the tray so a service delete is restorable.</summary>
internal static class RecycleBin
{
    private const uint FoDelete = 3;
    private const ushort FofSilent = 0x0004;
    private const ushort FofNoConfirmation = 0x0010;
    private const ushort FofAllowUndo = 0x0040;
    private const ushort FofNoErrorUi = 0x0400;

    public static RecycleFilesReply Send(IReadOnlyList<string> paths)
    {
        var recycled = new List<string>();
        var failed = new List<RecycleFailure>();
        foreach (var path in paths)
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            {
                failed.Add(new RecycleFailure(path, "The file is not there now."));
                continue;
            }

            if (!QuarantineRules.SafeToDelete(path, Environment.GetFolderPath(Environment.SpecialFolder.Windows), AppContext.BaseDirectory))
            {
                failed.Add(new RecycleFailure(path, "Windows or Serve and Protect files are not deleted."));
                continue;
            }

            try
            {
                File.SetAttributes(path, FileAttributes.Normal);
                var error = DeleteToRecycleBin(path);
                if (error == 0 && !File.Exists(path))
                    recycled.Add(path);
                else
                    failed.Add(new RecycleFailure(path, error == 0 ? "The file is still present." : "Windows recycle failed (" + error + ")."));
            }
            catch (Exception ex)
            {
                failed.Add(new RecycleFailure(path, ex.Message));
            }
        }

        return new RecycleFilesReply(recycled, failed);
    }

    private static int DeleteToRecycleBin(string path)
    {
        var from = path + "\0\0";
        var operation = new ShFileOpStruct
        {
            WFunc = FoDelete,
            PFrom = from,
            FFlags = (ushort)(FofAllowUndo | FofNoConfirmation | FofSilent | FofNoErrorUi),
        };
        return SHFileOperation(ref operation);
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SHFileOperation(ref ShFileOpStruct fileOp);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ShFileOpStruct
    {
        public IntPtr Hwnd;
        public uint WFunc;
        public string PFrom;
        public string? PTo;
        public ushort FFlags;
        public bool AnyOperationsAborted;
        public IntPtr NameMappings;
        public string? ProgressTitle;
    }
}
