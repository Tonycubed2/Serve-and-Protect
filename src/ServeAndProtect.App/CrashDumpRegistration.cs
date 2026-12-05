using Microsoft.Win32;

namespace ServeAndProtect;

internal static class CrashDumpRegistration
{
    public static string DumpFolder => Path.Combine(AppPaths.Root, "dumps");

    public static void Ensure()
    {
        try
        {
            AppPaths.Ensure();
            Directory.CreateDirectory(DumpFolder);
            using var key = Registry.LocalMachine.CreateSubKey(
                @"SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\ServeAndProtect.exe");
            if (key is null)
            {
                Log.Info("A crash-dump registry key could not be created. Later heap crashes may only leave a small dump.");
                return;
            }

            key.SetValue("DumpType", 2, RegistryValueKind.DWord);
            key.SetValue("DumpCount", 5, RegistryValueKind.DWord);
            key.SetValue("DumpFolder", DumpFolder, RegistryValueKind.ExpandString);
            Log.Info("Full crash dumps will be written to " + DumpFolder + " if the process dies.");
        }
        catch (Exception ex)
        {
            Log.Info("Crash-dump registration was skipped. " + ex.Message);
        }
    }
}
