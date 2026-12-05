using Microsoft.Win32;
using ServeAndProtect.Core;

namespace ServeAndProtect;

internal static class CrashDumpRegistration
{
    private const string LocalDumps = @"SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\";

    public static string DumpFolder => Path.Combine(AppPaths.Root, "dumps");

    private static readonly string[] Programs = [ServiceSetup.TrayExe, ServiceSetup.ServiceExe];

    public static void Ensure()
    {
        try
        {
            AppPaths.Ensure();
            Directory.CreateDirectory(DumpFolder);
            foreach (var program in Programs)
            {
                using var key = Registry.LocalMachine.CreateSubKey(LocalDumps + program);
                if (key is null)
                {
                    Log.Info("A crash-dump registry key could not be created for " + program + ".");
                    continue;
                }

                key.SetValue("DumpType", 2, RegistryValueKind.DWord);
                key.SetValue("DumpCount", 5, RegistryValueKind.DWord);
                key.SetValue("DumpFolder", DumpFolder, RegistryValueKind.ExpandString);
            }

            Log.Info("Full crash dumps will be written to " + DumpFolder + " if the tray or the service dies.");
        }
        catch (Exception ex)
        {
            Log.Info("Crash-dump registration was skipped. " + ex.Message);
        }
    }

    /// <summary>Uninstall: remove the Windows Error Reporting settings. The dumps themselves stay with the data folder.</summary>
    public static void Remove()
    {
        foreach (var program in Programs)
        {
            try
            {
                Registry.LocalMachine.DeleteSubKeyTree(LocalDumps + program, throwOnMissingSubKey: false);
            }
            catch (Exception ex)
            {
                Log.Error("Could not remove crash-dump settings for " + program + ". " + ex.Message);
            }
        }
    }
}
