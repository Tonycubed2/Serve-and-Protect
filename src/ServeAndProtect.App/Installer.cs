using System.Diagnostics;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text.Json;
using Microsoft.Win32;
using ServeAndProtect.Core;

namespace ServeAndProtect;

internal static class Elevation
{
    public static bool IsAdministrator()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Runs this exe again as administrator (one UAC prompt) and waits. Returns its exit code, or null if declined.</summary>
    public static int? RunSelfElevated(params string[] args) => RunSelfElevated(TimeSpan.FromSeconds(120), args);

    /// <summary>Same as <see cref="RunSelfElevated(string[])"/> with a longer wait, for work such as creating a restore point.</summary>
    public static int? RunSelfElevated(TimeSpan wait, params string[] args)
    {
        try
        {
            var start = new ProcessStartInfo(Environment.ProcessPath ?? Application.ExecutablePath)
            {
                UseShellExecute = true,
                Verb = "runas",
                Arguments = string.Join(" ", args.Select(arg => arg.Contains(' ') ? "\"" + arg + "\"" : arg)),
            };
            using var process = Process.Start(start);
            if (process is null)
                return null;
            process.WaitForExit((int)Math.Clamp(wait.TotalMilliseconds, 1, int.MaxValue));
            return process.HasExited ? process.ExitCode : 0;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return null; // The UAC prompt was declined.
        }
    }
}

/// <summary>Start and stop the protection service. Stopping needs administrator rights.</summary>
internal static class ServiceOps
{
    public static string SetRunning(bool start)
    {
        if (!Elevation.IsAdministrator())
        {
            var code = Elevation.RunSelfElevated("--service-control", start ? "start" : "stop");
            return code switch
            {
                null => "Administrator permission was not given, so nothing changed.",
                0 => start ? "Protection is running." : "Protection is stopped. Defender real-time protection is on.",
                _ => "The service did not " + (start ? "start" : "stop") + ". See the log.",
            };
        }

        return Control(start) == 0
            ? start ? "Protection is running." : "Protection is stopped. Defender real-time protection is on."
            : "The service did not " + (start ? "start" : "stop") + ". See the log.";
    }

    /// <summary>--service-control start|stop (run elevated).</summary>
    public static int Control(bool start)
    {
        try
        {
            using var controller = new ServiceController(ServiceSetup.ServiceName);
            if (start)
            {
                UserExitMarker.Clear();
                // A previous build could leave the service Disabled after treating itself as unknown.
                try
                {
                    var exe = Path.Combine(AppContext.BaseDirectory, ServiceSetup.ServiceExe);
                    WindowsCommand.Run("sc.exe", ServiceSetup.ConfigArguments(exe).ToArray());
                }
                catch (Exception ex)
                {
                    Log.Error("Could not set the service to automatic start. " + ex.Message);
                }

                controller.Refresh();
                if (controller.Status != ServiceControllerStatus.Running)
                    controller.Start();
                controller.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(60));
            }
            else
            {
                // The marker tells the watchdog this was the user's choice; it still keeps Defender on.
                UserExitMarker.Write();
                if (controller.Status != ServiceControllerStatus.Stopped)
                    controller.Stop();
                controller.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(60));
                DefenderSafetyNet.EnableNow();
            }

            Log.Info("Service " + (start ? "started" : "stopped") + " by the user.");
            return 0;
        }
        catch (Exception ex)
        {
            Log.Error("Service control failed. " + ex.Message);
            return 1;
        }
    }
}

/// <summary>--post-install, run elevated by the installer from the install folder after files are copied.</summary>
internal static class PostInstall
{
    public static int Run()
    {
        AppPaths.LogFileName = "install.log";
        var failures = 0;
        var dir = AppContext.BaseDirectory;
        var tray = Path.Combine(dir, ServiceSetup.TrayExe);
        var service = Path.Combine(dir, ServiceSetup.ServiceExe);
        Log.Info("Post-install " + ProductVersion.Display + " in " + dir);

        Step("prepare data folder", () =>
        {
            AppPaths.Ensure();
            SecretStore.SecureFolder();
            AppPaths.TryApplyUpdatesAcl();
        }, ref failures);
        Step("migrate settings", () => SettingsFile.Migrate(), ref failures);
        // The installer runs as the signed-in administrator, so CurrentUser-protected secrets can be re-protected for the service.
        Step("migrate secrets", SecretStore.MigrateSecrets, ref failures);
        Step("crash dumps", CrashDumpRegistration.Ensure, ref failures);
        Step("scheduled tasks", () =>
        {
            foreach (var name in StartupTasks.RetiredNames.Concat(StartupTasks.InstalledNames))
                WindowsCommand.Run("schtasks.exe", new[] { "/Delete", "/TN", name, "/F" });
            StartupRegistration.InstallServiceModeAsync(tray).GetAwaiter().GetResult();
        }, ref failures);
        Step("browser extension policy", () => BrowserExtensionSetup.Apply(), ref failures);
        Step("register service", () =>
        {
            var exists = DefenderSafetyNet.ServiceInstalled();
            Sc(exists ? ServiceSetup.ConfigArguments(service) : ServiceSetup.CreateArguments(service), required: true);
            Sc(ServiceSetup.DescriptionArguments(), required: false);
            Sc(ServiceSetup.FailureArguments(), required: true);
            Sc(ServiceSetup.FailureFlagArguments(), required: false);
        }, ref failures);
        Step("start service", () =>
        {
            UserExitMarker.Clear();
            using var controller = new ServiceController(ServiceSetup.ServiceName);
            if (controller.Status != ServiceControllerStatus.Running)
                controller.Start();
            controller.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(60));
        }, ref failures);
        Step("start tray", () =>
        {
            // Silent upgrades run as SYSTEM, so Inno's runasoriginaluser launch is skipped. The sign-in
            // task starts the tray for whoever is at the desktop; a second start is ignored by the tray mutex.
            var result = WindowsCommand.Run("schtasks.exe", new[] { "/Run", "/TN", StartupTasks.InteractiveTaskName });
            Log.Info("Start tray task -> " + result.Code + " " + (result.StdOut + result.StdErr).Trim());
        }, ref failures);
        Log.Info("Post-install finished with " + failures + " problem(s).");
        return failures == 0 ? 0 : 1;
    }

    private static void Step(string name, Action action, ref int failures)
    {
        try
        {
            action();
            Log.Info("Post-install: " + name + " done.");
        }
        catch (Exception ex)
        {
            failures++;
            Log.Error("Post-install: " + name + " failed. " + ex);
        }
    }

    private static void Sc(IReadOnlyList<string> args, bool required)
    {
        var result = WindowsCommand.Run("sc.exe", args.ToArray());
        Log.Info("sc " + string.Join(" ", args) + " -> " + result.Code + " " + (result.StdOut + result.StdErr).Trim());
        if (required && result.Code != 0)
            throw new InvalidOperationException("sc " + args[0] + " failed: " + (result.StdOut + result.StdErr).Trim());
    }
}

/// <summary>Uninstall: the installed copy runs its registered uninstaller; a portable copy cleans up in place.</summary>
internal static class Uninstaller
{
    public static string? RegisteredUninstaller()
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            try
            {
                using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
                using var key = root.OpenSubKey(ServiceSetup.UninstallKey);
                if (key?.GetValue("UninstallString") is string command && command.Trim().Length > 0)
                    return command.Trim();
            }
            catch
            {
                // Try the other view.
            }
        }

        return null;
    }

    /// <summary>Returns true when uninstall started or finished, so the tray should close.</summary>
    public static bool Launch(IWin32Window owner)
    {
        var registered = RegisteredUninstaller();
        if (registered is not null)
        {
            var exe = registered.StartsWith('"') ? registered[1..registered.IndexOf('"', 1)] : registered;
            try
            {
                Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true, Verb = "runas" });
                return true;
            }
            catch (Exception ex)
            {
                MessageBox.Show(owner, "The uninstaller did not start. " + ex.Message, ProductText.Name);
                return false;
            }
        }

        if (MessageBox.Show(owner,
                "Uninstall Serve and Protect from this PC?\r\n\r\nIt stops protection, removes its startup tasks and its own temporary Defender exclusions, "
                + "and turns Defender real-time protection on. Nothing else in Defender is turned off.",
                ProductText.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
            return false;
        var answer = MessageBox.Show(owner,
            "Delete Serve and Protect's data too?\r\n\r\nYes deletes settings, logs, quarantine, backups and the install snapshots it made.\r\nNo keeps them in " + AppPaths.Root + ".",
            ProductText.Name, MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
        if (answer == DialogResult.Cancel)
            return false;
        var args = answer == DialogResult.Yes ? new[] { "--uninstall-cleanup", "--purge" } : new[] { "--uninstall-cleanup" };
        var code = Elevation.IsAdministrator() ? UninstallRunner.Run(answer == DialogResult.Yes) : Elevation.RunSelfElevated(args);
        if (code is null)
        {
            MessageBox.Show(owner, "Administrator permission was not given, so nothing was removed.", ProductText.Name);
            return false;
        }

        MessageBox.Show(owner, "Serve and Protect was removed. Defender real-time protection is on. You can delete the program folder " + AppContext.BaseDirectory + ".", ProductText.Name);
        return true;
    }
}

/// <summary>--uninstall-cleanup [--purge]: carries out <see cref="UninstallPlanner"/>.</summary>
internal static class UninstallRunner
{
    public static int Run(bool deleteData)
    {
        var config = UserConfig.Load();
        var own = GuardEngine.OwnExecutables().ToList();
        var options = new UninstallOptions(
            deleteData,
            AppPaths.Root,
            config.OwnDefenderExclusions.ToList(),
            InstallSnapshotStore.Load().Select(snapshot => snapshot.Id).ToList(),
            config.ControlledFolderAllowed.Where(path => own.Contains(path, StringComparer.OrdinalIgnoreCase)).ToList(),
            BrowserExtensionSetup.OwnPolicyEntries());
        var failures = 0;
        var defender = new DefenderController();
        foreach (var step in UninstallPlanner.Plan(options))
        {
            if (step.Kind == UninstallStepKind.DeleteDataFolder)
                continue; // last, after logging is done
            try
            {
                Execute(step, config, defender);
                Log.Info("Uninstall: " + step + " done.");
            }
            catch (Exception ex)
            {
                failures++;
                Log.Error("Uninstall: " + step + " failed. " + ex.Message);
            }
        }

        if (config.FirewallRuleNames.Count > 0)
            Log.Info("Uninstall kept " + config.FirewallRuleNames.Count + " firewall block rule(s) named SAP-* for programs you blocked.");
        Log.Info("Uninstall cleanup finished with " + failures + " problem(s). Data " + (deleteData ? "deleted." : "kept in " + AppPaths.Root + "."));
        if (deleteData && UninstallPlanner.IsSafeDataFolder(AppPaths.Root) && Directory.Exists(AppPaths.Root))
        {
            try
            {
                Directory.Delete(AppPaths.Root, true);
            }
            catch
            {
                failures++;
            }
        }

        return failures == 0 ? 0 : 1;
    }

    private static void Execute(UninstallStep step, UserConfig config, DefenderController defender)
    {
        switch (step.Kind)
        {
            case UninstallStepKind.StopService:
                if (DefenderSafetyNet.ServiceInstalled())
                {
                    using var controller = new ServiceController(ServiceSetup.ServiceName);
                    if (controller.Status != ServiceControllerStatus.Stopped)
                    {
                        controller.Stop();
                        controller.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(60));
                    }
                }

                break;
            case UninstallStepKind.DeleteService:
                if (DefenderSafetyNet.ServiceInstalled())
                    WindowsCommand.Run("sc.exe", ServiceSetup.DeleteArguments().ToArray());
                break;
            case UninstallStepKind.CloseTrayIcons:
                foreach (var process in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(ServiceSetup.TrayExe)))
                {
                    using (process)
                    {
                        if (process.Id != Environment.ProcessId)
                            process.Kill();
                    }
                }

                break;
            case UninstallStepKind.DeleteScheduledTask:
                WindowsCommand.Run("schtasks.exe", new[] { "/Delete", "/TN", step.Target, "/F" });
                break;
            case UninstallStepKind.RemoveDefenderExclusion:
                if (DefenderGuard.FromKey(step.Target) is DefenderExclusion exclusion)
                    SystemQueries.RemoveExclusion(exclusion);
                config.OwnDefenderExclusions.Remove(step.Target);
                config.WriteFile();
                break;
            case UninstallStepKind.TurnOnRealtimeProtection:
                defender.EnableRealtimeAsync().GetAwaiter().GetResult();
                break;
            case UninstallStepKind.RemoveControlledFolderAllowance:
                defender.RemoveAllowedApplicationAsync(step.Target).GetAwaiter().GetResult();
                break;
            case UninstallStepKind.RemoveExtensionPolicy:
                BrowserExtensionSetup.RemovePolicy(step.Target);
                break;
            case UninstallStepKind.RemoveCrashDumpSettings:
                CrashDumpRegistration.Remove();
                break;
            case UninstallStepKind.DeleteOwnSnapshot:
                ShadowCopyService.Delete(step.Target);
                break;
            case UninstallStepKind.KeepDataFolder:
                break;
        }
    }
}
