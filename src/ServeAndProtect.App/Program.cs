using ServeAndProtect.Core;

namespace ServeAndProtect;

internal static class Program
{
    private static Mutex? _mutex;

    [STAThread]
    private static int Main(string[] args)
    {
        if (Has(args, "--version") || (args.Length == 1 && args[0] == "-v"))
        {
            var line = ProductText.Name + " " + ProductVersion.Display;
            try { Console.WriteLine(line); } catch { }
            return 0;
        }

        // Diagnostic for CI and support: prints whether a file is signed (in the file or in a Windows catalog).
        if (args.Length == 2 && args[0] == "--check-signature")
        {
            var (valid, publisher) = ProcessInspector.ReadSignature(args[1]);
            try { Console.WriteLine((valid ? "valid" : "unsigned") + "|" + (publisher ?? "")); } catch { }
            return valid ? 0 : 2;
        }

        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);

        if (Has(args, "--service"))
            return ServiceEntry.Run(args);
        if (Has(args, "--elevated-ui"))
            return ElevatedUi.Run(args);
        if (Has(args, "--ensure-defender"))
            return DefenderSafetyNet.ServiceInstalled() ? DefenderSafetyNet.EnsureDefender() : EnsureDefender();
        if (Has(args, "--post-install"))
            return RunElevatedOrContinue(args, PostInstall.Run);
        if (Has(args, "--uninstall-cleanup"))
            return RunElevatedOrContinue(args, () => UninstallRunner.Run(Has(args, "--purge")));
        if (Has(args, "--service-control"))
            return RunElevatedOrContinue(args, () => ServiceOps.Control(args.Any(arg => arg.Equals("start", StringComparison.OrdinalIgnoreCase))));
        if (Has(args, "--uninstall"))
            return Uninstaller.Launch(NullWindow.Instance) ? 0 : 1;
        if (Has(args, "--list-programs"))
            return ListPrograms(args);

        // With the service installed, protection runs there and this process is only the tray icon and windows.
        var remote = DefenderSafetyNet.ServiceInstalled();
        if (!remote && !Elevation.IsAdministrator())
            return Elevation.RunSelfElevated(args.Length == 0 ? new[] { "--tray" } : args) ?? 1;
        try
        {
            var created = false;
            try
            {
                _mutex = new Mutex(true, remote ? TrayMutexName : StartupTasks.MutexName, out created);
            }
            catch (AbandonedMutexException)
            {
                // The previous instance crashed and left the lock. This process now owns it.
                created = true;
            }

            if (!created)
            {
                MessageBox.Show(ProductText.Name + " is already running.", ProductText.Name);
                return 0;
            }

            if (!remote)
                UserExitMarker.Clear();
        }
        catch (Exception ex)
        {
            MessageBox.Show("Serve and Protect needs administrator rights. " + ex.Message, ProductText.Name);
            return 1;
        }

        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, eventArgs) =>
        {
            Log.Error(eventArgs.Exception);
            if (!remote)
                TryEnableDefender();
        };
        AppDomain.CurrentDomain.UnhandledException += (_, eventArgs) =>
        {
            Log.Error(eventArgs.ExceptionObject?.ToString() ?? "The guard crashed.");
            if (!remote)
                TryEnableDefender();
        };
        TaskScheduler.UnobservedTaskException += (_, eventArgs) =>
        {
            Log.Error("An unobserved task failed. " + eventArgs.Exception);
            eventArgs.SetObserved();
        };

        if (remote)
        {
            try
            {
                SecretStore.MigrateSecrets();
            }
            catch (Exception ex)
            {
                Log.Error("Secrets could not be moved to machine scope. " + ex.Message);
            }
        }

        var config = UserConfig.Load();
        if (!SetupIniStore.ProtectionMayStart(config))
        {
            using var wizard = new WizardForm(config);
            if (wizard.ShowDialog() != DialogResult.OK)
            {
                Log.Info("Setup was not finished, so protection was not started.");
                return 0;
            }
        }

        if (!SetupIniStore.ProtectionMayStart(config))
        {
            Log.Info("Setup was not finished, so protection was not started.");
            return 0;
        }

        if (remote)
        {
            // The wizard wrote settings directly; the service re-reads them and starts protecting.
            Application.Run(new TrayApplicationContext(config, remote: true));
            ReleaseMutex();
            return 0;
        }

        EnsureStartupTasksInBackground();
        CrashDumpRegistration.Ensure();
        Application.ApplicationExit += (_, _) => TryEnableDefender();
        Application.Run(new TrayApplicationContext(config, remote: false));
        TryEnableDefender();
        try
        {
            _mutex?.ReleaseMutex();
        }
        catch
        {
            // The mutex is abandoned on crash. The watchdog turns Defender back on.
        }

        return 0;
    }

    private const string TrayMutexName = @"Local\ServeAndProtect.Tray";

    private static void ReleaseMutex()
    {
        try
        {
            _mutex?.ReleaseMutex();
        }
        catch
        {
            // Already released or abandoned.
        }
    }

    private sealed class NullWindow : IWin32Window
    {
        public static readonly NullWindow Instance = new();
        public IntPtr Handle => IntPtr.Zero;
    }

    public static int RunUninstall(bool purge)
    {
        try
        {
            StartupRegistration.Remove();
            var config = UserConfig.Load();
            var defender = new DefenderController();
            foreach (var rule in config.FirewallRuleNames.ToArray())
                WindowsCommand.Run("netsh", new[] { "advfirewall", "firewall", "delete", "rule", "name=" + rule });
            foreach (var path in config.ControlledFolderAllowed.ToArray())
                defender.RemoveAllowedApplicationAsync(path).GetAwaiter().GetResult();
            if (config.PreviousControlledFolderAccess is int previous)
                defender.SetControlledFolderAccessAsync(previous).GetAwaiter().GetResult();
            GuardEngine.RemoveOwnExclusions(config);
            if (config.PreviousAsr is not null && config.RecommendedAsrApplied)
            {
                foreach (var (id, mode) in config.PreviousAsr)
                {
                    if (AsrRules.IsValidId(id))
                        SystemQueries.SetAsr(id, (AsrMode)mode);
                }
            }
            defender.EnableRealtimeAsync().GetAwaiter().GetResult();
            if (purge && Directory.Exists(AppPaths.Root))
            {
                try
                {
                    Directory.Delete(AppPaths.Root, true);
                }
                catch (Exception ex)
                {
                    Log.Error("Could not delete " + AppPaths.Root + ". " + ex.Message);
                }
            }

            MessageBox.Show(
                "Startup tasks were removed and Microsoft Defender real-time protection was turned back on. You can delete this program folder. Journals stay in ProgramData unless you passed --purge.",
                ProductText.Name);
            return 0;
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, ProductText.Name, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }

    private static int EnsureDefender()
    {
        try
        {
            if (UserExitMarker.Present())
            {
                Log.Info("The user chose Exit, so the watchdog did not start the app.");
                try
                {
                    new DefenderController().EnableRealtimeAsync().GetAwaiter().GetResult();
                    GuardEngine.RemoveOwnExclusions(UserConfig.Load());
                }
                catch (Exception ex)
                {
                    Log.Error(ex);
                }

                return 0;
            }

            if (!SetupIniStore.ProtectionMayStart(UserConfig.Load()))
            {
                Log.Info("Setup is not finished, so the watchdog did not start protection.");
                try
                {
                    new DefenderController().EnableRealtimeAsync().GetAwaiter().GetResult();
                }
                catch (Exception ex)
                {
                    Log.Error(ex);
                }
                return 0;
            }

            if (Mutex.TryOpenExisting(StartupTasks.MutexName, out var existing))
            {
                existing.Dispose();
                Log.Info("The guard is running, so the watchdog left Defender real-time protection under its control.");
                return 0;
            }
        }
        catch (Exception ex)
        {
            Log.Info("The watchdog could not inspect the guard lock and left Defender unchanged. " + ex.Message);
            return 0;
        }

        var detail = new DefenderController().EnableRealtimeAsync().GetAwaiter().GetResult();
        try
        {
            // A crash can leave a temporary game exclusion behind. The watchdog removes it.
            GuardEngine.RemoveOwnExclusions(UserConfig.Load());
        }
        catch (Exception ex)
        {
            Log.Error(ex);
        }

        return detail.Contains("is on", StringComparison.OrdinalIgnoreCase) ? 0 : 1;
    }

    private static void TryEnableDefender()
    {
        try
        {
            var task = Task.Run(() =>
                new DefenderController().EnableRealtimeAsync().ConfigureAwait(false).GetAwaiter().GetResult());
            if (!task.Wait(AppExitPolicy.ShutdownTimeout))
                Log.Error("Turning Defender real-time protection back on timed out.");
        }
        catch (Exception ex)
        {
            Log.Error(ex);
        }
    }

    /// <summary>Re-launches this exe as administrator when needed. The installer already runs these commands elevated.</summary>
    private static int RunElevatedOrContinue(string[] args, Func<int> run)
    {
        if (Elevation.IsAdministrator())
            return run();
        return Elevation.RunSelfElevated(args) ?? 1;
    }

    private static bool Has(string[] args, string flag) =>
        args.Any(arg => arg.Equals(flag, StringComparison.OrdinalIgnoreCase));

    private static void EnsureStartupTasksInBackground()
    {
        var exe = Environment.ProcessPath ?? Application.ExecutablePath;
        _ = Task.Run(async () =>
        {
            try
            {
                if (!StartupRegistration.AllTasksPresent())
                    await StartupRegistration.InstallAsync(exe).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                Log.Error("Startup tasks could not be finished in the background. " + ex);
            }
        });
    }

    private static int ListPrograms(string[] args)
    {
        var path = "";
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i].Equals("--list-programs", StringComparison.OrdinalIgnoreCase)
                && i + 1 < args.Length
                && !args[i + 1].StartsWith('-'))
            {
                path = args[i + 1];
            }
        }

        if (path.Length == 0)
            path = Path.Combine(Path.GetTempPath(), "serve-and-protect-programs.txt");

        try
        {
            var programs = InstalledProgramQuery.Load();
            var lines = new List<string> { programs.Count + " programs" };
            lines.AddRange(programs.Select(program => program.Name + "	" + (program.Publisher ?? "") + "	" + program.ExecutablePath));
            File.WriteAllLines(path, lines);
            try
            {
                Console.WriteLine(string.Join(Environment.NewLine, lines));
            }
            catch
            {
                // A WinForms build may have no console.
            }

            return 0;
        }
        catch (Exception ex)
        {
            File.WriteAllText(path, ex.ToString());
            return 1;
        }
    }
}
