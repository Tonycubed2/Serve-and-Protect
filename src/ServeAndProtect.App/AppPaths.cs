using ServeAndProtect.Core;

namespace ServeAndProtect;

internal static class AppPaths
{
    public static string Root => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "ServeAndProtect");

    public static string ConfigFile => Path.Combine(Root, "config.json");
    /// <summary>The tray and the service write separate logs so they never fight over one file.</summary>
    public static string LogFileName { get; set; } = "serve-and-protect.log";
    public static string LogFile => Path.Combine(Root, "logs", LogFileName);
    public static string ServiceLogFile => Path.Combine(Root, "logs", "serve-and-protect-service.log");
    public static string UpdateState => Path.Combine(Root, "baselines", "update-check.json");
    public static string Downloads => Path.Combine(Root, "downloads");
    public static string CanaryDeniedFile => Path.Combine(Root, "logs", "canary-denied.txt");
    public static string SecretsDir => Path.Combine(Root, "secrets");
    public static string GmailSecret => Path.Combine(SecretsDir, "gmail.bin");
    public static string MsalCache => Path.Combine(SecretsDir, "msal-cache.bin");
    public static string HostsBaseline => Path.Combine(Root, "baselines", "hosts");
    public static string Journals => Path.Combine(Root, "journals");
    public static string Backups => Path.Combine(Root, "backups");
    public static string TaskDir => Path.Combine(Root, "tasks");
    public static string Quarantine => Path.Combine(Root, "quarantine");
    public static string QuarantineIndex => Path.Combine(Quarantine, "index.json");
    public static string GuardState => Path.Combine(Root, "baselines", "guards.json");
    public static string UserExitedMarker => Path.Combine(Root, AppExitPolicy.MarkerFileName);

    public static string ExtensionDirectory => Path.Combine(AppContext.BaseDirectory, "extension");

    public static string HostsFile => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.System),
        "drivers",
        "etc",
        "hosts");

    public static void Ensure()
    {
        Directory.CreateDirectory(Root);
        Directory.CreateDirectory(Path.GetDirectoryName(LogFile)!);
        Directory.CreateDirectory(SecretsDir);
        Directory.CreateDirectory(Path.GetDirectoryName(HostsBaseline)!);
        Directory.CreateDirectory(Journals);
        Directory.CreateDirectory(Backups);
        Directory.CreateDirectory(TaskDir);
        Directory.CreateDirectory(Quarantine);
        TryApplySharedAcl();
    }

    /// <summary>
    /// Lets the non-elevated tray write logs and settings. Fails silently when this process cannot
    /// change the ACL (already applied by --post-install, or not administrator).
    /// </summary>
    public static void TryApplySharedAcl()
    {
        try
        {
            var info = new DirectoryInfo(Root);
            var security = new System.Security.AccessControl.DirectorySecurity();
            security.SetSecurityDescriptorSddlForm(DataFolderAcl.SharedSddl);
            info.SetAccessControl(security);
        }
        catch
        {
            // Not administrator, or the folder is in use. The installer sets this ACL.
        }
    }
}
