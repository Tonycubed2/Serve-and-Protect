using System.Xml.Linq;

namespace ServeAndProtect.Core;

public static class StartupTasks
{
    public const string InteractiveTaskName = "Serve and Protect";
    public const string BootRestoreTaskName = "Serve and Protect Defender Restore";
    public const string WatchdogTaskName = "Serve and Protect Defender Watchdog";
    public const string MutexName = @"Global\ServeAndProtect";

    public static IReadOnlyList<string> AllNames { get; } =
    [
        InteractiveTaskName,
        BootRestoreTaskName,
        WatchdogTaskName,
    ];

    /// <summary>Tasks the installed build keeps: the tray icon at sign-in and the Defender watchdog.</summary>
    public static IReadOnlyList<string> InstalledNames { get; } = [InteractiveTaskName, WatchdogTaskName];

    /// <summary>The boot task is replaced by the service, which starts at boot and turns Defender back on when it stops.</summary>
    public static IReadOnlyList<string> RetiredNames { get; } = [BootRestoreTaskName];

    /// <summary>
    /// Installed build: start the tray icon for whoever signs in (the Users group), with highest
    /// available rights so its windows (Undo an install, Defender settings) work without a UAC prompt
    /// for an administrator. Protection itself runs in the service and does not depend on this task.
    /// </summary>
    public static string TrayXml(string trayExePath) => TaskXml(
        "Shows the Serve and Protect tray icon at sign-in. Protection runs in the Serve and Protect service.",
        new XElement(Ns + "LogonTrigger", new XElement(Ns + "Enabled", "true")),
        new XElement(Ns + "Principal",
            new XAttribute("id", "Author"),
            new XElement(Ns + "GroupId", "S-1-5-32-545"),
            new XElement(Ns + "RunLevel", "HighestAvailable")),
        trayExePath,
        "--tray");

    public static string InteractiveXml(string exePath) => TaskXml(
        "Runs Serve and Protect at sign-in. This task is not an antivirus registration.",
        new XElement(Ns + "LogonTrigger", new XElement(Ns + "Enabled", "true")),
        Principal(system: false),
        exePath,
        arguments: null);

    public static string BootRestoreXml(string exePath) => TaskXml(
        "Turns Microsoft Defender real-time protection back on at boot if Serve and Protect is not running.",
        new XElement(Ns + "BootTrigger", new XElement(Ns + "Enabled", "true")),
        Principal(system: true),
        exePath,
        "--ensure-defender");

    public static string WatchdogXml(string exePath) => TaskXml(
        "If Serve and Protect is not running, turn Microsoft Defender real-time protection back on.",
        new XElement(Ns + "TimeTrigger",
            new XElement(Ns + "Repetition",
                new XElement(Ns + "Interval", "PT5M"),
                new XElement(Ns + "StopAtDurationEnd", "false")),
            new XElement(Ns + "StartBoundary", "2026-01-01T00:00:00"),
            new XElement(Ns + "Enabled", "true")),
        Principal(system: true),
        exePath,
        "--ensure-defender");

    private static readonly XNamespace Ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";

    private static XElement Principal(bool system)
    {
        if (system)
        {
            return new XElement(Ns + "Principal",
                new XAttribute("id", "Author"),
                new XElement(Ns + "UserId", "S-1-5-18"),
                new XElement(Ns + "RunLevel", "HighestAvailable"));
        }

        return new XElement(Ns + "Principal",
            new XAttribute("id", "Author"),
            new XElement(Ns + "LogonType", "InteractiveToken"),
            new XElement(Ns + "RunLevel", "HighestAvailable"));
    }

    private static string TaskXml(string description, XElement trigger, XElement principal, string exePath, string? arguments)
    {
        var exec = new XElement(Ns + "Exec", new XElement(Ns + "Command", exePath));
        if (!string.IsNullOrEmpty(arguments))
            exec.Add(new XElement(Ns + "Arguments", arguments));

        var task = new XElement(Ns + "Task",
            new XAttribute("version", "1.2"),
            new XElement(Ns + "RegistrationInfo",
                new XElement(Ns + "Description", description)),
            new XElement(Ns + "Triggers", trigger),
            new XElement(Ns + "Principals", principal),
            new XElement(Ns + "Settings",
                new XElement(Ns + "MultipleInstancesPolicy", "IgnoreNew"),
                new XElement(Ns + "DisallowStartIfOnBatteries", "false"),
                new XElement(Ns + "StopIfGoingOnBatteries", "false"),
                new XElement(Ns + "AllowHardTerminate", "true"),
                new XElement(Ns + "StartWhenAvailable", "true"),
                new XElement(Ns + "Enabled", "true"),
                new XElement(Ns + "Hidden", "false"),
                new XElement(Ns + "ExecutionTimeLimit", "PT0S")),
            new XElement(Ns + "Actions",
                new XAttribute("Context", "Author"),
                exec));

        var document = new XDocument(new XDeclaration("1.0", "UTF-8", "yes"), task);
        return document.ToString();
    }
}
