namespace ServeAndProtect.Core;

/// <summary>Names and sc.exe arguments for the Windows service and the installed layout.</summary>
public static class ServiceSetup
{
    public const string ServiceName = "ServeAndProtect";
    public const string DisplayName = "Serve and Protect";
    public const string Description = "Adds install snapshots, ransomware decoys and system-setting guards to Microsoft Defender. It does not replace Defender.";
    public const string TrayExe = "ServeAndProtect.exe";
    public const string ServiceExe = "ServeAndProtect.Service.exe";
    public const string InstallFolderName = "Serve and Protect";

    /// <summary>The Inno Setup AppId (also the Add/Remove Programs key name with "_is1").</summary>
    public const string InstallerAppId = "{8E4B6A52-5C2D-4C1E-9B7A-3F0D2E61A9C4}";
    public const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\" + InstallerAppId + "_is1";

    public const int FailureResetSeconds = 86400;
    public const int RestartDelayMilliseconds = 60000;

    public static string Quote(string path) => "\"" + path.Trim('"') + "\"";

    /// <summary>
    /// The binary path is stored with quotes so a path with spaces ("Program Files") cannot be
    /// hijacked by an unquoted-path search.
    /// </summary>
    public static IReadOnlyList<string> CreateArguments(string serviceExePath) =>
    [
        "create", ServiceName,
        "binPath=", Quote(serviceExePath),
        "start=", "auto",
        "obj=", "LocalSystem",
        "DisplayName=", DisplayName,
    ];

    public static IReadOnlyList<string> ConfigArguments(string serviceExePath) =>
    [
        "config", ServiceName,
        "binPath=", Quote(serviceExePath),
        "start=", "auto",
        "obj=", "LocalSystem",
        "DisplayName=", DisplayName,
    ];

    public static IReadOnlyList<string> DescriptionArguments() => ["description", ServiceName, Description];

    /// <summary>Restart after the first, second and third failure; the count resets after a day.</summary>
    public static IReadOnlyList<string> FailureArguments()
    {
        var delay = RestartDelayMilliseconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
        return
        [
            "failure", ServiceName,
            "reset=", FailureResetSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture),
            "actions=", "restart/" + delay + "/restart/" + delay + "/restart/" + delay,
        ];
    }

    /// <summary>Also restart when the service stops itself with an error, not only on a crash.</summary>
    public static IReadOnlyList<string> FailureFlagArguments() => ["failureflag", ServiceName, "1"];

    public static IReadOnlyList<string> StartArguments() => ["start", ServiceName];
    public static IReadOnlyList<string> StopArguments() => ["stop", ServiceName];
    public static IReadOnlyList<string> DeleteArguments() => ["delete", ServiceName];

    /// <summary>True when <paramref name="exePath"/> runs from the installed folder rather than a build or portable folder.</summary>
    public static bool IsInstalledLayout(string exeDirectory, string programFiles) =>
        WinPath.IsUnder(exeDirectory, Path.Combine(programFiles, InstallFolderName))
        || string.Equals(WinPath.Normalize(exeDirectory), WinPath.Normalize(Path.Combine(programFiles, InstallFolderName)), StringComparison.OrdinalIgnoreCase);
}
