namespace ServeAndProtect.Core;

/// <summary>Values from SHQueryUserNotificationState. Session 0 cannot see the user's desktop, so the tray reports these.</summary>
public enum UserNotificationState
{
    Unknown = 0,
    NotPresent = 1,
    Busy = 2,
    RunningD3dFullScreen = 3,
    PresentationMode = 4,
    AcceptsNotifications = 5,
    QuietTime = 6,
    App = 7,
}

public sealed record GameProcessInfo(string Path, string Name);

/// <summary>A snapshot of user-session signals used to decide whether a game is running.</summary>
public sealed class GameActivitySnapshot
{
    public UserNotificationState NotificationState { get; set; }
    public bool FullscreenBorderless { get; set; }
    public string? ForegroundPath { get; set; }
    public List<GameProcessInfo> Processes { get; set; } = new();
    public List<string> CheckedPrograms { get; set; } = new();
    public DateTimeOffset ObservedAt { get; set; }
}

public sealed record GameDetectionResult(bool GameActive, string Reason, IReadOnlyList<string> Games);

/// <summary>
/// Decides whether an automatic update would interrupt gameplay. Ordinary desktop apps such as
/// browsers and Explorer never count as games on their own.
/// </summary>
public static class GameDetection
{
    public static readonly TimeSpan TrayReportFreshness = TimeSpan.FromSeconds(20);

    private static readonly HashSet<string> DesktopExecutables = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer.exe", "chrome.exe", "msedge.exe", "firefox.exe", "opera.exe", "brave.exe", "iexplore.exe",
        "applicationframehost.exe", "systemsettings.exe", "searchhost.exe", "shellexperiencehost.exe",
        "startmenuexperiencehost.exe", "textinputhost.exe", "dwm.exe", "sihost.exe", "runtimebroker.exe",
        "dllhost.exe", "taskmgr.exe", "notepad.exe", "calc.exe", "calculatorapp.exe", "calculator.exe",
        "mspaint.exe", "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "olk.exe", "teams.exe",
        "ms-teams.exe", "slack.exe", "discord.exe", "spotify.exe", "code.exe", "devenv.exe", "cursor.exe",
        "steam.exe", "steamservice.exe", "steamwebhelper.exe", "gameoverlayui.exe",
        "epicgameslauncher.exe", "unrealcefsubprocess.exe", "epicwebhelper.exe",
        "galaxyclient.exe", "galaxyclient helper.exe", "galaxyclienthelper.exe",
        "battle.net.exe", "battle.net helper.exe", "battlenet.exe", "agent.exe", "eadesktop.exe", "origin.exe", "originwebhelperservice.exe",
        "upc.exe", "ubisoftconnect.exe", "ubisoftgamelauncher.exe", "ubisoftgamelauncher64.exe",
        "xboxpcapp.exe", "xbox.exe", "gamebar.exe", "gamebarftserver.exe", "gamingservices.exe",
        "serveandprotect.exe", "serveandprotect.service.exe",
        "whatsapp.exe", "telegram.exe", "skype.exe", "zoom.exe", "vlc.exe", "wmplayer.exe",
        "photos.exe", "microsoft.photos.exe", "windowsterminal.exe", "cmd.exe", "powershell.exe",
        "pwsh.exe", "conhost.exe", "searchui.exe", "lockapp.exe", "logonui.exe",
    };

    private static readonly HashSet<string> KnownGameExecutables = LoadKnownGameExecutables();

    private static readonly string[] GamePathMarkers =
    [
        @"\steamapps\common\",
        @"\epic games\",
        @"\gog galaxy\games\",
        @"\gog games\",
        @"\xboxgames\",
        @"\origin games\",
        @"\ea games\",
        @"\electronic arts\",
        @"\ubisoft game launcher\games\",
        @"\ubisoft\games\",
        @"\riot games\",
        @"\battle.net\",
        @"\world of warcraft\",
        @"\overwatch\",
        @"\diablo",
        @"\hearthstone\",
        @"\starcraft",
    ];

    private static readonly string[] WindowsAppsDesktopPackages =
    [
        "microsoft.windowscalculator", "microsoft.windowsstore",
        "microsoft.windows.photos", "microsoft.windowsnotepad", "microsoft.paint",
        "microsoft.screensketch", "microsoft.windowscommunicationsapps", "microsoft.outlookforwindows",
        "microsoft.todos", "microsoft.windowsmaps", "microsoft.zunemusic", "microsoft.zunevideo",
        "microsoft.bingweather", "microsoft.gethelp", "microsoft.windowsfeedbackhub",
        "microsoft.microsoftedge", "microsoft.windows.shell", "microsoft.ui.xaml",
        "microsoft.vclibs", "microsoft.net.native", "microsoft.desktopappinstaller",
        "microsoft.windowsappruntime", "microsoft.heifimageextension", "microsoft.vp9videoextensions",
        "microsoft.webmediaextensions", "microsoft.webpimageextension", "microsoft.rawimageextension",
        "microsoft.hevcvideoextension", "microsoft.applicationcompatibilityenhancements",
        "microsoft.windowsstore", "microsoft.storepurchaseapp", "microsoft.xboxgamingoverlay",
        "microsoft.xboxidentityprovider", "microsoft.xbox.tcui", "microsoft.xboxspeechtotextoverlay",
        "microsoft.gamingapp", "microsoft.xboxgameoverlay",
    ];

    public static bool TrayReportIsFresh(DateTimeOffset? observedAt, DateTimeOffset now) =>
        observedAt is DateTimeOffset when && when <= now.AddMinutes(1) && now - when <= TrayReportFreshness;

    public static bool NotificationStateMeansGame(UserNotificationState state) =>
        state is UserNotificationState.Busy
            or UserNotificationState.RunningD3dFullScreen
            or UserNotificationState.PresentationMode;

    public static bool IsOrdinaryDesktopApp(string? path)
    {
        var name = WinPath.FileName(path);
        if (name.Length == 0)
            return false;
        if (DesktopExecutables.Contains(name))
            return true;
        var normalized = WinPath.Normalize(path);
        if (normalized.Contains(@"\windows\system32\", StringComparison.Ordinal)
            || normalized.Contains(@"\windows\syswow64\", StringComparison.Ordinal)
            || normalized.Contains(@"\windows\systemapps\", StringComparison.Ordinal)
            || normalized.Contains(@"\windows\immersivecontrolpanel\", StringComparison.Ordinal))
            return true;
        if (normalized.Contains(@"\windowsapps\", StringComparison.Ordinal))
        {
            foreach (var package in WindowsAppsDesktopPackages)
            {
                if (normalized.Contains(@"\" + package, StringComparison.Ordinal))
                    return true;
            }
        }

        return false;
    }

    public static bool LooksLikeGame(string? path, IReadOnlyCollection<string>? checkedPrograms = null)
    {
        if (string.IsNullOrWhiteSpace(path) || IsOrdinaryDesktopApp(path))
            return false;
        if (checkedPrograms is not null && checkedPrograms.Any(item => WinPath.SamePath(item, path)))
            return true;
        var name = WinPath.FileName(path);
        if (KnownGameExecutables.Contains(name))
            return true;
        var normalized = WinPath.Normalize(path);
        if (normalized.Contains(@"\steamapps\common\", StringComparison.Ordinal))
            return true;
        if (normalized.Contains(@"\epic games\", StringComparison.Ordinal)
            && !name.Equals("epicgameslauncher.exe", StringComparison.OrdinalIgnoreCase)
            && !name.Equals("unrealcefsubprocess.exe", StringComparison.OrdinalIgnoreCase)
            && !name.Equals("epicwebhelper.exe", StringComparison.OrdinalIgnoreCase))
            return true;
        foreach (var marker in GamePathMarkers)
        {
            if (normalized.Contains(marker, StringComparison.Ordinal))
                return true;
        }

        return false;
    }

    public static bool WindowCoversMonitor(
        int windowLeft, int windowTop, int windowRight, int windowBottom,
        int monitorLeft, int monitorTop, int monitorRight, int monitorBottom,
        int slack = 8)
    {
        if (windowRight <= windowLeft || windowBottom <= windowTop)
            return false;
        if (monitorRight <= monitorLeft || monitorBottom <= monitorTop)
            return false;
        return windowLeft <= monitorLeft + slack
            && windowTop <= monitorTop + slack
            && windowRight >= monitorRight - slack
            && windowBottom >= monitorBottom - slack;
    }

    public static GameDetectionResult Evaluate(GameActivitySnapshot snapshot)
    {
        var games = new List<string>();
        foreach (var process in snapshot.Processes)
        {
            if (LooksLikeGame(process.Path, snapshot.CheckedPrograms) || LooksLikeGame(process.Name, snapshot.CheckedPrograms))
            {
                var label = string.IsNullOrWhiteSpace(process.Name) ? WinPath.FileName(process.Path) : process.Name;
                if (label.Length > 0 && !games.Contains(label, StringComparer.OrdinalIgnoreCase))
                    games.Add(label);
            }
        }

        if (LooksLikeGame(snapshot.ForegroundPath, snapshot.CheckedPrograms))
        {
            var label = WinPath.FileName(snapshot.ForegroundPath);
            if (label.Length > 0 && !games.Contains(label, StringComparer.OrdinalIgnoreCase))
                games.Add(label);
        }

        if (NotificationStateMeansGame(snapshot.NotificationState))
        {
            var reason = snapshot.NotificationState == UserNotificationState.RunningD3dFullScreen
                ? "A Direct3D fullscreen game is running."
                : snapshot.NotificationState == UserNotificationState.PresentationMode
                    ? "Windows is in presentation mode."
                    : "Windows reports a fullscreen or busy app.";
            return new GameDetectionResult(true, reason, games);
        }

        if (games.Count > 0)
            return new GameDetectionResult(true, "A game is running: " + string.Join(", ", games) + ".", games);

        if (snapshot.FullscreenBorderless && LooksLikeGame(snapshot.ForegroundPath, snapshot.CheckedPrograms))
        {
            var label = WinPath.FileName(snapshot.ForegroundPath);
            return new GameDetectionResult(true, "A fullscreen game window is in front: " + label + ".", new[] { label });
        }

        return new GameDetectionResult(false, "No game is running.", Array.Empty<string>());
    }

    private static HashSet<string> LoadKnownGameExecutables()
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var stream = typeof(GameDetection).Assembly.GetManifestResourceStream("ServeAndProtect.Core.game-executables.txt");
        if (stream is null)
            return names;
        using var reader = new StreamReader(stream);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var value = line.Trim();
            if (value.Length == 0 || value.StartsWith('#'))
                continue;
            names.Add(value);
        }

        return names;
    }

    public static bool ShouldDeferAutomaticInstall(bool automaticInstall, bool manualInstall, bool gameActive) =>
        automaticInstall && !manualInstall && gameActive;

    public static bool ShouldResumeDeferredInstall(bool deferred, bool autoUpdate, bool gameActive) =>
        deferred && autoUpdate && !gameActive;

    public static string DeferredMessage(string? version)
    {
        var label = string.IsNullOrWhiteSpace(version) ? "ready" : "v" + version.Trim().TrimStart('v', 'V');
        return "Update " + label + " ready — deferred while gaming";
    }
}

/// <summary>The tray's user-session game signals, sent to the Session 0 service.</summary>
public sealed class GameActivityReport
{
    public int NotificationState { get; set; }
    public bool FullscreenBorderless { get; set; }
    public string? ForegroundPath { get; set; }
    public List<string> RunningPaths { get; set; } = new();
    public DateTimeOffset ObservedAt { get; set; }
}
