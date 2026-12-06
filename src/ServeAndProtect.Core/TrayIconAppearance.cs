namespace ServeAndProtect.Core;

/// <summary>Which tray shield to show. The service owns the pause state; the tray only displays it.</summary>
public enum TrayIconKind
{
    /// <summary>Protection is running and Defender is not paused for a checked program.</summary>
    Normal,

    /// <summary>Defender real-time protection is paused, or a temporary per-program exclusion is in place, because a checked program is running.</summary>
    Paused,

    /// <summary>The service is not running, or protection has been stopped.</summary>
    Stopped,
}

/// <summary>State the service sends to the tray for the icon and tooltip.</summary>
public sealed record PauseStateBody(bool ProtectionRunning, bool DefenderPaused, List<string>? Programs);

/// <summary>Maps the service's pause state to a tray icon and a short tooltip.</summary>
public static class TrayIconAppearance
{
    /// <summary>NotifyIcon.Text on current Windows is limited to 127 characters.</summary>
    public const int TooltipMaxLength = 127;

    public static TrayIconKind Kind(bool protectionRunning, bool defenderPaused) =>
        !protectionRunning ? TrayIconKind.Stopped
        : defenderPaused ? TrayIconKind.Paused
        : TrayIconKind.Normal;

    public static TrayIconKind Kind(PauseStateBody? state) =>
        state is null ? TrayIconKind.Stopped : Kind(state.ProtectionRunning, state.DefenderPaused);

    /// <summary>
    /// File names only, in the order given, without duplicates. Full paths are reduced so the tooltip stays short.
    /// </summary>
    public static IReadOnlyList<string> ProgramFileNames(IEnumerable<string>? programs)
    {
        var names = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (programs is null)
            return names;
        foreach (var item in programs)
        {
            if (string.IsNullOrWhiteSpace(item))
                continue;
            var name = DisplayFileName(item);
            if (name.Length == 0)
                continue;
            if (seen.Add(name))
                names.Add(name);
        }

        return names;
    }

    public static string Tooltip(string productName, PauseStateBody? state, string? version = null) =>
        Tooltip(productName, state?.ProtectionRunning ?? false, state?.DefenderPaused ?? false, state?.Programs, version);

    public static string Tooltip(string productName, bool protectionRunning, bool defenderPaused, IEnumerable<string>? programs, string? version = null)
    {
        if (string.IsNullOrWhiteSpace(productName))
            productName = "Serve and Protect";

        if (!protectionRunning)
            return Fit(productName + ": protection is stopped");

        if (defenderPaused)
        {
            var names = ProgramFileNames(programs);
            var list = names.Count == 0 ? "a checked program" : string.Join(", ", names);
            var text = productName + ": Defender paused for " + list;
            if (text.Length <= TooltipMaxLength)
                return text;
            return Fit(ShortPausedList(productName, names));
        }

        return string.IsNullOrWhiteSpace(version) ? productName : productName + " " + version;
    }

    private static string ShortPausedList(string productName, IReadOnlyList<string> names)
    {
        var prefix = productName + ": Defender paused for ";
        var kept = new List<string>();
        for (var i = 0; i < names.Count; i++)
        {
            var rest = names.Count - i;
            var suffix = rest > 1 ? ", +" + (rest - 1) + " more" : "";
            var candidate = prefix + string.Join(", ", kept.Append(names[i])) + suffix;
            if (candidate.Length > TooltipMaxLength)
                break;
            kept.Add(names[i]);
        }

        if (kept.Count == 0)
            return prefix + "checked programs";
        var leftover = names.Count - kept.Count;
        return prefix + string.Join(", ", kept) + (leftover > 0 ? ", +" + leftover + " more" : "");
    }

    private static string DisplayFileName(string path)
    {
        var value = path.Trim().Trim('"');
        var slash = Math.Max(value.LastIndexOf('\\'), value.LastIndexOf('/'));
        return slash >= 0 ? value[(slash + 1)..] : value;
    }

    private static string Fit(string text) =>
        text.Length <= TooltipMaxLength ? text : text[..(TooltipMaxLength - 1)] + "…";
}
