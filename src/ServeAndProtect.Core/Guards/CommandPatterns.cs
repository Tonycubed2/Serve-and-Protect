using System.Text.RegularExpressions;

namespace ServeAndProtect.Core;

public enum CommandRisk
{
    None,
    UserWritableTarget,
    ScriptHost,
    EncodedOrDownload,
}

/// <summary>
/// Patterns shared by the startup, service, scheduled-task and paste-and-run guards.
/// Platform independent so the Linux test host checks the same rules Windows uses.
/// </summary>
public static class CommandPatterns
{
    private static readonly string[] ScriptHosts =
    [
        "powershell.exe", "pwsh.exe", "mshta.exe", "wscript.exe", "cscript.exe", "cmd.exe",
        "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "curl.exe", "msiexec.exe",
    ];

    private static readonly Regex Encoded = new(
        @"(?i)(?:^|[\s""'])[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[A-Za-z0-9+/=]{16,}",
        RegexOptions.Compiled);

    private static readonly Regex Download = new(
        @"(?i)(downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|start-bitstransfer|net\.webclient|system\.net\.http|frombase64string|invoke-expression|\biex\b|\|\s*iex|-urlcache|/transfer\b|\bcurl(\.exe)?\s+[^|]*https?://|\bwget\b|mshta(\.exe)?\s+[""']?(https?|vbscript|javascript):|\bbitsadmin\b)",
        RegexOptions.Compiled);

    private static readonly Regex Hidden = new(
        @"(?i)(-w(indowstyle)?\s+h(idden)?\b|-nop\b.*-w\b)",
        RegexOptions.Compiled);

    public static string FirstToken(string? command)
    {
        if (string.IsNullOrWhiteSpace(command))
            return "";
        var trimmed = command.Trim();
        if (trimmed.StartsWith('"'))
        {
            var end = trimmed.IndexOf('"', 1);
            return end > 1 ? trimmed[1..end] : trimmed.Trim('"');
        }

        var exe = trimmed.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exe > 0 && (exe + 4 == trimmed.Length || trimmed[exe + 4] == ' '))
            return trimmed[..(exe + 4)];
        var space = trimmed.IndexOf(' ');
        return space > 0 ? trimmed[..space] : trimmed;
    }

    public static bool HasEncodedOrDownload(string? command)
    {
        if (string.IsNullOrWhiteSpace(command))
            return false;
        return Encoded.IsMatch(command) || Download.IsMatch(command) || Hidden.IsMatch(command);
    }

    /// <summary>An encoded command or a download. A hidden window alone does not count, because some normal shortcuts use it.</summary>
    public static bool HasEncodedOrDownloadOnly(string? command)
    {
        if (string.IsNullOrWhiteSpace(command))
            return false;
        return Encoded.IsMatch(command) || Download.IsMatch(command);
    }

    public static bool UsesScriptHost(string? command) =>
        ScriptHosts.Contains(WinPath.FileName(FirstToken(command)));

    public static bool IsScriptHostName(string? fileName) =>
        ScriptHosts.Contains(WinPath.FileName(fileName));

    public static bool IsUserWritable(string? path)
    {
        var normalized = WinPath.Normalize(path);
        return normalized.Contains("\\appdata\\", StringComparison.Ordinal)
            || normalized.Contains("\\windows\\temp\\", StringComparison.Ordinal)
            || normalized.Contains("\\users\\public\\", StringComparison.Ordinal)
            || normalized.Contains("\\downloads\\", StringComparison.Ordinal)
            || normalized.Contains("\\programdata\\", StringComparison.Ordinal) && !normalized.Contains("\\programdata\\microsoft\\windows defender\\", StringComparison.Ordinal)
            || normalized.Contains(":\\temp\\", StringComparison.Ordinal)
            || normalized.Contains("\\$recycle.bin\\", StringComparison.Ordinal);
    }

    public static bool IsInstalledProgramLocation(string? path)
    {
        var normalized = WinPath.Normalize(path);
        return normalized.Contains("\\windows\\system32\\", StringComparison.Ordinal)
            || normalized.Contains("\\windows\\syswow64\\", StringComparison.Ordinal)
            || normalized.Contains("\\program files\\", StringComparison.Ordinal)
            || normalized.Contains("\\program files (x86)\\", StringComparison.Ordinal)
            || normalized.StartsWith("system32\\", StringComparison.Ordinal)
            || normalized.StartsWith("\\systemroot\\system32\\", StringComparison.Ordinal)
            || normalized.StartsWith("%systemroot%\\system32\\", StringComparison.Ordinal);
    }

    public static CommandRisk Classify(string? command)
    {
        if (string.IsNullOrWhiteSpace(command))
            return CommandRisk.None;
        if (HasEncodedOrDownload(command))
            return CommandRisk.EncodedOrDownload;
        if (IsUserWritable(FirstToken(command)) && !IsKnownPerUserInstall(FirstToken(command)))
            return CommandRisk.UserWritableTarget;
        if (UsesScriptHost(command) && !IsInstalledProgramLocation(FirstToken(command)))
            return CommandRisk.ScriptHost;
        if (UsesScriptHost(command) && WinPath.FileName(FirstToken(command)) is "mshta.exe" or "wscript.exe" or "cscript.exe" or "regsvr32.exe")
            return CommandRisk.ScriptHost;
        return CommandRisk.None;
    }

    /// <summary>
    /// Per-user installers (Teams, Discord, OneDrive and many updaters) live in AppData\Local\Programs
    /// or AppData\Local\Microsoft. They are still asked about, but not called suspicious.
    /// </summary>
    public static bool IsKnownPerUserInstall(string? path)
    {
        var normalized = WinPath.Normalize(path);
        return normalized.Contains("\\appdata\\local\\programs\\", StringComparison.Ordinal)
            || normalized.Contains("\\appdata\\local\\microsoft\\", StringComparison.Ordinal);
    }

    public static string Explain(CommandRisk risk) => risk switch
    {
        CommandRisk.EncodedOrDownload => "It runs an encoded command, a hidden window, or a download.",
        CommandRisk.UserWritableTarget => "It starts a program from a user-writable folder such as Temp, AppData or Downloads.",
        CommandRisk.ScriptHost => "It starts a script host (PowerShell, mshta, wscript and similar).",
        _ => "No suspicious pattern was found.",
    };
}
