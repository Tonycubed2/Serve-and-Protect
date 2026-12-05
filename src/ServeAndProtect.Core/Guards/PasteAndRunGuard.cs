namespace ServeAndProtect.Core;

public sealed record PasteAndRunVerdict(bool Block, string Reason);

/// <summary>
/// "ClickFix" pages tell the visitor to press Win+R or open PowerShell and paste a command. The pasted
/// command starts from Explorer and hides a download or an encoded script.
/// </summary>
public static class PasteAndRunGuard
{
    private static readonly string[] Shells =
        ["powershell.exe", "pwsh.exe", "mshta.exe", "cmd.exe", "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe", "msiexec.exe", "conhost.exe", "curl.exe", "certutil.exe", "bitsadmin.exe"];

    public static bool IsWatchedProgram(string? path) => Shells.Contains(WinPath.FileName(path));

    public static PasteAndRunVerdict Evaluate(string? programPath, string? commandLine, string? parentPath)
    {
        if (!IsWatchedProgram(programPath))
            return new PasteAndRunVerdict(false, "Not a script program.");
        if (WinPath.FileName(parentPath) != "explorer.exe")
            return new PasteAndRunVerdict(false, "Not started from the Run box or Explorer.");
        var text = RestorePointGuard.ExpandPowerShellCommand(commandLine);
        if (!CommandPatterns.HasEncodedOrDownloadOnly(text) && !HasRemoteScript(text))
            return new PasteAndRunVerdict(false, "No hidden download or encoded command.");
        return new PasteAndRunVerdict(true, "A script program started from the Run box or Explorer with a hidden download or encoded command. Fake \"verify you are human\" pages ask people to paste exactly this.");
    }

    /// <summary>RunMRU entries end with "\1". The guard checks what was typed into Win+R.</summary>
    public static string CleanRunMru(string? value)
    {
        var text = (value ?? "").Trim();
        return text.EndsWith("\\1", StringComparison.Ordinal) ? text[..^2] : text;
    }

    public static bool IsSuspiciousRunEntry(string? value)
    {
        var text = CleanRunMru(value);
        if (text.Length == 0)
            return false;
        var first = WinPath.FileName(CommandPatterns.FirstToken(text));
        var shellish = Shells.Contains(first) || Shells.Contains(first + ".exe") || first is "powershell" or "pwsh" or "mshta" or "cmd" or "curl";
        return shellish && (CommandPatterns.HasEncodedOrDownloadOnly(text) || HasRemoteScript(text));
    }

    private static bool HasRemoteScript(string? text)
    {
        var lower = (text ?? "").ToLowerInvariant();
        return (lower.Contains("mshta", StringComparison.Ordinal) && lower.Contains("http", StringComparison.Ordinal))
            || (lower.Contains("msiexec", StringComparison.Ordinal) && lower.Contains("http", StringComparison.Ordinal))
            || (lower.Contains("regsvr32", StringComparison.Ordinal) && lower.Contains("http", StringComparison.Ordinal))
            || (lower.Contains("rundll32", StringComparison.Ordinal) && lower.Contains("http", StringComparison.Ordinal))
            || (lower.Contains("cmd", StringComparison.Ordinal) && lower.Contains("curl", StringComparison.Ordinal) && lower.Contains("http", StringComparison.Ordinal));
    }
}
