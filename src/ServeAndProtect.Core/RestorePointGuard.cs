using System.Text;

namespace ServeAndProtect.Core;

public enum RestoreAction
{
    None,
    DeleteRestorePoints,
    DisableSystemRestore,
}

public enum ShadowLossKind
{
    AttackToolRunning,
    LikelyWindowsMaintenance,
    Unattributed,
}

public sealed record ProcessActor(
    string ProcessPath,
    string? CommandLine,
    string? Publisher,
    bool SignatureValid,
    string? ParentProcessPath);

/// <summary>
/// System Restore protection stays on even while Defender real-time protection is paused.
/// User-mode tools that delete restore points or turn System Restore off are always blocked.
/// Windows quota pruning inside the Volume Shadow Copy service, and signed Disk Cleanup,
/// do not have those command lines and are not treated as an attacking program.
/// </summary>
public static class RestorePointGuard
{
    public static bool ShouldRevertSystemRestoreDisabled(int disableSrValue) => disableSrValue != 0;

    public static string ExpandPowerShellCommand(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
            return "";

        var match = System.Text.RegularExpressions.Regex.Match(
            commandLine,
            @"(?i)(?:^|\s)-(?:encodedcommand|enc|ec)\s+([A-Za-z0-9+/=]+)");
        if (!match.Success)
            return commandLine;

        try
        {
            var bytes = Convert.FromBase64String(match.Groups[1].Value);
            var decoded = Encoding.Unicode.GetString(bytes);
            return commandLine + "\n" + decoded;
        }
        catch (FormatException)
        {
            return commandLine;
        }
    }

    public static RestoreAction ClassifyCommand(string? commandLine)
    {
        var text = ExpandPowerShellCommand(commandLine).ToLowerInvariant().Replace('\0', ' ');
        if (text.Length == 0)
            return RestoreAction.None;

        if (text.Contains("disable-computerrestore", StringComparison.Ordinal)
            || text.Contains("disablesr", StringComparison.Ordinal)
            || (text.Contains("systemrestore", StringComparison.Ordinal) && text.Contains("disable", StringComparison.Ordinal)))
        {
            return RestoreAction.DisableSystemRestore;
        }

        var deletesShadows =
            (text.Contains("vssadmin", StringComparison.Ordinal) && text.Contains("delete", StringComparison.Ordinal))
            || (text.Contains("wbadmin", StringComparison.Ordinal) && text.Contains("delete", StringComparison.Ordinal))
            || (text.Contains("diskshadow", StringComparison.Ordinal) && (text.Contains("delete", StringComparison.Ordinal) || text.Contains("remove", StringComparison.Ordinal)))
            || (text.Contains("win32_shadowcopy", StringComparison.Ordinal) && text.Contains("delete", StringComparison.Ordinal))
            || (text.Contains("shadowcopy", StringComparison.Ordinal) && text.Contains("delete", StringComparison.Ordinal))
            || (text.Contains("delete", StringComparison.Ordinal) && text.Contains("shadows", StringComparison.Ordinal))
            || (text.Contains("delete", StringComparison.Ordinal) && text.Contains("restorepoint", StringComparison.Ordinal));

        if (deletesShadows)
            return RestoreAction.DeleteRestorePoints;

        return RestoreAction.None;
    }

    public static bool ShouldBlock(ProcessActor actor)
    {
        var action = ClassifyCommand(actor.CommandLine);
        if (action == RestoreAction.None)
            return false;

        // Signed Windows tools such as vssadmin are still blocked. Quota pruning does not
        // come from these command lines; it happens inside the shadow-copy service.
        return action is RestoreAction.DeleteRestorePoints or RestoreAction.DisableSystemRestore;
    }

    public static bool IsWindowsQuotaService(ProcessActor actor)
    {
        if (!WinPath.FileName(actor.ProcessPath).Equals("svchost.exe", StringComparison.Ordinal))
            return false;
        if (!actor.SignatureValid)
            return false;
        if (actor.Publisher is null || !actor.Publisher.Contains("Microsoft", StringComparison.OrdinalIgnoreCase))
            return false;
        if (!WinPath.Normalize(actor.ProcessPath).EndsWith("\\windows\\system32\\svchost.exe", StringComparison.Ordinal))
            return false;

        var command = actor.CommandLine ?? "";
        if (ClassifyCommand(command) != RestoreAction.None)
            return false;

        return ContainsServiceToken(command, "swprv")
            || ContainsServiceToken(command, "vss")
            || ContainsServiceToken(command, "srservice");
    }

    public static bool IsWindowsDiskCleanup(ProcessActor actor)
    {
        var file = WinPath.FileName(actor.ProcessPath);
        if (!file.Equals("cleanmgr.exe", StringComparison.Ordinal))
            return false;
        if (!actor.SignatureValid)
            return false;
        if (actor.Publisher is null || !actor.Publisher.Contains("Microsoft", StringComparison.OrdinalIgnoreCase))
            return false;

        var path = WinPath.Normalize(actor.ProcessPath);
        return path.EndsWith("\\windows\\system32\\cleanmgr.exe", StringComparison.Ordinal)
            || path.EndsWith("\\windows\\syswow64\\cleanmgr.exe", StringComparison.Ordinal);
    }

    public static ShadowLossKind ExplainShadowLoss(IEnumerable<ProcessActor> running, bool blockedToolRecently)
    {
        if (blockedToolRecently)
            return ShadowLossKind.AttackToolRunning;

        var sawMaintenance = false;
        foreach (var actor in running)
        {
            if (ShouldBlock(actor))
                return ShadowLossKind.AttackToolRunning;
            if (IsWindowsQuotaService(actor) || IsWindowsDiskCleanup(actor))
                sawMaintenance = true;
        }

        return sawMaintenance ? ShadowLossKind.LikelyWindowsMaintenance : ShadowLossKind.Unattributed;
    }

    private static bool ContainsServiceToken(string command, string service)
    {
        var lower = command.ToLowerInvariant();
        return lower.Contains("-s " + service, StringComparison.Ordinal)
            || lower.Contains("-s\t" + service, StringComparison.Ordinal);
    }
}
