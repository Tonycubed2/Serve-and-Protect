namespace ServeAndProtect.Core;

public enum SensitiveAction
{
    RegistryPersistence,
    InstallerFileDrop,
    EncryptFiles,
}

public enum ActivityDecision
{
    Allow,
    Prompt,
    BlockAndStop,
}

public sealed record ProcessIdentity(
    string Path,
    string? Sha256,
    string? Publisher,
    bool SignatureValid,
    string? MarkOfTheWebUrl,
    bool UserTrusted);

public static class KnownPublishers
{
    private static readonly string[] Names =
    [
        "Microsoft Corporation",
        "Microsoft Windows",
        "Google LLC",
        "Google Inc",
        "Mozilla Corporation",
        "Valve",
        "NVIDIA Corporation",
        "Advanced Micro Devices",
        "Intel Corporation",
        "Adobe Inc",
        "Adobe Systems",
        "Brave Software",
        "Apple Inc",
        "Cisco Systems",
        "Oracle America",
    ];

    public static bool IsWellKnown(string? publisher)
    {
        if (string.IsNullOrWhiteSpace(publisher))
            return false;

        foreach (var name in Names)
        {
            if (publisher.Contains(name, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }
}

public static class LolBins
{
    private static readonly string[] Names =
    [
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "rundll32.exe", "regsvr32.exe", "reg.exe", "msiexec.exe",
        "installutil.exe", "msbuild.exe", "certutil.exe", "bitsadmin.exe",
    ];

    public static bool IsLolBin(string? path) => Names.Contains(WinPath.FileName(path));
}

/// <summary>
/// A real installer and a hostile program can write the registry and drop files.
/// When the publisher and hash do not make the action clear, the host suspends the
/// process and asks. Encryption is never a prompt. Trust is an exact file hash, and
/// living-off-the-land binaries ignore that trust flag so trusting msiexec cannot
/// bless every future installer.
/// </summary>
public static class ActivityPolicy
{
    public static ActivityDecision Decide(ProcessIdentity identity, SensitiveAction action)
    {
        if (action == SensitiveAction.EncryptFiles)
            return ActivityDecision.BlockAndStop;

        if (LolBins.IsLolBin(identity.Path))
            return ActivityDecision.Prompt;

        if (identity.UserTrusted)
            return ActivityDecision.Allow;

        if (IsWindowsComponent(identity))
            return ActivityDecision.Allow;

        if (identity.SignatureValid
            && KnownPublishers.IsWellKnown(identity.Publisher)
            && IsUnderProgramFiles(identity.Path))
        {
            return ActivityDecision.Allow;
        }

        return ActivityDecision.Prompt;
    }

    public static bool CanRememberTrust(ProcessIdentity identity) => !LolBins.IsLolBin(identity.Path);

    public static bool IsWindowsComponent(ProcessIdentity identity)
    {
        if (!identity.SignatureValid)
            return false;
        if (identity.Publisher is null || !identity.Publisher.Contains("Microsoft", StringComparison.OrdinalIgnoreCase))
            return false;

        // Defender and the Windows Security programs are Microsoft's own and live outside the Windows folder.
        if (DefenderComponents.IsDefenderProgram(identity.Path))
            return true;
        var path = WinPath.Normalize(identity.Path);
        return path.Contains("\\windows\\system32\\", StringComparison.Ordinal)
            || path.Contains("\\windows\\syswow64\\", StringComparison.Ordinal)
            || path.Contains("\\windows\\winsxs\\", StringComparison.Ordinal)
            || path.Contains("\\windows\\servicing\\", StringComparison.Ordinal);
    }

    private static bool IsUnderProgramFiles(string path)
    {
        var normalized = WinPath.Normalize(path);
        return normalized.Contains("\\program files\\", StringComparison.Ordinal)
            || normalized.Contains("\\program files (x86)\\", StringComparison.Ordinal);
    }
}
