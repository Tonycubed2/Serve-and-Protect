namespace ServeAndProtect.Core;

public enum ChangeActorKind
{
    Unknown,
    InteractiveUser,
    WindowsSettings,
    BackgroundProgram,
    ServeAndProtect,
}

public enum HostsDnsDecision
{
    Revert,
    PromptUser,
    Accept,
}

public static class HostsDnsGuard
{
    private static readonly string[] Editors =
    [
        "notepad.exe", "notepad++.exe", "code.exe", "code-insiders.exe",
        "gvim.exe", "vim.exe", "nvim.exe", "subl.exe", "sublime_text.exe",
        "wordpad.exe", "edit.exe",
    ];

    private static readonly string[] Shells =
    [
        "cmd.exe", "powershell.exe", "pwsh.exe", "wt.exe", "windowsterminal.exe",
    ];

    public static ChangeActorKind ClassifyWriter(
        string? processPath,
        string? commandLine,
        bool isForeground,
        bool launchedByInteractiveUser)
    {
        if (string.IsNullOrWhiteSpace(processPath))
            return ChangeActorKind.Unknown;

        var file = WinPath.FileName(processPath);
        if (file.Equals("serveandprotect.exe", StringComparison.Ordinal))
            return ChangeActorKind.ServeAndProtect;

        if (file.Equals("systemsettings.exe", StringComparison.Ordinal) && isForeground)
            return ChangeActorKind.WindowsSettings;

        var mentionsHosts = (commandLine ?? "").Contains("hosts", StringComparison.OrdinalIgnoreCase);
        if (Editors.Contains(file) && launchedByInteractiveUser && (isForeground || mentionsHosts))
            return ChangeActorKind.InteractiveUser;

        if (Shells.Contains(file) && launchedByInteractiveUser && isForeground)
            return ChangeActorKind.InteractiveUser;

        return ChangeActorKind.BackgroundProgram;
    }

    /// <summary>
    /// The hosts file is not edited by Windows Settings. A person using an editor is asked.
    /// Anything else, including an unknown writer, is reverted from the saved copy.
    /// </summary>
    public static HostsDnsDecision DecideHosts(ChangeActorKind actor) => actor switch
    {
        ChangeActorKind.InteractiveUser => HostsDnsDecision.PromptUser,
        ChangeActorKind.ServeAndProtect => HostsDnsDecision.Accept,
        _ => HostsDnsDecision.Revert,
    };

    /// <summary>
    /// DNS changed while Windows Settings is the foreground window is treated as the user.
    /// An interactive console is asked. A background program is reverted.
    /// </summary>
    public static HostsDnsDecision DecideDns(ChangeActorKind actor) => actor switch
    {
        ChangeActorKind.WindowsSettings => HostsDnsDecision.Accept,
        ChangeActorKind.InteractiveUser => HostsDnsDecision.PromptUser,
        ChangeActorKind.ServeAndProtect => HostsDnsDecision.Accept,
        _ => HostsDnsDecision.Revert,
    };
}
