namespace ServeAndProtect.Core;

public enum ScheduledTaskSuspicion
{
    None,
    UserWritableTarget,
    ScriptHost,
    EncodedOrDownload,
}

public enum TaskWatchDecision
{
    Allow,
    Prompt,
}

public enum AppCloseReason
{
    UserClosedWindow,
    ExitMenu,
    Uninstall,
    WindowsShutdown,
}

public sealed record ScheduledTaskInfo(string Name, string? Action, string? Author, bool Enabled);

public sealed record ScheduledTaskChange(ScheduledTaskInfo Task, bool IsNew, string? PreviousFingerprint);

/// <summary>
/// User-mode Task Scheduler policy. A poll can see a task only after Task Scheduler has created it.
/// </summary>
public static class ScheduledTaskGuard
{
    public static bool ShouldKeepRunning(AppCloseReason reason) =>
        reason == AppCloseReason.UserClosedWindow;

    public static string Fingerprint(ScheduledTaskInfo task) =>
        (task.Action ?? "") + "|" + (task.Enabled ? "enabled" : "disabled") + "|" + (task.Author ?? "");

    public static IReadOnlyList<ScheduledTaskInfo> ParseList(string? text)
    {
        var tasks = new List<ScheduledTaskInfo>();
        string? name = null;
        string? action = null;
        string? author = null;
        var enabled = true;
        var started = false;

        void Flush()
        {
            if (!string.IsNullOrWhiteSpace(name)
                && !tasks.Any(task => task.Name.Equals(name.Trim(), StringComparison.OrdinalIgnoreCase)))
                tasks.Add(new ScheduledTaskInfo(name.Trim(), NullIfBlank(action), NullIfBlank(author), enabled));
            name = null;
            action = null;
            author = null;
            enabled = true;
            started = false;
        }

        foreach (var raw in (text ?? "").Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0)
            {
                if (started)
                    Flush();
                continue;
            }

            var colon = line.IndexOf(':');
            if (colon <= 0)
                continue;
            var key = line[..colon].Trim();
            var value = line[(colon + 1)..].Trim();
            if (key.Equals("TaskName", StringComparison.OrdinalIgnoreCase))
            {
                if (started)
                    Flush();
                name = value;
                started = true;
            }
            else if (key.Equals("Task To Run", StringComparison.OrdinalIgnoreCase))
            {
                action = value;
            }
            else if (key.Equals("Author", StringComparison.OrdinalIgnoreCase))
            {
                author = value;
            }
            else if (key.Equals("Scheduled Task State", StringComparison.OrdinalIgnoreCase))
            {
                enabled = !value.Equals("Disabled", StringComparison.OrdinalIgnoreCase);
            }
        }

        if (started)
            Flush();
        return tasks;
    }

    public static IReadOnlyList<ScheduledTaskChange> Diff(
        IReadOnlyDictionary<string, string> previous,
        IReadOnlyList<ScheduledTaskInfo> current)
    {
        var changes = new List<ScheduledTaskChange>();
        foreach (var task in current)
        {
            var fingerprint = Fingerprint(task);
            if (!previous.TryGetValue(task.Name, out var prior))
            {
                changes.Add(new ScheduledTaskChange(task, true, null));
                continue;
            }

            if (!string.Equals(prior, fingerprint, StringComparison.OrdinalIgnoreCase))
                changes.Add(new ScheduledTaskChange(task, false, prior));
        }

        return changes;
    }

    public static bool IsOwnTask(string? name)
    {
        var leaf = Leaf(name);
        return leaf.StartsWith("Serve and Protect", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsMicrosoftTask(string? name) =>
        (name ?? "").Contains("\\Microsoft\\", StringComparison.OrdinalIgnoreCase);

    public static ScheduledTaskSuspicion Classify(ScheduledTaskInfo task)
    {
        if (IsOwnTask(task.Name))
            return ScheduledTaskSuspicion.None;

        var action = ExpandEnvironment(task.Action ?? "");
        if (action.Length == 0 || action.Equals("N/A", StringComparison.OrdinalIgnoreCase))
            return ScheduledTaskSuspicion.None;

        if (HasEncodedOrDownload(action))
            return IsMicrosoftTask(task.Name) ? ScheduledTaskSuspicion.None : ScheduledTaskSuspicion.EncodedOrDownload;
        if (IsUserWritableTarget(action))
            return ScheduledTaskSuspicion.UserWritableTarget;
        if (IsMicrosoftTask(task.Name) || PointsAtWindowsSystemScript(action))
            return ScheduledTaskSuspicion.None;
        if (UsesScriptHost(action) && !LooksLikeInstalledProgram(action))
            return ScheduledTaskSuspicion.ScriptHost;
        return ScheduledTaskSuspicion.None;
    }

    public static TaskWatchDecision Decide(ScheduledTaskInfo task, bool creatorIsTrusted, bool creatorIsWindowsComponent)
    {
        if (IsOwnTask(task.Name))
            return TaskWatchDecision.Allow;
        if (IsMicrosoftTask(task.Name) && (creatorIsWindowsComponent || LooksLikeInstalledProgram(task.Action)))
            return TaskWatchDecision.Allow;
        if (creatorIsTrusted && !UsesScriptHost(task.Action))
            return TaskWatchDecision.Allow;
        if (creatorIsWindowsComponent && LooksLikeInstalledProgram(task.Action))
            return TaskWatchDecision.Allow;
        return TaskWatchDecision.Prompt;
    }

    public static bool IsSafeToDelete(string? name) =>
        IsSafeTaskName(name) && !IsOwnTask(name) && !IsMicrosoftTask(name);

    public static bool IsSafeTaskName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 260)
            return false;
        return name.IndexOfAny(['"', '\r', '\n', '&', '|', '>', '<']) < 0;
    }

    public static string Explain(ScheduledTaskSuspicion suspicion) => suspicion switch
    {
        ScheduledTaskSuspicion.EncodedOrDownload => "The task runs an encoded command or a download.",
        ScheduledTaskSuspicion.UserWritableTarget => "The task starts a program from a user-writable folder such as Temp or Downloads.",
        ScheduledTaskSuspicion.ScriptHost => "The task starts a script host outside normal program folders.",
        _ => "No suspicious pattern was found.",
    };

    private static bool HasEncodedOrDownload(string action)
    {
        var lower = action.ToLowerInvariant();
        return lower.Contains("-encodedcommand", StringComparison.Ordinal)
            || lower.Contains("-enc ", StringComparison.Ordinal)
            || lower.Contains("downloadstring", StringComparison.Ordinal)
            || lower.Contains("invoke-webrequest", StringComparison.Ordinal)
            || lower.Contains("invoke-expression", StringComparison.Ordinal)
            || (lower.Contains("certutil", StringComparison.Ordinal) && lower.Contains("-urlcache", StringComparison.Ordinal))
            || (lower.Contains("bitsadmin", StringComparison.Ordinal) && lower.Contains("/transfer", StringComparison.Ordinal));
    }

    private static bool IsUserWritableTarget(string action)
    {
        var normalized = WinPath.Normalize(action);
        return normalized.Contains("\\appdata\\local\\temp\\", StringComparison.Ordinal)
            || normalized.Contains("\\windows\\temp\\", StringComparison.Ordinal)
            || normalized.Contains("\\users\\", StringComparison.Ordinal) && normalized.Contains("\\downloads\\", StringComparison.Ordinal)
            || normalized.Contains(":\\temp\\", StringComparison.Ordinal);
    }

    public static string ExpandEnvironment(string? action)
    {
        var text = action ?? "";
        if (text.Length == 0)
            return "";
        text = ReplaceVar(text, "SystemRoot", @"C:\Windows");
        text = ReplaceVar(text, "windir", @"C:\Windows");
        text = ReplaceVar(text, "SystemDrive", "C:");
        try
        {
            text = Environment.ExpandEnvironmentVariables(text);
        }
        catch
        {
            // The fallback replacements above still apply.
        }

        return text;
    }

    private static string ReplaceVar(string text, string name, string fallback)
    {
        var value = Environment.GetEnvironmentVariable(name);
        if (string.IsNullOrWhiteSpace(value))
            value = fallback;
        return text.Replace("%" + name + "%", value, StringComparison.OrdinalIgnoreCase);
    }

    public static bool PointsAtWindowsSystemScript(string? action)
    {
        var expanded = ExpandEnvironment(action);
        foreach (var token in Tokens(expanded))
        {
            var normalized = WinPath.Normalize(token);
            if (normalized.Contains(@"\windows\system32", StringComparison.Ordinal)
                || normalized.Contains(@"\windows\syswow64", StringComparison.Ordinal)
                || normalized.Contains(@"\windows\system32\windowspowershell", StringComparison.Ordinal))
                return true;
        }

        return false;
    }

    private static IEnumerable<string> Tokens(string action)
    {
        if (string.IsNullOrWhiteSpace(action))
            yield break;
        var first = FirstToken(action);
        if (first.Length > 0)
            yield return first;
        foreach (var part in action.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            var token = part.Trim().Trim('"');
            if (token.Length > 0)
                yield return token;
        }
    }

    private static bool UsesScriptHost(string? action)
    {
        var file = WinPath.FileName(FirstToken(action));
        return file is "powershell.exe" or "pwsh.exe" or "mshta.exe" or "wscript.exe" or "cscript.exe";
    }

    private static bool LooksLikeInstalledProgram(string? action)
    {
        var normalized = WinPath.Normalize(FirstToken(ExpandEnvironment(action)));
        return normalized.Contains("\\windows\\system32\\", StringComparison.Ordinal)
            || normalized.Contains("\\windows\\syswow64\\", StringComparison.Ordinal)
            || normalized.Contains("\\program files\\", StringComparison.Ordinal)
            || normalized.Contains("\\program files (x86)\\", StringComparison.Ordinal);
    }

    private static string FirstToken(string? action)
    {
        if (string.IsNullOrWhiteSpace(action))
            return "";
        var trimmed = action.Trim();
        if (trimmed.StartsWith('"'))
        {
            var end = trimmed.IndexOf('"', 1);
            return end > 1 ? trimmed[1..end] : trimmed.Trim('"');
        }

        var space = trimmed.IndexOf(' ');
        return space > 0 ? trimmed[..space] : trimmed;
    }

    private static string Leaf(string? name)
    {
        var value = (name ?? "").Trim().Replace('/', '\\');
        var slash = value.LastIndexOf('\\');
        return slash >= 0 ? value[(slash + 1)..] : value;
    }

    private static string? NullIfBlank(string? value) =>
        string.IsNullOrWhiteSpace(value) || value.Equals("N/A", StringComparison.OrdinalIgnoreCase) ? null : value.Trim();
}
