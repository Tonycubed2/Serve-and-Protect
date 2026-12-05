namespace ServeAndProtect.Core;

public sealed record LocalAccountInfo(string Name, string Sid, bool Enabled);

public sealed record AdminMemberInfo(string Name, string Sid, string? Source);

public static class AccountGuard
{
    public const string AdministratorsSid = "S-1-5-32-544";

    /// <summary>Reads "name|True|S-1-5-21-...-1001" lines from the PowerShell query.</summary>
    public static IReadOnlyList<LocalAccountInfo> ParseUsers(string? text)
    {
        var list = new List<LocalAccountInfo>();
        foreach (var line in Lines(text))
        {
            var parts = line.Split('|');
            if (parts.Length < 3 || parts[0].Length == 0 || !parts[2].StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
                continue;
            list.Add(new LocalAccountInfo(parts[0], parts[2], parts[1].Equals("True", StringComparison.OrdinalIgnoreCase)));
        }

        return list;
    }

    /// <summary>Reads "DOMAIN\name|S-1-...|Local" lines from the PowerShell query.</summary>
    public static IReadOnlyList<AdminMemberInfo> ParseAdmins(string? text)
    {
        var list = new List<AdminMemberInfo>();
        foreach (var line in Lines(text))
        {
            var parts = line.Split('|');
            if (parts.Length < 2 || parts[0].Length == 0)
                continue;
            list.Add(new AdminMemberInfo(parts[0], parts[1], parts.Length > 2 ? parts[2] : null));
        }

        return list;
    }

    /// <summary>
    /// Fallback for "net localgroup" output when Get-LocalGroupMember fails (it does when the group
    /// holds a deleted account). Members sit between the dashed line and the closing sentence.
    /// </summary>
    public static IReadOnlyList<string> ParseNetLocalGroup(string? text)
    {
        var members = new List<string>();
        var inside = false;
        foreach (var line in Lines(text))
        {
            if (line.StartsWith("-----", StringComparison.Ordinal))
            {
                inside = true;
                continue;
            }

            if (!inside)
                continue;
            if (line.StartsWith("The command completed", StringComparison.OrdinalIgnoreCase))
                break;
            members.Add(line);
        }

        return members;
    }

    public static int Rid(string sid)
    {
        var dash = sid.LastIndexOf('-');
        return dash > 0 && int.TryParse(sid[(dash + 1)..], out var rid) ? rid : -1;
    }

    /// <summary>Administrator, Guest, DefaultAccount and WDAGUtilityAccount are never touched.</summary>
    public static bool IsBuiltIn(string sid)
    {
        if (!sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase))
            return true;
        return Rid(sid) is 500 or 501 or 503 or 504;
    }

    public static GuardItem UserItem(LocalAccountInfo user) =>
        new(GuardKind.LocalAccounts, "USER|" + user.Sid, user.Name, "Local account " + user.Sid + (user.Enabled ? "" : " (disabled)"), "user")
        { Note = user.Enabled ? "Enabled" : "Disabled" };

    public static GuardItem AdminItem(AdminMemberInfo member) =>
        new(GuardKind.LocalAccounts, "ADMIN|" + member.Sid, member.Name, "Member of Administrators " + member.Sid, "admin")
        { Note = "Administrator" };

    public static bool IsUserKey(string key) => key.StartsWith("USER|", StringComparison.Ordinal);

    public static bool IsAdminKey(string key) => key.StartsWith("ADMIN|", StringComparison.Ordinal);

    public static string SidOf(string key)
    {
        var bar = key.IndexOf('|');
        return bar >= 0 ? key[(bar + 1)..] : key;
    }

    /// <summary>
    /// What may be done to a new account or admin. The signed-in user and built-in accounts are never
    /// disabled or demoted, because that can lock the owner out.
    /// </summary>
    public static GuardDecision Decide(string key, string currentUserSid, bool trusted)
    {
        var sid = SidOf(key);
        if (trusted)
            return GuardDecision.Allow;
        if (sid.Equals(currentUserSid, StringComparison.OrdinalIgnoreCase) || IsBuiltIn(sid))
            return GuardDecision.AlertOnly;
        return GuardDecision.NeutralizeAndAsk;
    }

    public static bool IsSafeSid(string sid) =>
        System.Text.RegularExpressions.Regex.IsMatch(sid, @"^S-1-[0-9-]{3,120}$");

    private static IEnumerable<string> Lines(string? text) =>
        (text ?? "").Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n')
            .Select(line => line.Trim())
            .Where(line => line.Length > 0);
}
