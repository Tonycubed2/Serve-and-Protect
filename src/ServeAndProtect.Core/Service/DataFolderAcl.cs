namespace ServeAndProtect.Core;

/// <summary>
/// Access control for %ProgramData%\ServeAndProtect. The tray now runs without elevation, so the
/// shared data folder must be writable by signed-in users, while secrets stay tighter.
/// </summary>
public static class DataFolderAcl
{
    /// <summary>
    /// SYSTEM and Administrators full control; Authenticated Users modify (read, write, delete).
    /// Inheritance is disabled so this does not pick up a tighter parent ACL from ProgramData.
    /// 0x1301BF is the standard directory Modify mask.
    /// </summary>
    public const string SharedSddl = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;AU)";

    /// <summary>
    /// Secrets: SYSTEM and Administrators full control, plus an optional user SID (the account that
    /// ran setup) so the non-elevated tray can read and write API keys and mail secrets. LocalMachine
    /// DPAPI still protects the bytes; this only covers the folder ACL.
    /// </summary>
    public static string SecretsSddl(string? extraUserSid)
    {
        var sddl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
        if (IsSafeSid(extraUserSid))
            sddl += "(A;OICI;FA;;;" + extraUserSid + ")";
        return sddl;
    }

    /// <summary>
    /// Update staging: SYSTEM and Administrators write; signed-in users may read status but cannot
    /// replace the installer. Inheritance is disabled so the shared ProgramData ACL cannot reopen write.
    /// </summary>
    public const string UpdatesSddl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GR;;;AU)";

    public static bool IsSafeSid(string? sid)
    {
        if (string.IsNullOrWhiteSpace(sid) || sid.Length is < 5 or > 256)
            return false;
        if (!sid.StartsWith("S-1-", StringComparison.Ordinal))
            return false;
        for (var i = 1; i < sid.Length; i++)
        {
            var c = sid[i];
            if (c != '-' && (c < '0' || c > '9'))
                return false;
        }

        return true;
    }
}
