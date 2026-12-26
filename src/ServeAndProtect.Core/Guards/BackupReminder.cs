namespace ServeAndProtect.Core;

public static class BackupReminder
{
    public static readonly TimeSpan Interval = TimeSpan.FromDays(7);

    public static bool IsDue(DateTimeOffset? lastReminder, DateTimeOffset now) =>
        lastReminder is null || now - lastReminder.Value >= Interval;

    public static string Message(DateTimeOffset? lastRestorePoint, bool? fileHistoryOn, DateTimeOffset now)
    {
        var restore = lastRestorePoint is null
            ? "No restore point was found."
            : "The newest restore point is " + Age(lastRestorePoint.Value, now) + " old.";
        var history = fileHistoryOn switch
        {
            true => "File History is set up.",
            false => "File History is not set up.",
            _ => "File History status is unknown.",
        };
        return "Weekly backup reminder. " + restore + " " + history
            + " Restore points are not a backup: copy important files to an external drive you unplug afterwards, or to a cloud service with version history.";
    }

    public static string Age(DateTimeOffset then, DateTimeOffset now)
    {
        var span = now - then;
        if (span.TotalDays >= 2)
            return ((int)span.TotalDays) + " days";
        if (span.TotalHours >= 2)
            return ((int)span.TotalHours) + " hours";
        return "less than 2 hours";
    }

    public const string NoticeTitle = "Backup reminder";

    public const string CreateRestorePointScript =
        "Checkpoint-Computer -Description 'Serve and Protect manual restore point' -RestorePointType MODIFY_SETTINGS";

    public const string LastRestorePointScript =
        "$r = Get-ComputerRestorePoint -ErrorAction SilentlyContinue | Sort-Object SequenceNumber | Select-Object -Last 1; if ($r) { ([Management.ManagementDateTimeConverter]::ToDateTime($r.CreationTime)).ToString('o') }";

    public const string ProtectionStatusScript =
        "$disabled = $false; try { $v = Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SystemRestore' -ErrorAction SilentlyContinue; if ($v -and $v.DisableSR -eq 1) { $disabled = $true } } catch { }; if ($disabled) { 'disabled' } else { 'enabled' }";

    public const string EnableProtectionScript =
        "try { Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SystemRestore' -Name DisableSR -Value 0 -Type DWord -ErrorAction SilentlyContinue; Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SystemRestore' -Name DisableConfig -Value 0 -Type DWord -ErrorAction SilentlyContinue } catch { }; Enable-ComputerRestore -Drive ($env:SystemDrive + '\\')";

    /// <summary>True when this notice is the weekly backup reminder, so the UI can offer restore-point creation.</summary>
    public static bool IsNotice(string? title, string? body = null) =>
        (!string.IsNullOrWhiteSpace(title) && title.Equals(NoticeTitle, StringComparison.OrdinalIgnoreCase))
        || (!string.IsNullOrWhiteSpace(body) && body.StartsWith("Weekly backup reminder", StringComparison.OrdinalIgnoreCase));
}
