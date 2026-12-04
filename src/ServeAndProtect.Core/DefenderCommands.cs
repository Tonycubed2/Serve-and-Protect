namespace ServeAndProtect.Core;

/// <summary>
/// Defender cmdlets this app is allowed to use. There is no Security Center registration
/// and no persistent "turn Defender off" setting.
/// </summary>
public static class DefenderCommands
{
    public const string ReadRealtime =
        "if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) { (Get-MpComputerStatus).RealTimeProtectionEnabled } else { 'unavailable' }";

    public const string EnableRealtime =
        "Set-MpPreference -DisableRealtimeMonitoring $false";

    public const string DisableRealtime =
        "Set-MpPreference -DisableRealtimeMonitoring $true";

    public const string EnableControlledFolderAccess =
        "Set-MpPreference -EnableControlledFolderAccess Enabled";

    public const string ReadControlledFolderAccess =
        "(Get-MpPreference).EnableControlledFolderAccess";

    public static string SetControlledFolderAccess(int value) =>
        "Set-MpPreference -EnableControlledFolderAccess " + value.ToString(System.Globalization.CultureInfo.InvariantCulture);

    public static string AllowControlledFolderApplication(string path) =>
        "Add-MpPreference -ControlledFolderAccessAllowedApplications " + PowerShellLiteral.SingleQuote(path);

    public static string RemoveControlledFolderApplication(string path) =>
        "Remove-MpPreference -ControlledFolderAccessAllowedApplications " + PowerShellLiteral.SingleQuote(path);
}
