namespace ServeAndProtect.Core;

/// <summary>
/// User-facing wording. Kept in the library so tests can lock the honesty constraints.
/// </summary>
public static class ProductText
{
    public const string Copyright = "Copyright © 2026 Tonycubed2. All rights reserved.";

    public const string Name = "Serve and Protect";

    public const string AddsToDefender =
        "Serve and Protect adds to Microsoft Defender. It does not replace Defender, it does not register itself with Windows Security Center, and it does not turn real-time protection off permanently.";

    public const string NotPerfect =
        "This is not 100% protection. Ransomware can use another process, encrypt files slowly, or finish before a user-mode watcher reacts. Serve and Protect does not ship a kernel driver.";

    /// <summary>Live ransomware-watch status. The honesty disclaimer stays on the main-window banner.</summary>
    public const string RansomwareWatch =
        "Canary files and encryption bursts are watched.";

    public const string DefenderMayRefuse =
        "Pausing Defender real-time protection needs administrator rights. Tamper Protection can refuse the change, and Defender can turn real-time protection back on by itself.";

    public const string GamePauseScope =
        "Real-time protection pauses only while a program you checked is running, and it turns back on when those programs exit. Mod downloads and mod installs are not exempt. If none of the checked programs are running, antivirus stays on.";
}
