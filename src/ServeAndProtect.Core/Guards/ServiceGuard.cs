namespace ServeAndProtect.Core;

public sealed record ServiceInfo(string Name, string? ImagePath, int Start, int Type, string? DisplayName);

public static class ServiceGuard
{
    public static string StartName(int start) => start switch
    {
        0 => "Boot",
        1 => "System",
        2 => "Automatic",
        3 => "Manual",
        4 => "Disabled",
        _ => "Unknown (" + start + ")",
    };

    public static bool IsDriver(int type) => (type & 0x03) != 0;

    public static string Fingerprint(ServiceInfo service) =>
        (service.ImagePath ?? "") + "|" + service.Start.ToString(System.Globalization.CultureInfo.InvariantCulture);

    public static GuardItem ToItem(ServiceInfo service) =>
        new(GuardKind.Services, service.Name, service.DisplayName ?? service.Name,
            (service.ImagePath ?? "") + "  [" + StartName(service.Start) + (IsDriver(service.Type) ? ", driver" : "") + "]",
            Fingerprint(service));

    /// <summary>
    /// Windows creates per-user copies of some services at every sign-in, named "Template_1a2b3c".
    /// Those are not new programs.
    /// </summary>
    public static bool IsPerUserInstance(string name, IEnumerable<string> allNames)
    {
        var underscore = name.LastIndexOf('_');
        if (underscore <= 0 || underscore == name.Length - 1)
            return false;
        var suffix = name[(underscore + 1)..];
        if (suffix.Length is < 4 or > 8 || !suffix.All(Uri.IsHexDigit))
            return false;
        var template = name[..underscore];
        return allNames.Any(other => other.Equals(template, StringComparison.OrdinalIgnoreCase));
    }

    public static string BinaryPath(string? imagePath)
    {
        var token = CommandPatterns.FirstToken(imagePath);
        var normalized = WinPath.Normalize(token);
        if (normalized.StartsWith("\\??\\", StringComparison.Ordinal))
            normalized = normalized[4..];
        return normalized;
    }

    public static bool IsOwnOrDefender(string name) =>
        name.StartsWith("Serve and Protect", StringComparison.OrdinalIgnoreCase)
        || name is "WinDefend" or "WdNisSvc" or "WdNisDrv" or "WdFilter" or "WdBoot" or "Sense" or "SecurityHealthService" or "MsMpSvc" or "mpssvc";

    /// <summary>
    /// A new or changed service is allowed without asking only when its program is signed by a
    /// well-known publisher and sits in Windows or Program Files. Everything else is disabled and asked about.
    /// </summary>
    public static GuardDecision Decide(ServiceInfo service, bool binarySignedByKnownPublisher, bool trusted)
    {
        if (IsOwnOrDefender(service.Name) || InstallUndoPlanner.IsCriticalService(service.Name))
            return GuardDecision.Allow;
        if (trusted)
            return GuardDecision.Allow;
        var binary = BinaryPath(service.ImagePath);
        if (CommandPatterns.HasEncodedOrDownload(service.ImagePath) || CommandPatterns.IsUserWritable(binary))
            return GuardDecision.NeutralizeAndAsk;
        if (binarySignedByKnownPublisher && (CommandPatterns.IsInstalledProgramLocation(binary) || binary.Contains("\\windows\\", StringComparison.Ordinal)))
            return GuardDecision.Allow;
        if (service.Start == 4)
            return GuardDecision.AlertOnly;
        return GuardDecision.NeutralizeAndAsk;
    }

    public static bool IsSafeToDisable(string name) =>
        InstallUndoPlanner.IsSafeServiceName(name)
        && !InstallUndoPlanner.IsCriticalService(name)
        && !IsOwnOrDefender(name);
}
