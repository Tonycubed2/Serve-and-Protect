namespace ServeAndProtect.Core;

/// <summary>
/// Alert emails go out only for a virus or malware finding unless the user turns that limit off.
/// Defender on/off, pause, Tamper, and other guard events stay in the log (and can still show a tray notice).
/// </summary>
public static class AlertEmailPolicy
{
    public const string IniSection = "alerts";
    public const string IniKey = "email_only_on_malware";

    public static bool ShouldSend(bool emailOnlyOnMalware, bool malwareDetection) =>
        malwareDetection || !emailOnlyOnMalware;

    /// <summary>An automatic AI block always emails, like a malware finding. AI allows never do.</summary>
    public static bool ShouldSend(bool emailOnlyOnMalware, bool malwareDetection, bool aiBlocked) =>
        aiBlocked || ShouldSend(emailOnlyOnMalware, malwareDetection);
}

/// <summary>Microsoft Defender operational events that mean malware was detected or an action was taken.</summary>
public static class DefenderThreatEvents
{
    public const int DetectedEventId = 1116;
    public const int ActionTakenEventId = 1117;

    public static readonly int[] Ids = [DetectedEventId, ActionTakenEventId];

    public static bool IsDetection(int eventId) =>
        eventId is DetectedEventId or ActionTakenEventId;

    /// <summary>
    /// Prints "time|id|path|threatName|" lines from the Defender operational log.
    /// Field names are Defender's: "Path" and "Threat Name".
    /// </summary>
    public static string EventScript(int max)
    {
        var cap = max.ToString(System.Globalization.CultureInfo.InvariantCulture);
        return "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116,1117} -MaxEvents "
            + cap
            + " -ErrorAction SilentlyContinue | ForEach-Object { $x = [xml]$_.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }; "
            + "$_.TimeCreated.ToString('o') + '|' + $_.Id + '|' + $d['Path'] + '|' + $d['Threat Name'] + '|' }";
    }

    public static string Subject(DefenderEvent ev) =>
        ev.EventId == ActionTakenEventId
            ? "Defender blocked or removed malware"
            : "Defender found malware";

    public static string Body(DefenderEvent ev)
    {
        var threat = string.IsNullOrWhiteSpace(ev.Target) ? "an unnamed threat" : ev.Target;
        var path = string.IsNullOrWhiteSpace(ev.Path) ? "path not reported" : ev.Path;
        var action = ev.EventId == ActionTakenEventId
            ? "Microsoft Defender took action to protect this PC."
            : "Microsoft Defender detected malware or other potentially unwanted software.";
        return action
            + "\r\nThreat: " + threat
            + "\r\nPath: " + path
            + "\r\nEvent: " + ev.EventId
            + "\r\nTime: " + ev.Time.ToString("yyyy-MM-dd HH:mm:ss");
    }
}
