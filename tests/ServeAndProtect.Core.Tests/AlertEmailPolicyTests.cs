using ServeAndProtect.Core;
using Xunit;

namespace ServeAndProtect.Core.Tests;

public class AlertEmailPolicyTests
{
    [Theory]
    [InlineData(true, true, true)]
    [InlineData(true, false, false)]
    [InlineData(false, true, true)]
    [InlineData(false, false, true)]
    public void Email_is_sent_only_for_malware_when_the_limit_is_on(bool onlyMalware, bool malware, bool expected)
    {
        Assert.Equal(expected, AlertEmailPolicy.ShouldSend(onlyMalware, malware));
    }

    [Fact]
    public void Settings_ini_defaults_to_email_only_on_malware_and_keeps_the_choice()
    {
        var fresh = SetupIni.FromIni("[setup]\nfirst_run_complete=true\n");
        Assert.True(fresh.EmailOnlyOnMalware);

        var off = new SetupIni { EmailOnlyOnMalware = false, AlertEmail = "a@b.com" };
        var text = off.ToIni();
        Assert.Contains("[alerts]", text, StringComparison.Ordinal);
        Assert.Contains("email_only_on_malware=false", text, StringComparison.Ordinal);
        Assert.DoesNotContain("password", text, StringComparison.OrdinalIgnoreCase);
        Assert.False(SetupIni.FromIni(text).EmailOnlyOnMalware);

        var on = SetupIni.FromIni("[alerts]\nemail_only_on_malware=true\n");
        Assert.True(on.EmailOnlyOnMalware);
    }

    [Fact]
    public void Defender_threat_events_are_detected_and_described()
    {
        Assert.True(DefenderThreatEvents.IsDetection(1116));
        Assert.True(DefenderThreatEvents.IsDetection(1117));
        Assert.False(DefenderThreatEvents.IsDetection(5007));
        Assert.False(DefenderThreatEvents.IsDetection(1121));
        Assert.Contains("1116,1117", DefenderThreatEvents.EventScript(20), StringComparison.Ordinal);
        Assert.Contains("Threat Name", DefenderThreatEvents.EventScript(20), StringComparison.Ordinal);

        const string log = """
            2026-12-05T10:15:00.0000000-05:00|1116|C:\Temp\bad.exe|Trojan:Win32/Example.Test|
            2026-12-05T10:16:00.0000000-05:00|1117|C:\Temp\bad.exe|Trojan:Win32/Example.Test|
            2026-12-05T10:17:00.0000000-05:00|5007|||
            """;
        var events = AsrRules.ParseEvents(log).Where(item => DefenderThreatEvents.IsDetection(item.EventId)).ToList();
        Assert.Equal(2, events.Count);
        Assert.Equal("Trojan:Win32/Example.Test", events[0].Target);
        Assert.Equal(@"C:\Temp\bad.exe", events[0].Path);
        Assert.Contains("found malware", DefenderThreatEvents.Subject(events[0]), StringComparison.OrdinalIgnoreCase);
        Assert.Contains("blocked or removed", DefenderThreatEvents.Subject(events[1]), StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Trojan:Win32/Example.Test", DefenderThreatEvents.Body(events[0]), StringComparison.Ordinal);
    }
}
