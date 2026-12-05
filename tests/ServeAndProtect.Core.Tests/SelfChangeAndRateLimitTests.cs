using ServeAndProtect.Core;
using Xunit;

namespace ServeAndProtect.Core.Tests;

public class SelfChangeAndRateLimitTests
{
    [Fact]
    public void Ledger_ignores_our_own_change_inside_the_window()
    {
        var ledger = new SelfChangeLedger();
        ledger.Note("DefenderSettings", "DisableRealtimeMonitoring", "True");
        Assert.True(ledger.IsOwn("DefenderSettings", "DisableRealtimeMonitoring", "True"));
        Assert.True(ledger.IsOwn("DefenderSettings", "DisableRealtimeMonitoring"));
        Assert.False(ledger.IsOwn("DefenderSettings", "DisableRealtimeMonitoring", "False"));
        Assert.False(ledger.IsOwn("DefenderExclusions", "Process|obs64.exe"));

        ledger.Note("DefenderExclusions", "Process|C:\\Program Files\\obs-studio\\bin\\64bit\\obs64.exe");
        Assert.True(ledger.IsOwn("DefenderExclusions", "Process|C:\\Program Files\\obs-studio\\bin\\64bit\\obs64.exe"));
    }

    [Fact]
    public void Ledger_expires_after_the_window()
    {
        var ledger = new SelfChangeLedger();
        ledger.Note("DefenderSettings", "DisableRealtimeMonitoring", "True", TimeSpan.FromMilliseconds(1));
        Thread.Sleep(20);
        Assert.False(ledger.IsOwn("DefenderSettings", "DisableRealtimeMonitoring", "True"));
        Assert.Equal(0, ledger.Count);
    }

    [Fact]
    public void Rate_limit_blocks_the_same_event_within_an_hour_and_open_prompts()
    {
        var limit = new AlertRateLimit();
        Assert.True(limit.AllowNotice("DefenderSettings|DisableRealtimeMonitoring", TimeSpan.FromHours(1)));
        Assert.False(limit.AllowNotice("DefenderSettings|DisableRealtimeMonitoring", TimeSpan.FromHours(1)));
        Assert.True(limit.AllowNotice("DefenderExclusions|Process|obs", TimeSpan.FromHours(1)));

        Assert.True(limit.TryBeginPrompt("DefenderSettings|DisableRealtimeMonitoring"));
        Assert.False(limit.TryBeginPrompt("DefenderSettings|DisableRealtimeMonitoring"));
        Assert.True(limit.IsPromptOpen("DefenderSettings|DisableRealtimeMonitoring"));
        limit.EndPrompt("DefenderSettings|DisableRealtimeMonitoring");
        Assert.False(limit.IsPromptOpen("DefenderSettings|DisableRealtimeMonitoring"));
        Assert.True(limit.TryBeginPrompt("DefenderSettings|DisableRealtimeMonitoring"));
    }

    [Fact]
    public void Unique_map_keeps_the_first_duplicate_key()
    {
        var items = new[]
        {
            ("CurrentUser|abc", "first"),
            ("CurrentUser|abc", "second"),
            ("LocalMachine|abc", "other"),
        };
        var map = items.ToDictionaryFirst(item => item.Item1, item => item.Item2, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(2, map.Count);
        Assert.Equal("first", map["CurrentUser|abc"]);
        Assert.Equal("other", map["LocalMachine|abc"]);
    }

    [Fact]
    public void ParseList_dedupes_the_same_task_listed_twice()
    {
        const string list = """
            TaskName:                             \Adobe Acrobat Update Task
            Status:                               Ready
            Author:                               Adobe
            Task To Run:                          C:\Windows\System32\AdobeARM.exe
            Scheduled Task State:                 Enabled

            TaskName:                             \Adobe Acrobat Update Task
            Status:                               Ready
            Author:                               Adobe
            Task To Run:                          C:\Windows\System32\AdobeARM.exe
            Scheduled Task State:                 Enabled

            TaskName:                             \Serve and Protect
            Status:                               Ready
            Author:                               Tony
            Task To Run:                          C:\app\ServeAndProtect.exe
            Scheduled Task State:                 Enabled
            """;
        var tasks = ScheduledTaskGuard.ParseList(list);
        Assert.Equal(2, tasks.Count);
        Assert.Equal(@"\Adobe Acrobat Update Task", tasks[0].Name);
        Assert.Equal(@"\Serve and Protect", tasks[1].Name);
        var map = tasks.ToDictionaryFirst(task => task.Name, ScheduledTaskGuard.Fingerprint, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(2, map.Count);
    }
}
