using ServeAndProtect.Core;
using Xunit;

namespace ServeAndProtect.Core.Tests;

public class AiModelAndTaskTests
{
    [Fact]
    public void Claude_picks_the_newest_active_sonnet_then_opus()
    {
        const string json = """
            {"data":[
              {"id":"claude-opus-4-6","line":"opus","lifecycle":"active","created_at":"2026-11-01T00:00:00Z","display_name":"Opus 4.6"},
              {"id":"claude-sonnet-4-6","line":"sonnet","lifecycle":"active","created_at":"2026-11-20T00:00:00Z","display_name":"Sonnet 4.6"},
              {"id":"claude-sonnet-4-5","line":"sonnet","lifecycle":"retired","created_at":"2025-10-01T00:00:00Z","display_name":"Sonnet 4.5"}
            ]}
            """;
        var models = AiModelCatalog.ParseList(json);
        Assert.Equal("claude-sonnet-4-6", AiModelCatalog.PickAutomatic(AiProvider.Claude, models));
    }

    [Fact]
    public void OpenAi_and_Grok_skip_non_chat_models()
    {
        var openAi = AiModelCatalog.ParseList("""
            {"data":[
              {"id":"whisper-1","created":200},
              {"id":"gpt-4.1","created":100},
              {"id":"gpt-5.2","created":300},
              {"id":"dall-e-3","created":400}
            ]}
            """);
        Assert.Equal("gpt-5.2", AiModelCatalog.PickAutomatic(AiProvider.ChatGpt, openAi));

        var grok = AiModelCatalog.ParseList("""
            {"data":[
              {"id":"grok-imagine-image","created":500},
              {"id":"grok-4","created":100},
              {"id":"grok-4.2","created":200}
            ]}
            """);
        Assert.Equal("grok-4.2", AiModelCatalog.PickAutomatic(AiProvider.Grok, grok));
    }

    [Fact]
    public void Model_not_found_covers_retired_404_bodies()
    {
        Assert.True(AiModelCatalog.IsModelNotFound(404, "{\"type\":\"error\"}"));
        Assert.True(AiModelCatalog.IsModelNotFound(400, "model: claude-sonnet-4-5 was not found. It was retired on 2026-11-30."));
        Assert.False(AiModelCatalog.IsModelNotFound(401, "invalid api key"));
        Assert.True(AiModelCatalog.IsAutomatic(""));
        Assert.True(AiModelCatalog.IsAutomatic("auto"));
        Assert.False(AiModelCatalog.IsAutomatic("claude-sonnet-4-6"));
    }

    [Fact]
    public void Setup_ini_stores_model_choices_without_secrets()
    {
        var ini = new SetupIni { ClaudeModel = "claude-sonnet-4-6", GrokModel = "auto", ChatGptModel = "gpt-5.2" };
        var text = ini.ToIni();
        Assert.DoesNotContain("password", text, StringComparison.OrdinalIgnoreCase);
        var loaded = SetupIni.FromIni(text);
        Assert.Equal("claude-sonnet-4-6", loaded.ClaudeModel);
        Assert.Equal("auto", loaded.GrokModel);
        Assert.Equal("gpt-5.2", loaded.ChatGptModel);
        Assert.Equal("claude-sonnet-4-6", loaded.AiModel(AiProvider.Claude));
    }

    [Fact]
    public void Windows_smb1_cleanup_task_is_not_suspicious()
    {
        var smb = new ScheduledTaskInfo(
            @"\Microsoft\Windows\SMB\UninstallSMB1ServerTask",
            @"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -WindowStyle Hidden -File %SystemRoot%\System32\WindowsPowerShell\v1.0\Modules\SmbShare\DisableUnusedSmb1.ps1",
            "Microsoft Corporation",
            true);
        Assert.True(ScheduledTaskGuard.IsMicrosoftTask(smb.Name));
        Assert.Equal(ScheduledTaskSuspicion.None, ScheduledTaskGuard.Classify(smb));

        var bare = new ScheduledTaskInfo(
            @"\Microsoft\Windows\SMB\Scenario Server",
            @"powershell.exe -File C:\Windows\System32\WindowsPowerShell\v1.0\Modules\SmbShare\DisableUnusedSmb1.ps1",
            "Microsoft",
            true);
        Assert.Equal(ScheduledTaskSuspicion.None, ScheduledTaskGuard.Classify(bare));
    }

    [Fact]
    public void User_script_hosts_and_temp_tasks_are_still_flagged()
    {
        var temp = new ScheduledTaskInfo(@"\TempUpdater", @"C:\Users\A\AppData\Local\Temp\update.exe", "PC\\User", true);
        Assert.Equal(ScheduledTaskSuspicion.UserWritableTarget, ScheduledTaskGuard.Classify(temp));
        var encoded = new ScheduledTaskInfo(@"\Encoded", @"powershell.exe -enc SQBFAFgA", "PC\\User", true);
        Assert.Equal(ScheduledTaskSuspicion.EncodedOrDownload, ScheduledTaskGuard.Classify(encoded));
        var rogue = new ScheduledTaskInfo(@"\OddScript", @"powershell.exe -File C:\Users\A\Downloads\run.ps1", "PC\\User", true);
        Assert.Equal(ScheduledTaskSuspicion.UserWritableTarget, ScheduledTaskGuard.Classify(rogue));
    }

    [Fact]
    public void Tamper_registry_overrides_a_false_status_flag()
    {
        Assert.True(DefenderGuard.InterpretTamper(false, 4));
        Assert.True(DefenderGuard.InterpretTamper(false, 5));
        Assert.True(DefenderGuard.InterpretTamper(true, 0));
        Assert.False(DefenderGuard.InterpretTamper(false, 0));
        Assert.False(DefenderGuard.InterpretTamper(false, null));
        Assert.True(DefenderGuard.InterpretTamper(null, 4));
        Assert.Null(DefenderGuard.InterpretTamper(null, null));
        Assert.True(DefenderGuard.ParseBool("warning\r\nTrue\r\n"));
    }
}
