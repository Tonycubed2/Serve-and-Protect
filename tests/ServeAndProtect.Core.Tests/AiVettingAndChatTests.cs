using System.Text.Json;
using System.Text.Json.Nodes;
using ServeAndProtect.Core;
using Xunit;

namespace ServeAndProtect.Core.Tests;

public class AiVettingAndChatTests
{
    // ---------- verdict parsing ----------

    [Theory]
    [InlineData("{\"verdict\":\"allow_always\",\"confidence\":0.93,\"reason\":\"Signed by Valve\"}", AiVerdictKind.AllowAlways, 0.93)]
    [InlineData("Sure!\n```json\n{\"verdict\":\"block\",\"confidence\":\"85%\",\"reason\":\"Unknown dropper\"}\n```", AiVerdictKind.Block, 0.85)]
    [InlineData("{\"verdict\":\"Allow\",\"confidence\":90,\"reason\":\"ok\"}", AiVerdictKind.AllowAlways, 0.90)]
    [InlineData("{\"action\":\"block\",\"confidence\":0.7,\"reason\":\"tool call args\"}", AiVerdictKind.Block, 0.7)]
    public void Verdicts_are_read_from_json_fences_and_tool_arguments(string answer, AiVerdictKind kind, double confidence)
    {
        var verdict = AutoVetPolicy.ParseVerdict(answer);
        Assert.NotNull(verdict);
        Assert.Equal(kind, verdict!.Verdict);
        Assert.Equal(confidence, verdict.Confidence, 3);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("I think it is probably fine.")]
    [InlineData("{\"verdict\":\"maybe\",\"confidence\":0.9,\"reason\":\"x\"}")]
    [InlineData("{\"verdict\":\"block\",\"reason\":\"no confidence\"}")]
    [InlineData("{\"verdict\":\"block\",\"confidence\":1.7e3,\"reason\":\"out of range\"}")]
    [InlineData("{\"verdict\":\"block\",\"confidence\":-0.2,\"reason\":\"negative\"}")]
    [InlineData("{\"verdict\":\"allow_always\",\"confidence\":\"high\",\"reason\":\"words\"}")]
    public void Unusable_answers_give_no_verdict(string? answer)
    {
        Assert.Null(AutoVetPolicy.ParseVerdict(answer));
    }

    [Fact]
    public void Verdict_reason_is_redacted_and_capped()
    {
        var verdict = AutoVetPolicy.ParseVerdict("{\"verdict\":\"block\",\"confidence\":0.9,\"reason\":\"password=hunter2 " + new string('x', 600) + "\"}");
        Assert.NotNull(verdict);
        Assert.DoesNotContain("hunter2", verdict!.Reason, StringComparison.Ordinal);
        Assert.True(verdict.Reason.Length <= 301);
    }

    // ---------- fail-safe fallbacks ----------

    [Fact]
    public void No_or_bad_or_unsure_answers_fall_back_to_asking_the_user()
    {
        Assert.Equal(AutoVetOutcome.AskUser, AutoVetPolicy.Decide(VetCategory.ProgramFile, null, 0.8, true));
        Assert.Equal(AutoVetOutcome.AskUser, AutoVetPolicy.Decide(VetCategory.ProgramFile, new AiVerdict(AiVerdictKind.AllowAlways, 0.79, "r"), 0.8, true));
        Assert.Equal(AutoVetOutcome.AskUser, AutoVetPolicy.Decide(VetCategory.ProgramFile, new AiVerdict(AiVerdictKind.Block, 0.5, "r"), 0.8, true));
        Assert.Equal(AutoVetOutcome.AskUser, AutoVetPolicy.Decide(VetCategory.ProgramFile, new AiVerdict(AiVerdictKind.AllowAlways, double.NaN, "r"), 0.8, true));
        Assert.Equal(AutoVetOutcome.AskUser, AutoVetPolicy.Decide(VetCategory.ProgramFile, AutoVetPolicy.ParseVerdict("garbage"), 0.8, true));
    }

    [Fact]
    public void Confident_answers_are_applied()
    {
        Assert.Equal(AutoVetOutcome.Trust, AutoVetPolicy.Decide(VetCategory.ProgramFile, new AiVerdict(AiVerdictKind.AllowAlways, 0.95, "r"), 0.8, true));
        Assert.Equal(AutoVetOutcome.Block, AutoVetPolicy.Decide(VetCategory.ScheduledTask, new AiVerdict(AiVerdictKind.Block, 0.9, "r"), 0.8, false));
        Assert.Equal(AutoVetOutcome.Trust, AutoVetPolicy.Decide(VetCategory.SystemGuard, new AiVerdict(AiVerdictKind.AllowAlways, 0.8, "r"), 0.8, true));
    }

    [Fact]
    public void An_allow_that_cannot_be_remembered_still_asks_the_user()
    {
        Assert.Equal(AutoVetOutcome.AskUser, AutoVetPolicy.Decide(VetCategory.StartupEntry, new AiVerdict(AiVerdictKind.AllowAlways, 0.99, "r"), 0.8, canRememberTrust: false));
    }

    // ---------- never auto-allow ----------

    [Theory]
    [InlineData(VetCategory.Ransomware)]
    [InlineData(VetCategory.SystemRestoreDeletion)]
    [InlineData(VetCategory.DefenderDetection)]
    public void Ransomware_restore_deletion_and_defender_detections_are_never_vetted(VetCategory category)
    {
        Assert.False(AutoVetPolicy.MayVet(category));
        Assert.False(AutoVetPolicy.MayAutoAllow(category));
        Assert.Equal(AutoVetOutcome.AskUser, AutoVetPolicy.Decide(category, new AiVerdict(AiVerdictKind.AllowAlways, 1.0, "r"), 0.0, true));
        Assert.Equal(AutoVetOutcome.AskUser, AutoVetPolicy.Decide(category, new AiVerdict(AiVerdictKind.Block, 1.0, "r"), 0.0, true));
    }

    [Fact]
    public void A_fake_microsoft_sign_in_can_be_blocked_but_never_allowed_by_the_ai()
    {
        Assert.True(AutoVetPolicy.MayVet(VetCategory.FakeSignIn));
        Assert.False(AutoVetPolicy.MayAutoAllow(VetCategory.FakeSignIn));
        Assert.Equal(AutoVetOutcome.AskUser, AutoVetPolicy.Decide(VetCategory.FakeSignIn, new AiVerdict(AiVerdictKind.AllowAlways, 1.0, "r"), 0.5, true));
        Assert.Equal(AutoVetOutcome.Block, AutoVetPolicy.Decide(VetCategory.FakeSignIn, new AiVerdict(AiVerdictKind.Block, 1.0, "r"), 0.5, true));
    }

    [Fact]
    public void Vet_prompt_sends_only_redacted_facts()
    {
        var prompt = AutoVetPolicy.Prompt(new VetFacts(VetCategory.ProgramFile, "Program files", "Wrote C:\\x.dll\npassword=hunter2\nAuthorization: Bearer abc.def.ghi",
            @"C:\Temp\x.exe", "Example Ltd", true, new string('a', 64), "https://example.invalid/x.exe"));
        Assert.Contains("Example Ltd", prompt, StringComparison.Ordinal);
        Assert.Contains("submit_verdict", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("hunter2", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("abc.def.ghi", prompt, StringComparison.Ordinal);
        Assert.Equal(AutoVetPolicy.VerdictToolName, AutoVetPolicy.VerdictTool.Name);
        using var schema = JsonDocument.Parse(AutoVetPolicy.VerdictTool.Schema);
        Assert.Equal(3, schema.RootElement.GetProperty("required").GetArrayLength());
    }

    [Fact]
    public void Auto_vet_is_off_by_default_and_ai_blocks_email()
    {
        Assert.False(new SetupIni().AiAutoVet);
        Assert.False(AutoVetPolicy.FromIni(new SetupIni()).Enabled);
        Assert.True(AlertEmailPolicy.ShouldSend(true, false, true));
        Assert.False(AlertEmailPolicy.ShouldSend(true, false, false));
    }

    [Fact]
    public void Provider_pick_prefers_the_chosen_ready_engine()
    {
        var settings = new AutoVetSettings(true, "Claude", 0.8);
        Assert.Equal(AiProvider.Claude, AutoVetPolicy.PickProvider(settings, ["Grok"], provider => true));
        Assert.Equal(AiProvider.Grok, AutoVetPolicy.PickProvider(settings, ["Grok"], provider => provider == AiProvider.Grok));
        Assert.Null(AutoVetPolicy.PickProvider(settings, ["Grok"], _ => false));
    }

    // ---------- in-app chat protocol (ReSaver style) ----------

    [Fact]
    public void Presets_cover_cloud_and_local_engines_without_a_browser()
    {
        Assert.Contains(AiPresets.All, preset => preset.Provider == AiProvider.Gemini && preset.BaseUrl == "https://generativelanguage.googleapis.com/v1beta/openai");
        Assert.Contains(AiPresets.All, preset => preset.Provider == AiProvider.OpenRouter && preset.Api == AiApiKind.ChatCompletions);
        Assert.Contains(AiPresets.All, preset => preset.Provider == AiProvider.Ollama && !preset.NeedsKey && preset.OnThisPc);
        Assert.Contains(AiPresets.All, preset => preset.Provider == AiProvider.LmStudio && !preset.NeedsKey);
        Assert.Equal(AiApiKind.Anthropic, AiPresets.For(AiProvider.Claude).Api);
        Assert.Equal(AiProviderCatalog.All.Count, AiPresets.All.Count);
        foreach (var file in Directory.GetFiles(Path.Combine(Repo.Root(), "src"), "Ai*.cs", SearchOption.AllDirectories))
        {
            var text = File.ReadAllText(file);
            Assert.DoesNotContain("UseShellExecute", text, StringComparison.Ordinal);
            Assert.DoesNotContain("grok.com/?q=", text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Endpoints_follow_each_api_kind()
    {
        var claude = new AiEngineSettings(AiProvider.Claude, AiApiKind.Anthropic, "https://api.anthropic.com/", "m", "k", true);
        Assert.Equal("https://api.anthropic.com/v1/messages", AiProtocol.ChatUrl(claude));
        Assert.Equal("https://api.anthropic.com/v1/models?limit=1000", AiProtocol.ModelsUrl(AiApiKind.Anthropic, "https://api.anthropic.com/v1"));
        var gemini = new AiEngineSettings(AiProvider.Gemini, AiApiKind.ChatCompletions, "https://generativelanguage.googleapis.com/v1beta/openai", "m", "k", false);
        Assert.Equal("https://generativelanguage.googleapis.com/v1beta/openai/chat/completions", AiProtocol.ChatUrl(gemini));
        Assert.Equal("http://localhost:11434/v1/models", AiProtocol.ModelsUrl(AiApiKind.ChatCompletions, "http://localhost:11434/v1/"));
        var grok = new AiEngineSettings(AiProvider.Grok, AiApiKind.Responses, "https://api.x.ai/v1", "m", "k", true);
        Assert.Equal("https://api.x.ai/v1/responses", AiProtocol.ChatUrl(grok));
        Assert.Equal("abc", AiProtocol.CleanKey(" a\u200bb c\n"));
        Assert.Contains(AiProtocol.Headers(AiApiKind.ChatCompletions, "https://openrouter.ai/api/v1", "k"), header => header.Key == "X-Title");
    }

    private static readonly AiTool FileTool = new("get_file_details", "facts", """{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}""");
    private static readonly AiTool NoArgs = new("list_recent_events", "events", """{"type":"object","properties":{}}""");

    private static List<AiMessage> ToolConversation() =>
    [
        new() { Role = AiRole.User, Text = "Is C:\\x.exe safe?" },
        new() { Role = AiRole.Assistant, Text = "", Calls = [new AiToolCall { Id = "c1", Name = "get_file_details", Args = "{\"path\":\"C:\\\\x.exe\"}" }] },
        new() { Role = AiRole.Tool, CallId = "c1", ToolName = "get_file_details", Text = "Signature: valid" },
        new() { Role = AiRole.Note, Text = "never sent" },
    ];

    [Fact]
    public void Chat_completions_body_carries_history_tools_and_tool_results()
    {
        var settings = new AiEngineSettings(AiProvider.Ollama, AiApiKind.ChatCompletions, "http://localhost:11434/v1", "qwen3", null, false);
        var body = JsonNode.Parse(AiProtocol.Body(settings, "sys", ToolConversation(), [FileTool, NoArgs]))!;
        var messages = body["messages"]!.AsArray();
        Assert.Equal("system", (string)messages[0]!["role"]!);
        Assert.Equal(4, messages.Count);
        Assert.Equal("c1", (string)messages[2]!["tool_calls"]![0]!["id"]!);
        Assert.Null(messages[2]!["content"]);
        Assert.Equal("tool", (string)messages[3]!["role"]!);
        Assert.Equal("c1", (string)messages[3]!["tool_call_id"]!);
        var tools = body["tools"]!.AsArray();
        Assert.NotNull(tools[0]!["function"]!["parameters"]);
        Assert.Null(tools[1]!["function"]!["parameters"]); // Gemini refuses empty object schemas
        Assert.DoesNotContain("never sent", body.ToJsonString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Anthropic_body_caches_system_and_tools_and_pairs_tool_results()
    {
        var settings = new AiEngineSettings(AiProvider.Claude, AiApiKind.Anthropic, "https://api.anthropic.com", "claude-x", "k", true);
        var body = JsonNode.Parse(AiProtocol.Body(settings, "sys", ToolConversation(), [FileTool, NoArgs]))!;
        Assert.Equal("ephemeral", (string)body["system"]![0]!["cache_control"]!["type"]!);
        var tools = body["tools"]!.AsArray();
        Assert.Equal("web_search", (string)tools[0]!["name"]!);
        Assert.Equal("ephemeral", (string)tools[^1]!["cache_control"]!["type"]!);
        var messages = body["messages"]!.AsArray();
        Assert.Equal(3, messages.Count);
        Assert.Equal("tool_use", (string)messages[1]!["content"]![0]!["type"]!);
        Assert.Equal("tool_result", (string)messages[2]!["content"]![0]!["type"]!);
        Assert.Equal("c1", (string)messages[2]!["content"]![0]!["tool_use_id"]!);
    }

    [Fact]
    public void Responses_body_uses_function_call_items_and_web_search()
    {
        var settings = new AiEngineSettings(AiProvider.ChatGpt, AiApiKind.Responses, "https://api.openai.com/v1", "gpt-x", "k", true);
        var body = JsonNode.Parse(AiProtocol.Body(settings, "sys", ToolConversation(), [FileTool]))!;
        Assert.Equal("sys", (string)body["instructions"]!);
        var input = body["input"]!.AsArray();
        Assert.Equal("function_call", (string)input[1]!["type"]!);
        Assert.Equal("function_call_output", (string)input[2]!["type"]!);
        Assert.Equal("c1", (string)input[2]!["call_id"]!);
        Assert.Contains(body["tools"]!.AsArray(), tool => (string)tool!["type"]! == "web_search");
    }

    [Fact]
    public void Answers_with_tool_calls_parse_for_every_api_kind()
    {
        var (openAi, stop) = AiProtocol.Parse(AiApiKind.ChatCompletions,
            """{"choices":[{"finish_reason":"tool_calls","message":{"content":null,"tool_calls":[{"id":"t1","type":"function","extra_content":{"google":{"thought_signature":"sig"}},"function":{"name":"get_file_details","arguments":"{\"path\":\"C:\\\\a.exe\"}"}}]}}]}""");
        Assert.Equal("tool_calls", stop);
        Assert.Equal("get_file_details", openAi.Calls[0].Name);
        Assert.Contains("thought_signature", openAi.Calls[0].Extra, StringComparison.Ordinal);

        var (claude, claudeStop) = AiProtocol.Parse(AiApiKind.Anthropic,
            """{"stop_reason":"tool_use","content":[{"type":"text","text":"Checking."},{"type":"tool_use","id":"tu1","name":"submit_verdict","input":{"action":"block","confidence":0.9,"reason":"x"}}]}""");
        Assert.Equal("tool_use", claudeStop);
        Assert.Equal("Checking.", claude.Text);
        Assert.NotNull(AutoVetPolicy.VerdictFromToolArgs(claude.Calls[0].Args));

        var (responses, _) = AiProtocol.Parse(AiApiKind.Responses,
            """{"status":"completed","output":[{"type":"web_search_call","id":"ws1"},{"type":"function_call","call_id":"fc1","name":"list_recent_events","arguments":"{}"},{"type":"message","content":[{"type":"output_text","text":"Done"}]}]}""");
        Assert.Equal("fc1", responses.Calls[0].Id);
        Assert.Equal("Done", responses.Text);
        Assert.Throws<AiProtocolException>(() => AiProtocol.Parse(AiApiKind.ChatCompletions, "{\"error\":{\"message\":\"bad\"}}"));
        Assert.Throws<AiProtocolException>(() => AiProtocol.Parse(AiApiKind.Anthropic, "not json"));
    }

    [Fact]
    public void Model_lists_come_from_the_engine_including_gemini_names()
    {
        var models = AiModelCatalog.ParseList("""{"data":[{"id":"models/gemini-2.5-flash"},{"id":"qwen3:8b"}]}""");
        Assert.Contains(models, model => model.Id == "gemini-2.5-flash");
        var ollama = AiModelCatalog.ParseList("""{"models":[{"name":"llama3.1:8b"}]}""");
        Assert.Equal("llama3.1:8b", ollama.Single().Id);
        Assert.Equal("llama3.1:8b", AiModelCatalog.PickAutomatic(AiProvider.Ollama, ollama));
    }

    [Fact]
    public async Task Session_runs_tools_until_the_final_answer_and_keeps_history()
    {
        var replies = new Queue<string>(
        [
            """{"choices":[{"finish_reason":"tool_calls","message":{"content":"","tool_calls":[{"id":"a","type":"function","function":{"name":"get_file_details","arguments":"{\"path\":\"C:\\\\x.exe\"}"}}]}}]}""",
            """{"choices":[{"finish_reason":"stop","message":{"content":"It is signed by Example. Safe."}}]}""",
            """{"choices":[{"finish_reason":"stop","message":{"content":"Second answer"}}]}""",
        ]);
        var bodies = new List<string>();
        var logged = new List<string>();
        var settings = new AiEngineSettings(AiProvider.Custom, AiApiKind.ChatCompletions, "http://localhost:1/v1", "m", "sk-proj-SECRETSECRETSECRETSECRET", false);
        var session = new AiChatSession(settings, (request, _) =>
        {
            bodies.Add(request.Body!);
            return Task.FromResult(new AiHttpResponse(200, replies.Dequeue()));
        }, logged.Add);
        session.Tools.Add(FileTool);
        var ran = 0;
        session.Executor = (call, _) =>
        {
            ran++;
            return Task.FromResult(new AiToolResult("Signature: valid, publisher Example", Shown: "looked up"));
        };
        Assert.Null(await session.SendAsync("Is it safe?", "sys", CancellationToken.None));
        Assert.Equal(1, ran);
        Assert.Equal(2, bodies.Count);
        Assert.Contains("tool_call_id", bodies[1], StringComparison.Ordinal);
        Assert.Equal("It is signed by Example. Safe.", session.Snapshot().Last().Text);

        Assert.Null(await session.SendAsync("And now?", "sys", CancellationToken.None));
        Assert.Contains("Is it safe?", bodies[2], StringComparison.Ordinal); // multi-turn history
        Assert.Contains("And now?", bodies[2], StringComparison.Ordinal);
        Assert.DoesNotContain(logged, line => line.Contains("SECRETSECRET", StringComparison.Ordinal));
        Assert.Contains(logged, line => line.StartsWith("tool get_file_details", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Session_retries_busy_engines_and_reports_errors_without_throwing()
    {
        var statuses = new Queue<AiHttpResponse>([new(429, "{}"), new(503, "{}"), new(401, "{\"error\":{\"message\":\"invalid key\"}}")]);
        var session = new AiChatSession(new AiEngineSettings(AiProvider.Gemini, AiApiKind.ChatCompletions, "http://x/v1", "m", "k", false),
            (_, _) => Task.FromResult(statuses.Dequeue()))
        {
            Delay = (_, _) => Task.CompletedTask,
        };
        var error = await session.SendAsync("hi", "sys", CancellationToken.None);
        Assert.NotNull(error);
        Assert.Contains("401", error, StringComparison.Ordinal);
        Assert.Contains("API key", error, StringComparison.Ordinal);
        Assert.Equal(AiRole.Note, session.Snapshot().Last().Role);
    }

    [Fact]
    public async Task Verdict_tool_ends_the_loop_and_unanswered_calls_get_answers()
    {
        var session = new AiChatSession(new AiEngineSettings(AiProvider.Claude, AiApiKind.Anthropic, "https://api.anthropic.com", "m", "k", true),
            (_, _) => Task.FromResult(new AiHttpResponse(200,
                """{"stop_reason":"tool_use","content":[{"type":"tool_use","id":"v1","name":"submit_verdict","input":{"action":"allow_always","confidence":0.95,"reason":"Valve"}},{"type":"tool_use","id":"v2","name":"list_recent_events","input":{}}]}""")));
        session.Tools.Add(AutoVetPolicy.VerdictTool);
        AiVerdict? verdict = null;
        session.Executor = (call, _) =>
        {
            if (call.Name == AutoVetPolicy.VerdictToolName)
            {
                verdict = AutoVetPolicy.VerdictFromToolArgs(call.Args);
                return Task.FromResult(new AiToolResult("ok", EndsTurn: true));
            }

            return Task.FromResult(new AiToolResult("none"));
        };
        Assert.Null(await session.SendAsync("vet", AutoVetPolicy.VetSystemPrompt, CancellationToken.None));
        Assert.Equal(AiVerdictKind.AllowAlways, verdict!.Verdict);
        var messages = session.Snapshot();
        Assert.Equal(2, messages.Count(message => message.Role == AiRole.Tool));
        Assert.Equal(1, messages.Count(message => message.Role == AiRole.Assistant)); // ended without another request
    }

    [Fact]
    public async Task Session_stops_after_the_step_limit()
    {
        var session = new AiChatSession(new AiEngineSettings(AiProvider.Custom, AiApiKind.ChatCompletions, "http://x/v1", "m", null, false),
            (_, _) => Task.FromResult(new AiHttpResponse(200,
                """{"choices":[{"message":{"content":"","tool_calls":[{"id":"l","type":"function","function":{"name":"list_recent_events","arguments":"{}"}}]}}]}""")))
        {
            MaxSteps = 3,
            Executor = (_, _) => Task.FromResult(new AiToolResult("none")),
        };
        Assert.Null(await session.SendAsync("loop", "sys", CancellationToken.None));
        Assert.Contains("Stopped after 3 steps", session.Snapshot().Last().Text, StringComparison.Ordinal);
    }
}
