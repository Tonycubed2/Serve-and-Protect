using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ServeAndProtect.Core;

// In-app AI, modelled on ReSaver Plus (src/gui/Ai.cpp): presets for many engines, an editable base URL and model,
// "List models" from the engine itself, a multi-turn conversation, and a tool-calling loop where every tool call is
// answered before the next message. Nothing here opens a web browser.

public enum AiApiKind
{
    /// <summary>POST {base}/responses (OpenAI and xAI). Supports function tools and the server web search tool.</summary>
    Responses,
    /// <summary>POST {base}/chat/completions (Gemini, OpenRouter, Ollama, LM Studio, any OpenAI-compatible server).</summary>
    ChatCompletions,
    /// <summary>POST {base}/v1/messages (Anthropic Claude), with prompt caching.</summary>
    Anthropic,
}

public sealed record AiPreset(
    AiProvider Provider,
    string Name,
    AiApiKind Api,
    string BaseUrl,
    bool NeedsKey,
    bool ServerWebSearch,
    string KeyPage,
    string Note,
    bool OnThisPc = false);

public static class AiPresets
{
    public static IReadOnlyList<AiPreset> All { get; } =
    [
        new(AiProvider.Grok, "Grok (xAI)", AiApiKind.Responses, "https://api.x.ai/v1", true, true,
            "console.x.ai", "Key from console.x.ai. Paid per use. Web search is requested on every question."),
        new(AiProvider.ChatGpt, "ChatGPT (OpenAI)", AiApiKind.Responses, "https://api.openai.com/v1", true, true,
            "platform.openai.com/api-keys", "Key from platform.openai.com. Paid per use. Web search is requested on every question."),
        new(AiProvider.Claude, "Claude (Anthropic)", AiApiKind.Anthropic, "https://api.anthropic.com", true, true,
            "console.anthropic.com", "Key from console.anthropic.com. Paid per use. Web search is requested on every question."),
        new(AiProvider.Gemini, "Google Gemini", AiApiKind.ChatCompletions, "https://generativelanguage.googleapis.com/v1beta/openai", true, false,
            "aistudio.google.com", "Key from aistudio.google.com (has a free tier). Use List models to pick one."),
        new(AiProvider.OpenRouter, "OpenRouter", AiApiKind.ChatCompletions, "https://openrouter.ai/api/v1", true, false,
            "openrouter.ai/keys", "One key for many engines. Pick a model that supports tools."),
        new(AiProvider.Ollama, "Ollama (on this PC)", AiApiKind.ChatCompletions, "http://localhost:11434/v1", false, false,
            "", "Free, runs on your PC, nothing leaves it. Needs a model with tool support (for example qwen3 or llama3.1).", OnThisPc: true),
        new(AiProvider.LmStudio, "LM Studio (on this PC)", AiApiKind.ChatCompletions, "http://localhost:1234/v1", false, false,
            "", "Free, runs on your PC. Start its local server first and pick a model with tool support.", OnThisPc: true),
        new(AiProvider.Custom, "Other (OpenAI-compatible)", AiApiKind.ChatCompletions, "", false, false,
            "", "Any server that speaks the OpenAI chat completions API. Enter its base URL; a key is optional."),
    ];

    public static AiPreset For(AiProvider provider) => All.First(preset => preset.Provider == provider);
}

/// <summary>One engine as configured: preset kind, base URL, model and (optional) key.</summary>
public sealed record AiEngineSettings(
    AiProvider Provider,
    AiApiKind Api,
    string BaseUrl,
    string Model,
    string? Key,
    bool WebSearch,
    int MaxTokens = 4096,
    int TimeoutSeconds = 180)
{
    public string Name => AiProviderCatalog.DisplayName(Provider);
    public bool Configured => BaseUrl.Trim().Length > 0 && Model.Trim().Length > 0;
}

public enum AiRole
{
    User,
    Assistant,
    Tool,
    /// <summary>Shown in the chat only (errors, "stopped"); never sent.</summary>
    Note,
}

public sealed class AiToolCall
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    /// <summary>Arguments as JSON text.</summary>
    public string Args { get; set; } = "{}";
    /// <summary>Chat completions: the call's other fields (Gemini's thought signature), sent back as they came.</summary>
    public string? Extra { get; set; }
}

public sealed class AiMessage
{
    public AiRole Role { get; set; }
    public string Text { get; set; } = "";
    public List<AiToolCall> Calls { get; set; } = new();
    /// <summary>Assistant: the engine's own items, sent back verbatim (Responses output items, Anthropic content, extra_content).</summary>
    public string? Extra { get; set; }
    public string CallId { get; set; } = "";
    public string ToolName { get; set; } = "";
    /// <summary>Tool: a short line for the chat ("looked up C:\x.exe").</summary>
    public string Shown { get; set; } = "";
    public bool IsError { get; set; }
}

public sealed record AiTool(string Name, string Description, string Schema);

public sealed record AiToolResult(string Text, bool IsError = false, string? Shown = null, bool EndsTurn = false);

public sealed record AiHttpRequest(string Method, string Url, IReadOnlyList<KeyValuePair<string, string>> Headers, string? Body);

public sealed record AiHttpResponse(int Status, string Body, string? Error = null);

public sealed class AiProtocolException(string message) : Exception(message);

/// <summary>Request bodies, endpoints, headers and answer parsing for the three API kinds. No I/O.</summary>
public static class AiProtocol
{
    public const string AnthropicVersion = AiModelCatalog.AnthropicVersion;
    private static int _counter;

    public static string Trimmed(string url) => (url ?? "").Trim().TrimEnd('/', ' ');

    public static string ChatUrl(AiEngineSettings settings) => settings.Api switch
    {
        AiApiKind.Anthropic => AnthropicBase(settings.BaseUrl) + "/messages",
        AiApiKind.Responses => Trimmed(settings.BaseUrl) + "/responses",
        _ => Trimmed(settings.BaseUrl) + "/chat/completions",
    };

    public static string ModelsUrl(AiApiKind api, string baseUrl) =>
        api == AiApiKind.Anthropic ? AnthropicBase(baseUrl) + "/models?limit=1000" : Trimmed(baseUrl) + "/models";

    private static string AnthropicBase(string baseUrl)
    {
        var trimmed = Trimmed(baseUrl);
        return trimmed.EndsWith("/v1", StringComparison.OrdinalIgnoreCase) ? trimmed : trimmed + "/v1";
    }

    /// <summary>A pasted key can carry spaces, line breaks or invisible characters: printable ASCII only.</summary>
    public static string CleanKey(string? key) => new((key ?? "").Where(c => c > ' ' && c < (char)127).ToArray());

    public static List<KeyValuePair<string, string>> Headers(AiApiKind api, string baseUrl, string? key)
    {
        var headers = new List<KeyValuePair<string, string>>();
        var clean = CleanKey(key);
        if (api == AiApiKind.Anthropic)
        {
            headers.Add(new("anthropic-version", AnthropicVersion));
            if (clean.Length > 0)
                headers.Add(new("x-api-key", clean));
        }
        else if (clean.Length > 0)
        {
            headers.Add(new("Authorization", "Bearer " + clean));
        }

        if (baseUrl.Contains("openrouter.ai", StringComparison.OrdinalIgnoreCase))
        {
            headers.Add(new("HTTP-Referer", "https://github.com/Tonycubed2/Serve-and-Protect"));
            headers.Add(new("X-Title", "Serve and Protect"));
        }

        return headers;
    }

    public static bool IsSecretHeader(string name) =>
        name.Equals("Authorization", StringComparison.OrdinalIgnoreCase) || name.Equals("x-api-key", StringComparison.OrdinalIgnoreCase);

    public static string Body(AiEngineSettings settings, string system, IReadOnlyList<AiMessage> messages, IReadOnlyList<AiTool> tools) =>
        settings.Api switch
        {
            AiApiKind.Anthropic => AnthropicBody(settings, system, messages, tools),
            AiApiKind.Responses => ResponsesBody(settings, system, messages, tools),
            _ => ChatCompletionsBody(settings, system, messages, tools),
        };

    private static JsonNode ArgsObject(string? args)
    {
        try
        {
            if (JsonNode.Parse(string.IsNullOrWhiteSpace(args) ? "{}" : args) is JsonObject obj)
                return obj;
        }
        catch (JsonException)
        {
        }

        return new JsonObject();
    }

    private static JsonNode? Schema(string schema)
    {
        try
        {
            return JsonNode.Parse(schema);
        }
        catch (JsonException)
        {
            return new JsonObject { ["type"] = "object", ["properties"] = new JsonObject() };
        }
    }

    private static bool NoProperties(string schema) =>
        Schema(schema) is JsonObject obj && (obj["properties"] is not JsonObject props || props.Count == 0);

    public static string ChatCompletionsBody(AiEngineSettings settings, string system, IReadOnlyList<AiMessage> messages, IReadOnlyList<AiTool> tools)
    {
        var list = new JsonArray { new JsonObject { ["role"] = "system", ["content"] = system } };
        foreach (var message in messages)
        {
            switch (message.Role)
            {
                case AiRole.User:
                    list.Add(new JsonObject { ["role"] = "user", ["content"] = message.Text });
                    break;
                case AiRole.Assistant:
                    var assistant = new JsonObject
                    {
                        ["role"] = "assistant",
                        ["content"] = message.Text.Length == 0 && message.Calls.Count > 0 ? null : message.Text,
                    };
                    if (!string.IsNullOrEmpty(message.Extra) && TryParse(message.Extra) is JsonObject extraContent)
                        assistant["extra_content"] = extraContent;
                    if (message.Calls.Count > 0)
                    {
                        var calls = new JsonArray();
                        foreach (var call in message.Calls)
                        {
                            var node = (!string.IsNullOrEmpty(call.Extra) ? TryParse(call.Extra) as JsonObject : null) ?? new JsonObject();
                            node["id"] = call.Id;
                            node["type"] = "function";
                            node["function"] = new JsonObject { ["name"] = call.Name, ["arguments"] = string.IsNullOrWhiteSpace(call.Args) ? "{}" : call.Args };
                            calls.Add(node);
                        }

                        assistant["tool_calls"] = calls;
                    }

                    list.Add(assistant);
                    break;
                case AiRole.Tool:
                    list.Add(new JsonObject { ["role"] = "tool", ["tool_call_id"] = message.CallId, ["content"] = message.Text });
                    break;
            }
        }

        var body = new JsonObject { ["model"] = settings.Model, ["messages"] = list };
        if (tools.Count > 0)
        {
            var array = new JsonArray();
            foreach (var tool in tools)
            {
                var function = new JsonObject { ["name"] = tool.Name, ["description"] = tool.Description };
                // No "parameters" for a tool without any: Gemini refuses an object type with no properties.
                if (!NoProperties(tool.Schema))
                    function["parameters"] = Schema(tool.Schema);
                array.Add(new JsonObject { ["type"] = "function", ["function"] = function });
            }

            body["tools"] = array;
        }

        return body.ToJsonString();
    }

    public static string AnthropicBody(AiEngineSettings settings, string system, IReadOnlyList<AiMessage> messages, IReadOnlyList<AiTool> tools)
    {
        // Content blocks per role; the same role twice in a row is one message.
        var turns = new List<(string Role, JsonArray Blocks)>();
        void Add(string role, JsonNode block)
        {
            if (turns.Count == 0 || turns[^1].Role != role)
                turns.Add((role, new JsonArray()));
            turns[^1].Blocks.Add(block);
        }

        foreach (var message in messages)
        {
            switch (message.Role)
            {
                case AiRole.User:
                    Add("user", new JsonObject { ["type"] = "text", ["text"] = message.Text.Length == 0 ? "(empty)" : message.Text });
                    break;
                case AiRole.Assistant:
                    if (!string.IsNullOrEmpty(message.Extra) && TryParse(message.Extra) is JsonArray original && original.Count > 0)
                    {
                        // The engine's own content (text, tool_use, server web search blocks) goes back as it came.
                        foreach (var block in original)
                            Add("assistant", block!.DeepClone());
                        break;
                    }

                    if (message.Text.Length > 0)
                        Add("assistant", new JsonObject { ["type"] = "text", ["text"] = message.Text });
                    foreach (var call in message.Calls)
                        Add("assistant", new JsonObject { ["type"] = "tool_use", ["id"] = call.Id, ["name"] = call.Name, ["input"] = ArgsObject(call.Args) });
                    if (message.Text.Length == 0 && message.Calls.Count == 0)
                        Add("assistant", new JsonObject { ["type"] = "text", ["text"] = "(no answer)" });
                    break;
                case AiRole.Tool:
                    var result = new JsonObject
                    {
                        ["type"] = "tool_result",
                        ["tool_use_id"] = message.CallId,
                        ["content"] = message.Text.Length == 0 ? "(no output)" : message.Text,
                    };
                    if (message.IsError)
                        result["is_error"] = true;
                    Add("user", result);
                    break;
            }
        }

        var list = new JsonArray();
        foreach (var (role, blocks) in turns)
            list.Add(new JsonObject { ["role"] = role, ["content"] = blocks });
        var body = new JsonObject
        {
            ["model"] = settings.Model,
            ["max_tokens"] = settings.MaxTokens,
            // The system text and the tools are the same on every call: cache them.
            ["system"] = new JsonArray { new JsonObject { ["type"] = "text", ["text"] = system, ["cache_control"] = new JsonObject { ["type"] = "ephemeral" } } },
            ["messages"] = list,
        };
        var toolArray = new JsonArray();
        if (settings.WebSearch)
            toolArray.Add(new JsonObject { ["type"] = "web_search_20250305", ["name"] = "web_search", ["max_uses"] = 3 });
        for (var i = 0; i < tools.Count; i++)
        {
            var node = new JsonObject { ["name"] = tools[i].Name, ["description"] = tools[i].Description, ["input_schema"] = Schema(tools[i].Schema) };
            if (i == tools.Count - 1)
                node["cache_control"] = new JsonObject { ["type"] = "ephemeral" };
            toolArray.Add(node);
        }

        if (toolArray.Count > 0)
            body["tools"] = toolArray;
        return body.ToJsonString();
    }

    public static string ResponsesBody(AiEngineSettings settings, string system, IReadOnlyList<AiMessage> messages, IReadOnlyList<AiTool> tools)
    {
        var input = new JsonArray();
        foreach (var message in messages)
        {
            switch (message.Role)
            {
                case AiRole.User:
                    input.Add(new JsonObject { ["role"] = "user", ["content"] = message.Text });
                    break;
                case AiRole.Assistant:
                    if (!string.IsNullOrEmpty(message.Extra) && TryParse(message.Extra) is JsonArray items && items.Count > 0)
                    {
                        foreach (var item in items)
                            input.Add(item!.DeepClone());
                        break;
                    }

                    if (message.Text.Length > 0)
                        input.Add(new JsonObject { ["role"] = "assistant", ["content"] = message.Text });
                    foreach (var call in message.Calls)
                        input.Add(new JsonObject { ["type"] = "function_call", ["call_id"] = call.Id, ["name"] = call.Name, ["arguments"] = string.IsNullOrWhiteSpace(call.Args) ? "{}" : call.Args });
                    break;
                case AiRole.Tool:
                    input.Add(new JsonObject { ["type"] = "function_call_output", ["call_id"] = message.CallId, ["output"] = message.Text });
                    break;
            }
        }

        var body = new JsonObject { ["model"] = settings.Model, ["instructions"] = system, ["input"] = input };
        var toolArray = new JsonArray();
        if (settings.WebSearch)
            toolArray.Add(new JsonObject { ["type"] = "web_search" });
        foreach (var tool in tools)
            toolArray.Add(new JsonObject { ["type"] = "function", ["name"] = tool.Name, ["description"] = tool.Description, ["parameters"] = Schema(tool.Schema) });
        if (toolArray.Count > 0)
            body["tools"] = toolArray;
        return body.ToJsonString();
    }

    private static JsonNode? TryParse(string text)
    {
        try
        {
            return JsonNode.Parse(text);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string ArgsText(JsonNode? node) => node switch
    {
        null => "{}",
        JsonValue value when value.TryGetValue<string>(out var text) => string.IsNullOrWhiteSpace(text) ? "{}" : text,
        JsonObject obj => obj.ToJsonString(), // some local servers send an object, not text
        _ => "{}",
    };

    private static string Str(JsonNode? node, string name) =>
        node is JsonObject obj && obj[name] is JsonValue value && value.TryGetValue<string>(out var text) ? text : "";

    /// <summary>The engine's answer as one assistant message, plus its stop reason.</summary>
    public static (AiMessage Message, string StopReason) Parse(AiApiKind api, string body)
    {
        JsonNode? root;
        try
        {
            root = JsonNode.Parse(body);
        }
        catch (JsonException ex)
        {
            throw new AiProtocolException("Could not read the AI engine's answer: " + ex.Message);
        }

        var message = new AiMessage { Role = AiRole.Assistant };
        if (root is not JsonObject obj)
            throw new AiProtocolException("The AI engine's answer is not a JSON object.");

        if (api == AiApiKind.Anthropic)
        {
            if (obj["content"] is not JsonArray content)
                throw new AiProtocolException("The AI engine's answer has no content.");
            foreach (var block in content)
            {
                var type = Str(block, "type");
                if (type == "text")
                    message.Text += (message.Text.Length > 0 ? "\n" : "") + Str(block, "text");
                else if (type == "tool_use")
                    message.Calls.Add(new AiToolCall { Id = Str(block, "id"), Name = Str(block, "name"), Args = ArgsText(block!["input"]) });
            }

            message.Extra = content.ToJsonString();
            return (message, Str(obj, "stop_reason"));
        }

        if (api == AiApiKind.Responses)
        {
            if (obj["output"] is not JsonArray output)
            {
                var error = obj["error"] is JsonObject err ? Str(err, "message") : "";
                throw new AiProtocolException("The AI engine's answer has no output." + (error.Length > 0 ? " " + error : ""));
            }

            foreach (var item in output)
            {
                var type = Str(item, "type");
                if (type == "message" && item!["content"] is JsonArray parts)
                {
                    foreach (var part in parts)
                    {
                        var partType = Str(part, "type");
                        if (partType is "output_text" or "text")
                            message.Text += (message.Text.Length > 0 ? "\n" : "") + Str(part, "text");
                    }
                }
                else if (type == "function_call")
                {
                    var id = Str(item, "call_id");
                    message.Calls.Add(new AiToolCall { Id = id.Length > 0 ? id : "call_" + Interlocked.Increment(ref _counter), Name = Str(item, "name"), Args = ArgsText(item!["arguments"]) });
                }
            }

            if (message.Text.Length == 0 && Str(obj, "output_text") is { Length: > 0 } outputText)
                message.Text = outputText;
            message.Extra = output.ToJsonString();
            var status = Str(obj, "status");
            return (message, status == "incomplete" ? "length" : status);
        }

        if (obj["choices"] is not JsonArray choices || choices.Count == 0)
        {
            var error = obj["error"] switch
            {
                JsonObject err => Str(err, "message"),
                JsonValue value when value.TryGetValue<string>(out var text) => text,
                _ => "",
            };
            throw new AiProtocolException("The AI engine's answer has no choices." + (error.Length > 0 ? " " + error : ""));
        }

        var choice = choices[0];
        if (choice?["message"] is not JsonObject reply)
            throw new AiProtocolException("The AI engine's answer has no message.");
        message.Text = Str(reply, "content");
        if (reply["extra_content"] is JsonObject extra)
            message.Extra = extra.ToJsonString();
        if (reply["tool_calls"] is JsonArray toolCalls)
        {
            foreach (var call in toolCalls)
            {
                if (call is not JsonObject callObject)
                    continue;
                var rest = (JsonObject)callObject.DeepClone();
                foreach (var standard in new[] { "id", "type", "function", "index" })
                    rest.Remove(standard);
                var id = Str(callObject, "id");
                message.Calls.Add(new AiToolCall
                {
                    Id = id.Length > 0 ? id : "call_" + Interlocked.Increment(ref _counter),
                    Name = Str(callObject["function"], "name"),
                    Args = ArgsText(callObject["function"]?["arguments"]),
                    Extra = rest.Count > 0 ? rest.ToJsonString() : null,
                });
            }
        }

        return (message, Str(choice, "finish_reason"));
    }

    public static string ErrorText(AiHttpResponse response)
    {
        if (response.Status == 0)
            return string.IsNullOrEmpty(response.Error) ? "No answer from the AI engine." : response.Error;
        var message = "";
        try
        {
            if (JsonNode.Parse(response.Body) is JsonObject obj)
            {
                message = obj["error"] switch
                {
                    JsonObject err => Str(err, "message"),
                    JsonValue value when value.TryGetValue<string>(out var text) => text,
                    _ => "",
                };
                if (message.Length == 0)
                    message = Str(obj, "message");
            }
        }
        catch (JsonException)
        {
        }

        if (message.Length == 0)
            message = response.Body.Length > 400 ? response.Body[..400] : response.Body;
        var hint = response.Status switch
        {
            401 or 403 => " (the API key is wrong or missing)",
            404 => " (wrong address or model name)",
            429 => " (too many requests or no credit left)",
            _ => "",
        };
        return SecretRedactor.Redact("The AI engine answered HTTP " + response.Status + hint + ": " + message);
    }

    public static bool IsBusy(int status) => status is 429 or 502 or 503 or 529;
}

/// <summary>
/// A conversation with one AI engine, including the tool loop. Each send adds the user's message, then calls the
/// engine until it answers without asking for tools (at most <see cref="MaxSteps"/> calls). Every tool call is
/// answered before the next request. Requests and tool calls are logged without the key.
/// </summary>
public sealed class AiChatSession
{
    private readonly object _sync = new();
    private readonly List<AiMessage> _messages = new();
    private readonly Func<AiHttpRequest, CancellationToken, Task<AiHttpResponse>> _send;
    private readonly Action<string> _log;

    public AiChatSession(AiEngineSettings settings, Func<AiHttpRequest, CancellationToken, Task<AiHttpResponse>> send, Action<string>? log = null)
    {
        Settings = settings;
        _send = send;
        _log = log ?? (_ => { });
    }

    public AiEngineSettings Settings { get; set; }
    public List<AiTool> Tools { get; } = new();
    public Func<AiToolCall, CancellationToken, Task<AiToolResult>>? Executor { get; set; }
    public int MaxSteps { get; set; } = 40;
    public Func<TimeSpan, CancellationToken, Task> Delay { get; set; } = (span, token) => Task.Delay(span, token);
    public string Status { get; private set; } = "";
    public event Action? Changed;

    public IReadOnlyList<AiMessage> Snapshot()
    {
        lock (_sync)
            return _messages.ToList();
    }

    public void Clear()
    {
        lock (_sync)
            _messages.Clear();
        Changed?.Invoke();
    }

    /// <summary>Sends one user message and runs the tool loop. Returns null when done, or the error text.</summary>
    public async Task<string?> SendAsync(string userText, string system, CancellationToken cancellationToken)
    {
        lock (_sync)
            _messages.Add(new AiMessage { Role = AiRole.User, Text = userText });
        Changed?.Invoke();
        string? error = null;
        try
        {
            var steps = 0;
            while (!cancellationToken.IsCancellationRequested)
            {
                if (++steps > MaxSteps)
                {
                    Note("Stopped after " + MaxSteps + " steps without a final answer. Say \"go on\" to let it continue.", true);
                    break;
                }

                var (more, stepError) = await StepAsync(system, cancellationToken).ConfigureAwait(false);
                if (stepError is not null)
                {
                    error = stepError;
                    break;
                }

                if (!more)
                    break;
            }
        }
        catch (OperationCanceledException)
        {
            Note("Stopped.", false);
        }
        catch (Exception ex)
        {
            error = SecretRedactor.Redact(ex.Message);
        }

        if (error is not null)
            Note(error, true);
        AnswerMissingCalls();
        Status = "";
        Changed?.Invoke();
        return error;
    }

    private async Task<(bool More, string? Error)> StepAsync(string system, CancellationToken cancellationToken)
    {
        string body;
        lock (_sync)
            body = AiProtocol.Body(Settings, system, _messages, Tools);
        SetStatus("Thinking…");
        var url = AiProtocol.ChatUrl(Settings);
        var request = new AiHttpRequest("POST", url, AiProtocol.Headers(Settings.Api, Settings.BaseUrl, Settings.Key), body);
        AiHttpResponse response;
        for (var attempt = 0; ; attempt++)
        {
            response = await SendLoggedAsync(request, cancellationToken).ConfigureAwait(false);
            if (!AiProtocol.IsBusy(response.Status) || attempt >= 3)
                break;
            SetStatus("The AI engine is busy, trying again…");
            await Delay(TimeSpan.FromSeconds(3 * (attempt + 1)), cancellationToken).ConfigureAwait(false);
        }

        if (response.Status != 200)
            return (false, AiProtocol.ErrorText(response) + " (asked " + url + ")");
        AiMessage answer;
        string stop;
        try
        {
            (answer, stop) = AiProtocol.Parse(Settings.Api, response.Body);
        }
        catch (AiProtocolException ex)
        {
            return (false, ex.Message);
        }

        answer.Text = SecretRedactor.Redact(answer.Text);
        lock (_sync)
            _messages.Add(answer);
        Changed?.Invoke();
        if (answer.Calls.Count == 0)
        {
            if (stop == "pause_turn")
                return (true, null); // Anthropic paused a long server-side search; continue it.
            if (stop is "length" or "max_tokens")
                Note("The answer was cut off (too long). Say \"go on\" to get the rest.", false);
            return (false, null);
        }

        var ends = false;
        foreach (var call in answer.Calls)
        {
            cancellationToken.ThrowIfCancellationRequested();
            SetStatus("Running " + call.Name + "…");
            var tool = new AiMessage { Role = AiRole.Tool, CallId = call.Id, ToolName = call.Name };
            try
            {
                _log("tool " + call.Name + " " + Cap(SecretRedactor.Redact(call.Args), 1000));
                var result = Executor is null
                    ? new AiToolResult("No tools are available.", true)
                    : await Executor(call, cancellationToken).ConfigureAwait(false);
                tool.Text = SecretRedactor.Redact(result.Text);
                tool.IsError = result.IsError;
                tool.Shown = result.Shown ?? call.Name;
                ends |= result.EndsTurn;
                _log("  -> " + (result.IsError ? "FAILED " : "") + tool.Text.Length + " chars: " + Cap(tool.Text, 400));
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                tool.Text = "error: " + SecretRedactor.Redact(ex.Message);
                tool.IsError = true;
            }

            lock (_sync)
                _messages.Add(tool);
            Changed?.Invoke();
        }

        return (!ends, null);
    }

    private async Task<AiHttpResponse> SendLoggedAsync(AiHttpRequest request, CancellationToken cancellationToken)
    {
        var names = string.Join(", ", request.Headers.Select(header =>
            AiProtocol.IsSecretHeader(header.Key) ? header.Key + "(" + header.Value.Length + " chars)" : header.Key + ": " + header.Value));
        _log(request.Method + " " + request.Url + "  headers: " + names + "  body: " + (request.Body?.Length ?? 0) + " chars");
        var watch = Stopwatch.StartNew();
        AiHttpResponse response;
        try
        {
            response = await _send(request, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            response = new AiHttpResponse(0, "", SecretRedactor.Redact(ex.Message));
        }

        var safe = SecretRedactor.Redact(response.Body ?? "");
        _log("  -> HTTP " + response.Status + " in " + watch.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture) + " ms"
            + (string.IsNullOrEmpty(response.Error) ? "" : "  error: " + response.Error)
            + "  answer (" + safe.Length + " chars): " + Cap(safe, response.Status == 200 ? 600 : 3000));
        return response;
    }

    private void AnswerMissingCalls()
    {
        lock (_sync)
        {
            for (var i = 0; i < _messages.Count; i++)
            {
                if (_messages[i].Role != AiRole.Assistant)
                    continue;
                foreach (var call in _messages[i].Calls)
                {
                    var answered = false;
                    for (var k = i + 1; k < _messages.Count && !answered; k++)
                        answered = _messages[k].Role == AiRole.Tool && _messages[k].CallId == call.Id;
                    if (!answered)
                        _messages.Add(new AiMessage { Role = AiRole.Tool, CallId = call.Id, ToolName = call.Name, Text = "not run: stopped", IsError = true });
                }
            }
        }
    }

    private void Note(string text, bool error)
    {
        lock (_sync)
            _messages.Add(new AiMessage { Role = AiRole.Note, Text = text, IsError = error });
        Changed?.Invoke();
    }

    private void SetStatus(string status)
    {
        Status = status;
        Changed?.Invoke();
    }

    private static string Cap(string text, int max) => text.Length <= max ? text : text[..max];
}
