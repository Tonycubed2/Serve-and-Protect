using System.Text.Json;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// AI auto-vet ([ai] auto_vet=true). Before a person is asked about a finding, the AI engine chosen
/// in setup is asked, with the user's own API key, for a JSON verdict. The finding stays neutralized
/// the whole time. Any failure, timeout, unreadable answer or low confidence falls back to the normal
/// question. Runs in the service, so it works without the tray icon.
/// </summary>
internal sealed class AiVetter
{
    private static readonly object FileGate = new();
    private readonly Func<IGuardMonitor?> _monitor;

    public AiVetter(Func<IGuardMonitor?> monitor) => _monitor = monitor;

    public static string DecisionsFile => Path.Combine(AppPaths.Root, "ai-decisions.json");

    public (AutoVetOutcome Outcome, AiDecisionRecord? Record) Decide(VetFacts facts, bool canRememberTrust, CancellationToken cancellationToken)
    {
        var ini = SetupIniStore.Load();
        var settings = AutoVetPolicy.FromIni(ini);
        if (!settings.Enabled || !AutoVetPolicy.MayVet(facts.Category))
            return (AutoVetOutcome.AskUser, null);

        var provider = AutoVetPolicy.PickProvider(settings, ini.AiProvidersChecked, provider => AiClient.IsReady(provider, ini));
        var record = new AiDecisionRecord
        {
            Category = facts.Category,
            Title = facts.Title,
            Path = facts.Path,
            Sha256 = facts.Sha256,
            GuardKind = facts.GuardKind,
            ItemKey = facts.ItemKey,
            Outcome = AutoVetOutcome.AskUser,
        };
        if (provider is not AiProvider chosen)
        {
            record.Error = "AI auto-vet is on, but no AI engine is set up in AI accounts.";
            Save(record);
            Log.Info(record.Error + " Asking you instead.");
            return (AutoVetOutcome.AskUser, record);
        }

        record.Provider = AiProviderCatalog.DisplayName(chosen);
        AiVerdict? verdict = null;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(AutoVetPolicy.Timeout);
            var task = Task.Run(() => RunAsync(chosen, facts, record, timeout.Token));
            if (!task.Wait(AutoVetPolicy.Timeout + TimeSpan.FromSeconds(5)))
                throw new TimeoutException("The AI did not decide within " + (int)AutoVetPolicy.Timeout.TotalSeconds + " seconds.");
            verdict = task.Result;
            if (verdict is null && record.Error is null)
                record.Error = "The AI answer was not a usable verdict.";
        }
        catch (Exception ex)
        {
            var inner = ex is AggregateException aggregate ? aggregate.GetBaseException() : ex;
            record.Error = inner is OperationCanceledException
                ? "The AI did not decide within " + (int)AutoVetPolicy.Timeout.TotalSeconds + " seconds."
                : SecretRedactor.Redact(inner.Message);
        }

        if (verdict is not null)
        {
            record.Verdict = verdict.Verdict == AiVerdictKind.Block ? "block" : "allow_always";
            record.Confidence = verdict.Confidence;
            record.Reason = verdict.Reason;
        }

        record.Outcome = AutoVetPolicy.Decide(facts.Category, verdict, settings.MinimumConfidence, canRememberTrust);
        if (record.Outcome == AutoVetOutcome.AskUser && record.Error is null && verdict is not null)
            record.Error = verdict.Confidence < settings.MinimumConfidence
                ? "Confidence " + verdict.Confidence.ToString("0.00") + " is below " + settings.MinimumConfidence.ToString("0.00") + "."
                : "This kind of finding is never allowed automatically.";
        Save(record);
        Log.Info("AI auto-vet (" + record.Provider + "): " + facts.Title + " -> " + record.Summary + ". " + (record.Reason.Length > 0 ? record.Reason : record.Error));
        return (record.Outcome, record);
    }

    /// <summary>The ReSaver-style tool loop: the AI may look up the file and recent events, then calls submit_verdict.</summary>
    private async Task<AiVerdict?> RunAsync(AiProvider provider, VetFacts facts, AiDecisionRecord record, CancellationToken cancellationToken)
    {
        var settings = await AiClient.ResolveAsync(provider, cancellationToken).ConfigureAwait(false);
        record.Model = settings.Model;
        var session = AiClient.NewSession(settings);
        var tools = new AiTools(_monitor);
        session.Tools.AddRange(tools.ForChat);
        session.Tools.Add(AutoVetPolicy.VerdictTool);
        session.MaxSteps = 12;
        AiVerdict? submitted = null;
        session.Executor = async (call, token) =>
        {
            if (call.Name == AutoVetPolicy.VerdictToolName)
            {
                submitted = AutoVetPolicy.VerdictFromToolArgs(call.Args);
                return submitted is null
                    ? new AiToolResult("That verdict was not usable. Send action allow_always or block, confidence 0 to 1 and a reason.", true)
                    : new AiToolResult("Verdict received.", Shown: "verdict " + call.Args, EndsTurn: true);
            }

            return await tools.ExecuteAsync(call, token).ConfigureAwait(false);
        };
        AiClient.Log("auto-vet: " + facts.Category + " " + facts.Title + " with " + settings.Name + " " + settings.Model);
        var error = await session.SendAsync(AutoVetPolicy.Prompt(facts), AutoVetPolicy.VetSystemPrompt, cancellationToken).ConfigureAwait(false);
        if (submitted is not null)
            return submitted;
        if (error is not null)
        {
            record.Error = error;
            return null;
        }

        // Engines without tool support answer with the JSON verdict as text.
        var last = session.Snapshot().LastOrDefault(message => message.Role == AiRole.Assistant)?.Text;
        return AutoVetPolicy.ParseVerdict(last);
    }

    public static List<AiDecisionRecord> Load()
    {
        lock (FileGate)
        {
            try
            {
                return File.Exists(DecisionsFile)
                    ? JsonSerializer.Deserialize<List<AiDecisionRecord>>(File.ReadAllText(DecisionsFile), IpcCodec.Options) ?? new()
                    : new();
            }
            catch (Exception ex)
            {
                Log.Error("ai-decisions.json could not be read. " + ex.Message);
                return new();
            }
        }
    }

    /// <summary>Removes decisions by id (records that wrongly named Windows Defender).</summary>
    public static void Remove(IEnumerable<string> ids)
    {
        var drop = new HashSet<string>(ids);
        lock (FileGate)
        {
            var list = Load();
            list.RemoveAll(item => drop.Contains(item.Id));
            try
            {
                File.WriteAllText(DecisionsFile, JsonSerializer.Serialize(list, IpcCodec.Options));
            }
            catch (Exception ex)
            {
                Log.Error("ai-decisions.json could not be written. " + ex.Message);
            }
        }
    }

    public static void Save(AiDecisionRecord record)
    {
        lock (FileGate)
        {
            var list = Load();
            var index = list.FindIndex(item => item.Id == record.Id);
            if (index >= 0)
                list[index] = record;
            else
                list.Add(record);
            if (list.Count > 500)
                list.RemoveRange(0, list.Count - 500);
            try
            {
                AppPaths.Ensure();
                File.WriteAllText(DecisionsFile, JsonSerializer.Serialize(list, IpcCodec.Options));
            }
            catch (Exception ex)
            {
                Log.Error("ai-decisions.json could not be written. " + ex.Message);
            }
        }
    }
}
