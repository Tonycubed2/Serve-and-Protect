using System.Collections.Concurrent;
using System.Text.Json;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// The Quarantine window's work: list what was quarantined or blocked, and Allow, Allow this one time, or Ban and delete.
/// Also the "Undo this install?" questions that wait for an answer. Runs in the service with admin rights.
/// </summary>
internal sealed partial class GuardEngine
{
    private static readonly object UndoOfferFileGate = new();
    private readonly ConcurrentDictionary<string, string?> _ruleProgram = new(StringComparer.OrdinalIgnoreCase);

    private static string PendingUndoFile => Path.Combine(AppPaths.Root, "pending-undo.json");
    private static readonly object ReviewFileGate = new();
    private static string ReviewFile => Path.Combine(AppPaths.Quarantine, "reviews.json");

    private static readonly string[] BanExtensions = { ".exe", ".dll", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".com", ".vbs", ".js", ".jar", ".sys", ".lnk" };

    // ---------- Questions that wait for an answer ----------

    private static List<PendingUndoOffer> LoadUndoOffers()
    {
        try
        {
            if (File.Exists(PendingUndoFile))
                return JsonSerializer.Deserialize<List<PendingUndoOffer>>(File.ReadAllText(PendingUndoFile)) ?? new List<PendingUndoOffer>();
        }
        catch (Exception ex)
        {
            Log.Error("The waiting install questions could not be read. " + ex.Message);
        }

        return new List<PendingUndoOffer>();
    }

    private static void SaveUndoOffers(List<PendingUndoOffer> offers)
    {
        AppPaths.Ensure();
        AtomicFile.WriteAllText(PendingUndoFile, JsonSerializer.Serialize(offers, new JsonSerializerOptions { WriteIndented = true }));
    }

    private void RaiseUndoOffer(string journalId, string title, string? details)
    {
        lock (UndoOfferFileGate)
        {
            var offers = LoadUndoOffers();
            UndoOffers.Raise(offers, journalId, title, DateTimeOffset.Now, details);
            SaveUndoOffers(offers);
        }
    }

    private static List<BlockedReview> LoadReviews()
    {
        try
        {
            if (File.Exists(ReviewFile))
                return JsonSerializer.Deserialize<List<BlockedReview>>(File.ReadAllText(ReviewFile)) ?? new List<BlockedReview>();
        }
        catch (Exception ex)
        {
            Log.Error("The blocked-change reviews could not be read. " + ex.Message);
        }

        return new List<BlockedReview>();
    }

    private static void SaveReviews(List<BlockedReview> reviews)
    {
        AppPaths.Ensure();
        AtomicFile.WriteAllText(ReviewFile, JsonSerializer.Serialize(reviews, new JsonSerializerOptions { WriteIndented = true }));
    }

    private static BlockedReview DraftReview(PromptRequest request)
    {
        var kind = BlockedReviewKinds.From(request.Vet?.Category, request.Vet?.GuardKind, request.Title);
        var itemKey = BlockedReviews.ItemKey(request.Vet?.ItemKey, request.Vet?.Path, request.Vet?.Title ?? request.Title);
        return new BlockedReview
        {
            Kind = kind,
            ItemKey = itemKey,
            Title = request.Title,
            ItemName = BlockedReviews.ItemName(kind, itemKey, request.Vet?.Path, request.Title),
            Path = request.Vet?.Path,
            Details = request.Details,
        };
    }

    /// <summary>Records the question before it is shown, and writes a quarantine row so the item is never only in memory.</summary>
    private BlockedReview BeginReview(PromptRequest request)
    {
        BlockedReview review;
        lock (ReviewFileGate)
        {
            var reviews = LoadReviews();
            review = BlockedReviews.Open(reviews, DraftReview(request), DateTimeOffset.Now);
            SaveReviews(reviews);
        }

        SyncQuarantine(review);
        return review;
    }

    private string MissReview(BlockedReview review, string? reason)
    {
        var outcome = BlockedReviewOutcome.Miss(reason);
        lock (ReviewFileGate)
        {
            var reviews = LoadReviews();
            if (!BlockedReviews.NoteMiss(reviews, review.Id, reason, DateTimeOffset.Now))
            {
                review.Outcome = outcome;
                review.NeedsAttention = true;
                reviews.Add(review);
            }

            var saved = reviews.First(item => item.Id == review.Id);
            saved.QuarantineId = review.QuarantineId;
            SaveReviews(reviews);
            review.Outcome = saved.Outcome;
            review.Details = saved.Details;
            review.LastAt = saved.LastAt;
            review.NeedsAttention = true;
        }

        SyncQuarantine(review);
        try
        {
            GuardJournal.Write(BlockedReviews.StoreKind(review.Kind), review.Outcome + ": " + review.ItemName + (review.Path is null ? "" : " (" + review.Path + ")") + ".");
        }
        catch (Exception ex)
        {
            Log.Error("Could not journal " + review.Title + ". " + ex.Message);
        }

        try { _ui.ReviewsChanged(); } catch (Exception ex) { Log.Info("Could not show the missed block. " + ex.Message); }
        return review.Outcome;
    }

    private void FinishReview(BlockedReview review, PromptChoice choice)
    {
        var action = choice switch
        {
            PromptChoice.Trust => QuarantineActions.Allow,
            PromptChoice.AllowOnce => QuarantineActions.AllowOnce,
            _ => "block",
        };
        lock (ReviewFileGate)
        {
            var reviews = LoadReviews();
            BlockedReviews.Answer(reviews, review.Id, action, DateTimeOffset.Now);
            var saved = reviews.FirstOrDefault(item => item.Id == review.Id);
            if (saved is not null)
                saved.QuarantineId = review.QuarantineId;
            SaveReviews(reviews);
            if (saved is not null)
            {
                review.Outcome = saved.Outcome;
                review.NeedsAttention = false;
                review.Answer = saved.Answer;
            }
        }

        if (!string.IsNullOrWhiteSpace(review.QuarantineId))
        {
            var decision = choice switch
            {
                PromptChoice.Trust => "allowed",
                PromptChoice.AllowOnce => "allowed-once",
                _ => "kept-blocked",
            };
            QuarantineStore.Decide(review.QuarantineId, decision, "You");
        }

        try { _ui.ReviewsChanged(); } catch (Exception ex) { Log.Info("Could not update the blocked-change review. " + ex.Message); }
    }

    private void NoteSibling(PromptRequest request, string outcome)
    {
        BlockedReview review;
        lock (ReviewFileGate)
        {
            var reviews = LoadReviews();
            review = BlockedReviews.NoteSibling(reviews, DraftReview(request), outcome, DateTimeOffset.Now);
            SaveReviews(reviews);
        }

        SyncQuarantine(review);
        if (!review.NeedsAttention && !string.IsNullOrWhiteSpace(review.QuarantineId))
            QuarantineStore.Decide(review.QuarantineId, "kept-blocked", "You");
        else
            try { _ui.ReviewsChanged(); } catch (Exception ex) { Log.Info("Could not show the missed block. " + ex.Message); }
    }

    private void SyncQuarantine(BlockedReview review)
    {
        var id = QuarantineStore.UpsertHeld(new QuarantineRecord
        {
            Id = string.IsNullOrWhiteSpace(review.QuarantineId) ? Guid.NewGuid().ToString("N") : review.QuarantineId,
            Kind = BlockedReviews.StoreKind(review.Kind),
            Key = review.ItemKey,
            Name = review.ItemName,
            Data = review.Path,
            Extra = review.Outcome + " | " + review.LastAt.ToString("yyyy-MM-dd HH:mm:ss zzz"),
            At = review.LastAt == default ? DateTimeOffset.Now : review.LastAt,
        });
        if (id == review.QuarantineId)
            return;
        review.QuarantineId = id;
        lock (ReviewFileGate)
        {
            var reviews = LoadReviews();
            var saved = reviews.FirstOrDefault(item => item.Id == review.Id);
            if (saved is null)
                return;
            saved.QuarantineId = id;
            SaveReviews(reviews);
        }
    }

    private bool HeldReviewNeedsAttention(string itemKey)
    {
        lock (ReviewFileGate)
            return LoadReviews().Any(review => review.NeedsAttention && review.ItemKey.Equals(itemKey, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Blocked changes nobody has reviewed. Survives a restart, a locked session and a closed window.</summary>
    public List<BlockedReview> ReviewsWaiting()
    {
        lock (ReviewFileGate)
            return BlockedReviews.Attention(LoadReviews());
    }

    private void AnswerReviewItem(string? itemKey, string action)
    {
        if (string.IsNullOrWhiteSpace(itemKey))
            return;
        var changed = false;
        lock (ReviewFileGate)
        {
            var reviews = LoadReviews();
            changed = BlockedReviews.AnswerItem(reviews, itemKey, action, DateTimeOffset.Now);
            if (!changed && itemKey.StartsWith("path:", StringComparison.OrdinalIgnoreCase))
                changed = BlockedReviews.AnswerItem(reviews, itemKey["path:".Length..], action, DateTimeOffset.Now);
            if (changed)
                SaveReviews(reviews);
        }

        if (changed)
            try { _ui.ReviewsChanged(); } catch (Exception ex) { Log.Info("Could not update the blocked-change review. " + ex.Message); }
    }

    /// <summary>The "Undo this install?" questions nobody has answered yet.</summary>
    public List<PendingUndoOffer> UndoWaiting()
    {
        lock (UndoOfferFileGate)
            return UndoOffers.Waiting(LoadUndoOffers());
    }

    /// <summary>The person answered: undo the install, or keep it. Closing a window is not an answer.</summary>
    public QuarantineActReply UndoAnswer(string journalId, string action)
    {
        if (action == QuarantineActions.KeepInstall)
        {
            lock (UndoOfferFileGate)
            {
                var offers = LoadUndoOffers();
                UndoOffers.Answer(offers, journalId, "kept", DateTimeOffset.Now);
                SaveUndoOffers(offers);
            }

            GuardJournal.Write(GuardKind.Backups, "You chose to keep install " + journalId + " after a finding.");
            Log.Info("Kept install " + journalId + " after a finding, as you chose.");
            return Reply("undo:" + journalId, true, "The install was kept.");
        }

        if (action != QuarantineActions.UndoInstall)
            return Reply("undo:" + journalId, false, "Unknown answer.");
        var document = InstallUndoRunner.FindJournal(journalId);
        if (document is null)
            return Reply("undo:" + journalId, false, "The record of that install could not be found, so it cannot be undone from here. Open Undo an install to look for it.");
        var notes = InstallUndoRunner.UndoAll(document, question => YesNo("Undo this install", question));
        lock (UndoOfferFileGate)
        {
            var offers = LoadUndoOffers();
            UndoOffers.Answer(offers, journalId, "undone", DateTimeOffset.Now);
            SaveUndoOffers(offers);
        }

        GuardJournal.Write(GuardKind.Backups, "You undid install " + journalId + " (" + document.ProcessPath + "): " + notes.Count + " steps.");
        Log.Info("Undo for install " + journalId + " finished: " + notes.Count + " steps.");
        var failed = notes.Count(note => note.StartsWith("Failed", StringComparison.OrdinalIgnoreCase) || note.StartsWith("No original", StringComparison.OrdinalIgnoreCase));
        return Reply("undo:" + journalId, true, notes.Count + " steps done" + (failed > 0 ? ", " + failed + " could not be done" : "") + ".\r\n" + string.Join("\r\n", notes.Take(12)));
    }

    // ---------- The list ----------

    public QuarantineListBody QuarantineList()
    {
        var entries = new List<QuarantineEntry>();
        string? note = null;
        var decisions = AiVetter.Load();
        BannedRecord[] banned;
        lock (_gate)
            banned = _config.Banned.ToArray();

        // 1. Install questions. One row per install, however many findings it had.
        List<PendingUndoOffer> offers;
        lock (UndoOfferFileGate)
            offers = LoadUndoOffers();
        foreach (var group in offers.GroupBy(item => item.JournalId, StringComparer.OrdinalIgnoreCase).Take(30))
        {
            var waiting = group.FirstOrDefault(item => item.Waiting);
            var offer = waiting ?? group.OrderByDescending(item => item.LastAt).First();
            var status = offer.Answer switch
            {
                null => QuarantineStatus.Waiting,
                "undone" => QuarantineStatus.Undone,
                _ => QuarantineStatus.Kept,
            };
            var findings = group.SelectMany(item => item.Findings).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var program = InstallUndoRunner.FindJournal(offer.JournalId)?.ProcessPath ?? "";
            entries.Add(new QuarantineEntry
            {
                Id = "undo:" + offer.JournalId,
                Source = QuarantineSource.WaitingInstall,
                When = group.Max(item => item.LastAt),
                What = "Undo this install? " + offer.Title,
                Path = program,
                Reason = string.Join("\r\n", findings),
                DecidedBy = waiting is null ? "You" : "Not decided yet",
                Status = status,
                Count = group.Count(),
                Actions = QuarantineRules.Offered(QuarantineSource.WaitingInstall, status),
            });
        }

        // 2. Things Serve and Protect took out of action. The same item recorded again is one row with a count.
        List<BlockedReview> reviews;
        lock (ReviewFileGate)
            reviews = LoadReviews();
        var coveredReviews = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var group in QuarantineStore.All().GroupBy(item => item.Kind + "|" + item.Key.ToUpperInvariant()).OrderByDescending(item => item.Max(record => record.At)).Take(300))
        {
            var record = group.OrderByDescending(item => item.At).First();
            var review = reviews.LastOrDefault(item => item.ItemKey.Equals(record.Key, StringComparison.OrdinalIgnoreCase) && BlockedReviews.StoreKind(item.Kind) == record.Kind);
            var status = record.Decision switch
            {
                "banned" => QuarantineStatus.Banned,
                "allowed-once" => QuarantineStatus.AllowedOnce,
                "allowed" => QuarantineStatus.Allowed,
                "kept-blocked" => QuarantineStatus.Blocked,
                _ => record.Restored ? QuarantineStatus.Allowed : QuarantineStatus.Quarantined,
            };
            if (review?.NeedsAttention == true)
                status = BlockedReviews.StatusOf(review);
            var source = record.Kind switch
            {
                GuardKind.StartupEntries => QuarantineSource.StartupEntry,
                GuardKind.Services => QuarantineSource.Service,
                GuardKind.RootCertificates => QuarantineSource.Certificate,
                GuardKind.ScheduledTasks => QuarantineSource.ScheduledTask,
                GuardKind.BlockedPrograms => QuarantineSource.HeldChange,
                _ => QuarantineSource.Setting,
            };
            var ai = decisions.FirstOrDefault(item => item.GuardKind == record.Kind.ToString() && string.Equals(item.ItemKey, record.Key, StringComparison.OrdinalIgnoreCase)
                && item.Outcome != AutoVetOutcome.AskUser);
            if (review is not null)
                coveredReviews.Add(review.Id);
            var reason = review is not null ? BlockedReviews.ReasonText(review) : ai is not null && ai.Reason.Length > 0 ? ai.Reason : ReasonFor(record.Kind);
            entries.Add(new QuarantineEntry
            {
                Id = "q:" + record.Id,
                Source = source,
                When = review?.LastAt ?? record.At,
                What = KindLabel(record.Kind) + ": " + record.Name,
                Path = record.Data ?? record.Key,
                Reason = reason,
                DecidedBy = review?.NeedsAttention == true
                    ? "Not decided yet"
                    : record.DecidedBy ?? (status == QuarantineStatus.Quarantined
                        ? ai is not null ? "AI (" + ai.Provider + ")" : "Not decided yet"
                        : ai is not null && record.Restored ? "AI (" + ai.Provider + ") or you" : "You"),
                Status = status,
                DeletePath = DeletePathOf(record),
                Count = Math.Max(group.Count(), review?.Count ?? 1),
                IsThreat = status == QuarantineStatus.Banned || (ai is { Outcome: AutoVetOutcome.Block } && status == QuarantineStatus.Quarantined),
                Actions = QuarantineRules.Offered(source, status),
            });
        }

        foreach (var review in reviews.Where(item => !coveredReviews.Contains(item.Id)))
            entries.Add(BlockedReviews.ToEntry(review));

        // 3. Programs blocked from the network (one row per program).
        string[] rules;
        lock (_gate)
            rules = _config.FirewallRuleNames.ToArray();
        foreach (var group in rules.Select(rule => (Rule: rule, Program: ProgramOfFirewallRule(rule))).Where(item => item.Program is not null)
                     .GroupBy(item => item.Program!, StringComparer.OrdinalIgnoreCase))
        {
            var rule = group.First().Rule;
            var program = group.Key;
            var id = "fw:" + rule;
            var ai = decisions.LastOrDefault(item => item.Outcome == AutoVetOutcome.Block && string.Equals(item.Path, program, StringComparison.OrdinalIgnoreCase));
            var status = BanList.IsSourceBanned(banned, id) ? QuarantineStatus.Banned : QuarantineStatus.Blocked;
            DateTimeOffset when;
            lock (_gate)
                _ = _config.FirewallRuleTimes.TryGetValue(rule, out when);
            entries.Add(new QuarantineEntry
            {
                Id = id,
                Source = QuarantineSource.NetworkBlock,
                When = when,
                What = WinPath.FileName(program) + " blocked from the network",
                Path = program,
                Reason = ai is not null && ai.Reason.Length > 0 ? ai.Reason : "A finding was blocked, so this program may not connect out (firewall rule " + rule + ").",
                DecidedBy = ai is not null ? "AI (" + ai.Provider + ")" : "You",
                Status = status,
                IsThreat = true,
                Count = group.Count(),
                DeletePath = File.Exists(program) && QuarantineRules.SafeToDelete(program, Environment.GetFolderPath(Environment.SpecialFolder.Windows), AppContext.BaseDirectory) ? program : null,
                Actions = QuarantineRules.Offered(QuarantineSource.NetworkBlock, status),
            });
        }

        // 4. Windows Defender. One row per threat and file, with how many times it was detected.
        try
        {
            var result = WindowsCommand.PowerShell(DefenderDetections.ReadScript);
            if (result.Code != 0)
            {
                note = "Windows Defender's list could not be read. " + result.StdErr.Trim();
            }
            else
            {
                string[] restored;
                lock (_gate)
                    restored = _config.DefenderRestored.ToArray();
                foreach (var (detection, count) in DefenderDetections.Collapse(DefenderDetections.Parse(result.StdOut)).Take(200))
                {
                    var id = "def:" + detection.DetectionId;
                    var status = DefenderDetections.StatusOf(detection);
                    if (BanList.IsSourceBanned(banned, id))
                        status = QuarantineStatus.Banned;
                    else if (restored.Contains(id, StringComparer.OrdinalIgnoreCase))
                        status = QuarantineStatus.DefenderRestored;
                    var file = detection.Path is null ? "" : QuarantineView.NameOf(detection.Path);
                    entries.Add(new QuarantineEntry
                    {
                        Id = id,
                        Source = QuarantineSource.DefenderThreat,
                        When = detection.Time,
                        What = (file.Length > 0 ? file + " - " : "") + detection.ThreatName,
                        Path = detection.Path ?? "(not a file Defender could name)",
                        Reason = "Windows Defender detected " + detection.ThreatName + (detection.Process is null ? "" : " while " + QuarantineView.NameOf(detection.Process) + " was using it") + ".",
                        DecidedBy = status == QuarantineStatus.Banned ? "You" : status == QuarantineStatus.DefenderRestored ? "You (through Defender)" : "Windows Defender",
                        Status = status,
                        ThreatName = detection.ThreatName,
                        IsThreat = true,
                        Count = count,
                        DeletePath = detection.Path is not null && File.Exists(detection.Path) ? detection.Path : null,
                        Actions = QuarantineRules.Offered(QuarantineSource.DefenderThreat, status),
                    });
                }
            }
        }
        catch (Exception ex)
        {
            note = "Windows Defender's list could not be read. " + ex.Message;
        }

        return new QuarantineListBody(QuarantineView.Apply(entries, QuarantineFilter.Everything), note);
    }

    private static string KindLabel(GuardKind kind) => kind switch
    {
        GuardKind.StartupEntries => "Startup entry",
        GuardKind.ScheduledTasks => "Scheduled task",
        GuardKind.BlockedPrograms => "Blocked program",
        GuardKind.Services => "Service",
        GuardKind.LocalAccounts => "Account",
        GuardKind.DefenderExclusions => "Defender exclusion",
        GuardKind.RootCertificates => "Certificate",
        GuardKind.DebuggerHijack => "Debugger setting",
        _ => kind.ToString(),
    };

    private static string ReasonFor(GuardKind kind) => kind switch
    {
        GuardKind.StartupEntries => "A new startup entry appeared, so it was taken out until you decide.",
        GuardKind.ScheduledTasks => "A scheduled task was disabled until you decide. If the question timed out, it stays blocked and listed here.",
        GuardKind.BlockedPrograms => "A program or change was blocked until you decide.",
        GuardKind.Services => "A service was changed, so it was set back until you decide.",
        GuardKind.RootCertificates => "A new root certificate appeared, so it was removed until you decide.",
        GuardKind.DefenderExclusions => "A Defender exclusion appeared, so it was removed until you decide.",
        GuardKind.LocalAccounts => "An account change was undone until you decide.",
        GuardKind.DebuggerHijack => "A debugger setting that could hijack a program was removed until you decide.",
        _ => "A change was undone until you decide.",
    };

    private string? ProgramOfFirewallRule(string rule) =>
        _ruleProgram.GetOrAdd(rule, name =>
        {
            try
            {
                return ProgramOfRule(WindowsCommand.Run("netsh", new[] { "advfirewall", "firewall", "show", "rule", "name=" + name, "verbose" }).StdOut);
            }
            catch
            {
                return null;
            }
        });

    /// <summary>The file "Ban and delete" would delete for a quarantined item: our quarantined copy, or the program a startup command runs.</summary>
    private static string? DeletePathOf(QuarantineRecord record)
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrWhiteSpace(record.FilePath) && File.Exists(record.FilePath))
            return record.FilePath;
        if (record.Kind == GuardKind.StartupEntries && !StartupEntryGuard.IsFolderId(record.Key))
        {
            var exe = QuarantineRules.ExecutableOf(record.Data);
            if (exe is not null && File.Exists(exe) && QuarantineRules.SafeToDelete(exe, windows, AppContext.BaseDirectory))
                return exe;
        }

        return null;
    }

    // ---------- The actions ----------

    public QuarantineActReply QuarantineAct(IReadOnlyList<string> ids, string action, IReadOnlyList<string>? confirmedThreats)
    {
        if (!QuarantineActions.IsKnown(action) || action is QuarantineActions.UndoInstall or QuarantineActions.KeepInstall)
            throw new InvalidDataException("Unknown action " + action + ".");
        // Never ToDictionary here: one repeated id used to make every action fail with "An item with the same key has already been added".
        var current = QuarantineList().Entries.GroupBy(item => item.Id, StringComparer.OrdinalIgnoreCase).ToDictionary(group => group.Key, group => group.First(), StringComparer.OrdinalIgnoreCase);
        var results = new List<QuarantineResult>();
        foreach (var id in ids.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                if (!current.TryGetValue(id, out var entry))
                {
                    results.Add(new QuarantineResult(id, false, "That item is no longer in the list."));
                    continue;
                }

                if (!entry.Actions.Contains(action))
                {
                    results.Add(new QuarantineResult(id, false, "\"" + ActionName(action) + "\" is not available for this item (" + entry.Status + ")."));
                    continue;
                }

                if (QuarantineRules.NeedsDefenderWarning(entry.Source, action) && !QuarantineRules.IsConfirmed(entry, confirmedThreats))
                {
                    results.Add(new QuarantineResult(id, false, "Nothing was restored: the warning for " + (entry.ThreatName ?? "this threat") + " was not confirmed."));
                    continue;
                }

                results.Add(new QuarantineResult(id, true, ActOne(entry, action)));
            }
            catch (Exception ex)
            {
                Log.Error("Quarantine " + action + " for " + id + " failed. " + ex.Message);
                results.Add(new QuarantineResult(id, false, ex.Message));
            }
        }

        return new QuarantineActReply(results);
    }

    private static string ActionName(string action) => action switch
    {
        QuarantineActions.Allow => "Allow",
        QuarantineActions.AllowOnce => "Allow this one time",
        QuarantineActions.Ban => "Ban and delete",
        QuarantineActions.KeepBlocked => "Keep blocked",
        _ => action,
    };

    private string ActOne(QuarantineEntry entry, string action)
    {
        var separator = entry.Id.IndexOf(':');
        var rest = entry.Id[(separator + 1)..];
        return entry.Source switch
        {
            QuarantineSource.DefenderThreat => ActDefender(entry, action),
            QuarantineSource.NetworkBlock => ActNetworkBlock(entry, rest, action),
            QuarantineSource.ScheduledTask when entry.Id.StartsWith("review:", StringComparison.OrdinalIgnoreCase) => ActReviewOnly(entry, rest, action),
            QuarantineSource.HeldChange when entry.Id.StartsWith("review:", StringComparison.OrdinalIgnoreCase) => ActReviewOnly(entry, rest, action),
            _ => ActRecord(entry, rest, action),
        };
    }

    private string ActRecord(QuarantineEntry entry, string recordId, string action)
    {
        var record = QuarantineStore.All().FirstOrDefault(item => item.Id == recordId) ?? throw new InvalidOperationException("That quarantined item was not found.");
        if (record.Kind == GuardKind.ScheduledTasks)
            return ActHeldTask(record, action);
        if (record.Kind == GuardKind.BlockedPrograms)
            return ActHeldProgram(record, action);
        if (action == QuarantineActions.KeepBlocked)
        {
            QuarantineStore.Decide(record.Id, "kept-blocked", "You");
            AnswerReviewItem(record.Key, action);
            _monitor.RecordEvent(record.Kind, "You kept " + record.Name + " blocked", "It stays out of action.");
            return record.Name + " stays blocked. It remains under Quarantine, and you can allow it later.";
        }

        if (action == QuarantineActions.Ban)
        {
            var message = BanFile(entry.DeletePath, entry.Id, null);
            QuarantineStore.Decide(record.Id, "banned", "You");
            AnswerReviewItem(record.Key, action);
            _monitor.RecordEvent(record.Kind, "You banned " + record.Name, message);
            return message + " It stays out of action.";
        }

        // Allow and allow-once put the item back. Only Allow is remembered.
        var path = entry.DeletePath ?? QuarantineRules.ExecutableOf(record.Data);
        if (action == QuarantineActions.AllowOnce)
        {
            var wasRun = record.Kind == GuardKind.StartupEntries && !StartupEntryGuard.IsFolderId(record.Key);
            _monitor.RestoreOnce(record);
            if (wasRun)
                ForgetAcceptedRun(record.Key);
            QuarantineStore.Decide(record.Id, "allowed-once", "You");
            AnswerReviewItem(record.Key, action);
            Log.Info("Allowed " + record.Name + " this one time. It was not added to the trusted list.");
            return record.Name + " is back for now. It was not added to the trusted list, so the next change is checked or asked about again.";
        }

        _monitor.RestoreFromWindow(record);
        QuarantineStore.Decide(record.Id, "allowed", "You");
        AnswerReviewItem(record.Key, action);
        var trusted = path is not null && TrustPath(path);
        Log.Info("Allowed " + record.Name + " from quarantine" + (trusted ? " and trusted " + path : "") + ".");
        return record.Name + " is back" + (trusted ? " and " + WinPath.FileName(path!) + " is on the trusted list." : ".");
    }

    private string ActHeldTask(QuarantineRecord record, string action)
    {
        if (action == QuarantineActions.KeepBlocked)
        {
            QuarantineStore.Decide(record.Id, "kept-blocked", "You");
            AnswerReviewItem(record.Key, action);
            Log.Info("You kept scheduled task " + record.Name + " blocked.");
            return record.Name + " stays blocked. It remains under Quarantine, and you can allow it later.";
        }

        var enabled = ScheduledTaskQuery.TrySetEnabled(record.Key, true);
        QuarantineStore.Decide(record.Id, action == QuarantineActions.AllowOnce ? "allowed-once" : "allowed", "You");
        AnswerReviewItem(record.Key, action);
        if (_taskFingerprints is not null && enabled)
            _taskFingerprints[record.Key] = ScheduledTaskGuard.Fingerprint(new ScheduledTaskInfo(record.Key, record.Data, null, true));
        Log.Info((enabled ? "Enabled " : "Could not enable ") + record.Name + " from quarantine.");
        if (!enabled)
            return record.Name + " was already removed from Task Scheduler, so it could not be turned back on. It stays recorded here. If Windows adds it again, it is checked again.";
        return record.Name + " is enabled again. Nothing was added to the trusted list"
            + (string.IsNullOrWhiteSpace(record.Data) ? "." : " for " + record.Data + ".");
    }

    private string ActHeldProgram(QuarantineRecord record, string action)
    {
        if (action == QuarantineActions.KeepBlocked || action == QuarantineActions.Ban)
        {
            if (action == QuarantineActions.Ban)
            {
                var message = BanFile(record.Data, "q:" + record.Id, null);
                QuarantineStore.Decide(record.Id, "banned", "You");
                AnswerReviewItem(record.Key, action);
                return message + " It stays blocked.";
            }

            QuarantineStore.Decide(record.Id, "kept-blocked", "You");
            AnswerReviewItem(record.Key, action);
            return record.Name + " stays blocked. It remains under Quarantine, and you can allow it later.";
        }

        var path = record.Data;
        if (!string.IsNullOrWhiteSpace(path))
        {
            lock (_gate)
            {
                LiftFirewallBlocks(path);
                _firewallBlockedPaths.Remove(path);
                _config.Save();
            }
        }

        QuarantineStore.Decide(record.Id, action == QuarantineActions.AllowOnce ? "allowed-once" : "allowed", "You");
        AnswerReviewItem(record.Key, action);
        var trusted = action == QuarantineActions.Allow && path is not null && TrustPath(path);
        Log.Info("Allowed blocked program " + record.Name + (trusted ? " and trusted it." : "."));
        return record.Name + " may run again" + (trusted ? " and is on the trusted list." : ". Nothing was added to the trusted list.");
    }

    /// <summary>A review that has no quarantine index row yet. The usual path writes the index first.</summary>
    private string ActReviewOnly(QuarantineEntry entry, string reviewId, string action)
    {
        BlockedReview? review;
        lock (ReviewFileGate)
            review = LoadReviews().FirstOrDefault(item => item.Id == reviewId);
        if (review is null)
            throw new InvalidOperationException("That blocked change was not found.");
        if (!string.IsNullOrWhiteSpace(review.QuarantineId))
        {
            var record = QuarantineStore.All().FirstOrDefault(item => item.Id == review.QuarantineId);
            if (record is not null)
                return record.Kind == GuardKind.ScheduledTasks ? ActHeldTask(record, action) : ActHeldProgram(record, action);
        }

        lock (ReviewFileGate)
        {
            var reviews = LoadReviews();
            BlockedReviews.Answer(reviews, reviewId, action, DateTimeOffset.Now);
            SaveReviews(reviews);
        }

        try { _ui.ReviewsChanged(); } catch (Exception ex) { Log.Info("Could not update the blocked-change review. " + ex.Message); }
        return action == QuarantineActions.KeepBlocked
            ? entry.What + " stays blocked. It remains under Quarantine."
            : entry.What + " was allowed. If it was already removed, the next time it appears it is checked again.";
    }

    private string ActNetworkBlock(QuarantineEntry entry, string rule, string action)
    {
        if (action == QuarantineActions.KeepBlocked)
        {
            AnswerReviewItem(entry.Path, action);
            return entry.What + " stays blocked. It remains under Quarantine, and you can allow it later.";
        }

        var program = ProgramOfFirewallRule(rule);
        if (action == QuarantineActions.Ban)
        {
            var message = BanFile(entry.DeletePath, entry.Id, null);
            _monitor.RecordEvent(GuardKind.StartupEntries, "You banned " + (program ?? rule), message);
            return message + " The network block stays.";
        }

        if (program is null)
            throw new InvalidOperationException("Windows Firewall did not name the program for rule " + rule + ", so it cannot be matched.");
        lock (_gate)
        {
            LiftFirewallBlocks(program);
            _firewallBlockedPaths.Remove(program);
            _config.FirewallRuleTimes.Remove(rule);
            _config.Save();
        }

        _ruleProgram.TryRemove(rule, out _);
        AnswerReviewItem(program, action);
        AnswerReviewItem("path:" + program, action);
        if (action == QuarantineActions.AllowOnce)
        {
            Log.Info("Lifted the network block on " + program + " this one time. It was not added to the trusted list.");
            return WinPath.FileName(program) + " may connect again. It was not added to the trusted list, so if it triggers a finding again you are asked again.";
        }

        var trusted = TrustPath(program);
        Log.Info("Lifted the network block on " + program + (trusted ? " and trusted it." : "."));
        return WinPath.FileName(program) + " may connect again" + (trusted ? " and is on the trusted list." : ".");
    }

    private string ActDefender(QuarantineEntry entry, string action)
    {
        var detectionId = entry.Id["def:".Length..];
        if (action == QuarantineActions.Ban)
        {
            var message = entry.DeletePath is not null
                ? BanFile(entry.DeletePath, entry.Id, entry.ThreatName)
                : BanOnly(entry.Id, entry.ThreatName);
            Log.Info("You banned Defender threat " + entry.ThreatName + " (" + entry.Path + "). " + message);
            return message + " Defender keeps its own quarantined copy locked and deletes it on its own schedule; Serve and Protect will never restore it.";
        }

        // Allow and allow-once are the same thing for Defender: Defender's own restore, nothing added anywhere else.
        var path = entry.Path.StartsWith('(') ? null : entry.Path;
        var program = FindMpCmdRun() ?? throw new InvalidOperationException("Defender's restore tool (MpCmdRun.exe) was not found on this PC.");
        Log.Info("You confirmed restoring " + entry.ThreatName + " (" + entry.Path + ") through Defender.");
        var folder = path is null ? null : Path.GetDirectoryName(path);
        if (folder is not null && !Directory.Exists(folder))
        {
            try
            {
                Directory.CreateDirectory(folder); // Defender puts the file back where it was; the folder has to exist.
            }
            catch (Exception ex)
            {
                Log.Info("Could not recreate " + folder + ". " + ex.Message);
            }
        }

        var args = QuarantineRules.DefenderRestoreArguments(path, entry.ThreatName);
        var result = WindowsCommand.Run(program, args);
        var output = (result.StdOut + " " + result.StdErr).Trim();
        Log.Info("MpCmdRun " + string.Join(' ', args) + " finished with code " + result.Code + ": " + output.Replace("\r\n", " ", StringComparison.Ordinal));
        var there = path is null;
        for (var wait = 0; !there && wait < 8; wait++)
        {
            there = File.Exists(path);
            if (!there)
                Thread.Sleep(500);
        }

        var explained = DefenderRestoreOutcome.Explain(result.Code, output, there, path);
        if (result.Code != 0 || !there)
            throw new InvalidOperationException(explained);
        lock (_gate)
        {
            if (!_config.DefenderRestored.Contains(entry.Id, StringComparer.OrdinalIgnoreCase))
                _config.DefenderRestored.Add(entry.Id);
            _config.Save();
        }

        return explained + " No exclusion was added and nothing was put on the trusted list; Defender may remove it again.";
    }

    /// <summary>The newest MpCmdRun.exe in Defender's Platform folder (Microsoft's advice), else the one in Program Files.</summary>
    private static string? FindMpCmdRun()
    {
        var platform = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft", "Windows Defender", "Platform");
        try
        {
            if (Directory.Exists(platform))
            {
                var latest = DefenderComponents.LatestPlatformFolder(Directory.GetDirectories(platform).Select(path => Path.GetFileName(path)));
                var candidate = latest is null ? null : Path.Combine(platform, latest, "MpCmdRun.exe");
                if (candidate is not null && File.Exists(candidate))
                    return candidate;
            }
        }
        catch
        {
            // Fall back to the classic location.
        }

        var classic = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Windows Defender", "MpCmdRun.exe");
        return File.Exists(classic) ? classic : null;
    }

    // ---------- Ban list ----------

    /// <summary>Remembers the file's hash as banned and deletes the file. A path that is not safe to delete is banned but kept.</summary>
    private string BanFile(string? path, string sourceId, string? threatName)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            return BanOnly(sourceId, threatName);
        var sha = ProcessInspector.HashFile(path);
        lock (_gate)
        {
            BanList.Add(_config.Banned, new BannedRecord { Sha256 = sha ?? "", Path = path, ThreatName = threatName, SourceId = sourceId, BannedAt = DateTimeOffset.Now });
            _config.Save();
        }

        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!QuarantineRules.SafeToDelete(path, windows, AppContext.BaseDirectory))
            return WinPath.FileName(path) + " is banned, but it is part of Windows or Serve and Protect, so it was not deleted.";
        try
        {
            File.SetAttributes(path, FileAttributes.Normal);
            File.Delete(path);
            Log.Info("Banned and deleted " + path + (sha is null ? "" : " (SHA-256 " + sha + ")"));
            return WinPath.FileName(path) + " was deleted and is banned" + (sha is null ? "." : " (by its hash).");
        }
        catch (Exception ex)
        {
            Log.Error("Could not delete " + path + ". " + ex.Message);
            return WinPath.FileName(path) + " is banned and will be stopped if it runs, but Windows would not delete it now (" + ex.Message + ").";
        }
    }

    private string BanOnly(string sourceId, string? threatName)
    {
        lock (_gate)
        {
            BanList.Add(_config.Banned, new BannedRecord { SourceId = sourceId, ThreatName = threatName, BannedAt = DateTimeOffset.Now });
            _config.Save();
        }

        return "It is banned. There was no file left to delete.";
    }

    /// <summary>A banned file that appeared or started is stopped and deleted.</summary>
    private void EnforceBan(string? path, int pid)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(path) || !BanExtensions.Contains(Path.GetExtension(path), StringComparer.OrdinalIgnoreCase))
                return;
            BannedRecord[] banned;
            lock (_gate)
                banned = _config.Banned.Where(item => item.Sha256.Length > 0).ToArray();
            if (banned.Length == 0 || !File.Exists(path) || new FileInfo(path).Length > 300L * 1024 * 1024)
                return;
            var sha = ProcessInspector.HashFile(path);
            if (!BanList.IsBanned(banned, sha))
                return;
            if (pid > 0 && !RansomwareDetector.IsProtectedFromTermination(path))
                ProcessInspector.KillTree(pid);
            var deleted = false;
            if (QuarantineRules.SafeToDelete(path, Environment.GetFolderPath(Environment.SpecialFolder.Windows), AppContext.BaseDirectory))
            {
                try
                {
                    File.Delete(path);
                    deleted = true;
                }
                catch
                {
                    // Deleted next time it is seen.
                }
            }

            var text = "A file you banned came back: " + path + (deleted ? ". It was stopped and deleted." : ". It was stopped.");
            Log.Info(text);
            Balloon("Banned file stopped", text);
        }
        catch (Exception ex)
        {
            Log.Error("Ban check failed for " + path + ". " + ex.Message);
        }
    }

    // ---------- Trust ----------

    /// <summary>Adds the program (folder and publisher, so updates are covered) to the trusted list. False when it cannot be trusted safely.</summary>
    private bool TrustPath(string path)
    {
        if (!File.Exists(path))
            return false;
        var sha = ProcessInspector.HashFile(path);
        var signature = ProcessInspector.ReadSignature(path);
        var identity = new ProcessIdentity(path, sha, signature.Publisher, signature.Valid, null, false);
        if (string.IsNullOrWhiteSpace(sha) || !ActivityPolicy.CanRememberTrust(identity))
            return false;
        lock (_gate)
        {
            TrustList.Add(_config.Trusted, new TrustedProgramRecord
            {
                Sha256 = sha,
                Path = path,
                Publisher = signature.Publisher,
                DisplayName = WinPath.FileName(path),
                TrustedAt = DateTimeOffset.Now,
            }, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
            _config.Save();
        }

        return true;
    }

    /// <summary>After "Allow this one time" the startup entry is back and known, but not remembered as accepted for the rest of the run.</summary>
    private void ForgetAcceptedRun(string id)
    {
        lock (_gate)
            _acceptedRuns.Remove(id);
    }

    private static QuarantineActReply Reply(string id, bool ok, string message) => new(new List<QuarantineResult> { new(id, ok, message) });

    // ---------- Defender is never an install ----------

    /// <summary>The file named in a Defender event body ("Path: file:_C:\x.exe").</summary>
    internal static string? ThreatPathOf(string body)
    {
        foreach (var raw in body.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            var line = raw.Trim();
            if (line.StartsWith("Path:", StringComparison.OrdinalIgnoreCase))
                return QuarantineRules.FileOfResource(line["Path:".Length..].Trim());
        }

        return null;
    }

    /// <summary>True when the running or most recent install wrote or changed this file, or it sits in the install's own folder.</summary>
    private bool InstallTouched(string path)
    {
        InstallJournalDocument? document = _session?.Document;
        if (document is null && _lastSessionId is not null)
            document = InstallUndoRunner.FindJournal(_lastSessionId);
        if (document is null)
            return false;
        if (document.Files.Any(file => WinPath.SamePath(file.Path, path)))
            return true;
        var home = Path.GetDirectoryName(document.ProcessPath);
        return !string.IsNullOrWhiteSpace(home) && WinPath.IsUnder(path, home);
    }

    /// <summary>
    /// Removes what earlier versions wrongly recorded about Defender: install sessions and questions that named its
    /// MsMpEng.exe, the trust and AI decision made about it. Nothing here touches Defender itself.
    /// </summary>
    private void PurgeDefenderRecords()
    {
        try
        {
            var removed = new List<string>();
            lock (_gate)
            {
                var count = _config.Trusted.RemoveAll(item => DefenderComponents.IsDefenderProgram(item.Path));
                if (count > 0)
                {
                    _config.Save();
                    removed.Add(count + " trust record(s)");
                }
            }

            var badJournals = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (Directory.Exists(AppPaths.Journals))
            {
                foreach (var file in Directory.GetFiles(AppPaths.Journals, "*.json"))
                {
                    if (Path.GetFileName(file).StartsWith("guards-", StringComparison.OrdinalIgnoreCase))
                        continue;
                    try
                    {
                        var document = JsonSerializer.Deserialize<InstallJournalDocument>(File.ReadAllText(file));
                        if (document is not null && DefenderComponents.IsDefenderProgram(document.ProcessPath) && document.Id != _session?.Document.Id)
                        {
                            badJournals.Add(document.Id);
                            File.Delete(file);
                        }
                    }
                    catch
                    {
                        // Left alone.
                    }
                }
            }

            if (badJournals.Count > 0)
                removed.Add(badJournals.Count + " install record(s) blamed on Defender");
            lock (UndoOfferFileGate)
            {
                var offers = LoadUndoOffers();
                var before = offers.Count;
                offers.RemoveAll(item => badJournals.Contains(item.JournalId));
                if (offers.Count != before)
                {
                    SaveUndoOffers(offers);
                    removed.Add((before - offers.Count) + " Undo question(s)");
                }
            }

            var decisions = AiVetter.Load();
            var bad = decisions.Where(item => DefenderComponents.IsDefenderProgram(item.Path)).ToList();
            if (bad.Count > 0)
            {
                AiVetter.Remove(bad.Select(item => item.Id));
                removed.Add(bad.Count + " AI decision(s)");
            }

            if (removed.Count > 0)
                Log.Info("Removed records that wrongly blamed Windows Defender: " + string.Join(", ", removed) + ".");
        }
        catch (Exception ex)
        {
            Log.Error("Could not clean up records about Defender. " + ex.Message);
        }
    }
}
