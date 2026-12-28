namespace ServeAndProtect.Core;

/// <summary>What was held. Scheduled tasks, blocked programs and other monitored changes share one record.</summary>
public static class BlockedReviewKinds
{
    public const string ScheduledTask = "ScheduledTask";
    public const string Process = "Process";
    public const string StartupEntry = "StartupEntry";
    public const string Other = "Other";

    public static string From(VetCategory? category, string? guardKind, string title)
    {
        if (category == VetCategory.ScheduledTask || title.StartsWith("Scheduled task", StringComparison.OrdinalIgnoreCase))
            return ScheduledTask;
        if (category == VetCategory.StartupEntry || string.Equals(guardKind, nameof(GuardKind.StartupEntries), StringComparison.OrdinalIgnoreCase))
            return StartupEntry;
        if (category is VetCategory.ProgramFile or VetCategory.FakeSignIn or VetCategory.Ransomware)
            return Process;
        if (!string.IsNullOrWhiteSpace(guardKind))
            return guardKind;
        return Other;
    }
}

/// <summary>
/// How a held change stands. The words match <see cref="QuarantineStatus"/> so the Quarantine window can show them.
/// A missed question stays needs-attention until the person chooses.
/// </summary>
public static class BlockedReviewOutcome
{
    public const string Waiting = QuarantineStatus.Waiting;
    public const string TimedOut = QuarantineStatus.TimedOut;
    public const string Unanswered = QuarantineStatus.Unanswered;
    public const string KeptBlocked = "Kept blocked";
    public const string Allowed = QuarantineStatus.Allowed;
    public const string AllowedOnce = QuarantineStatus.AllowedOnce;

    public static bool NeedsAttention(string? outcome) =>
        outcome is Waiting or TimedOut or Unanswered;

    /// <summary>
    /// A canceled wait (the 15-minute prompt, a missing tray) is a timeout. Closing the window or any other miss
    /// is unanswered. Both keep the change blocked.
    /// </summary>
    public static string Miss(string? reason)
    {
        var text = reason ?? "";
        if (text.Contains("canceled", StringComparison.OrdinalIgnoreCase)
            || text.Contains("cancelled", StringComparison.OrdinalIgnoreCase)
            || text.Contains("timed out", StringComparison.OrdinalIgnoreCase)
            || text.Contains("not answered in time", StringComparison.OrdinalIgnoreCase)
            || text.Contains("No tray", StringComparison.OrdinalIgnoreCase))
            return TimedOut;
        return Unanswered;
    }
}

/// <summary>
/// One blocked or held change that must stay visible until the person reviews it.
/// Written before the question is shown, so a timeout, a locked session or a closed window cannot drop it.
/// </summary>
public sealed class BlockedReview
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string ItemKey { get; set; } = "";
    public string Kind { get; set; } = BlockedReviewKinds.Other;
    public string Title { get; set; } = "";
    public string ItemName { get; set; } = "";
    public string? Path { get; set; }
    public string Details { get; set; } = "";
    public string Outcome { get; set; } = BlockedReviewOutcome.Waiting;
    public string? Answer { get; set; }
    public DateTimeOffset AskedAt { get; set; }
    public DateTimeOffset LastAt { get; set; }
    public DateTimeOffset? AnsweredAt { get; set; }
    public int Count { get; set; } = 1;

    /// <summary>The quarantine index row for this item, when one was written.</summary>
    public string? QuarantineId { get; set; }

    public bool NeedsAttention { get; set; } = true;

    public string Headline => Outcome + ": " + (ItemName.Length > 0 ? ItemName : Title);
}

/// <summary>Pure rules for missed blocks. The service saves the list; these methods do not touch the disk.</summary>
public static class BlockedReviews
{
    public const int MaxDetails = 4000;
    private const int MaxKept = 200;

    /// <summary>The task name, startup id or other item wins over the linked program, so sibling tasks stay separate.</summary>
    public static string ItemKey(string? itemKey, string? path, string title)
    {
        if (!string.IsNullOrWhiteSpace(itemKey))
            return itemKey.Trim();
        if (!string.IsNullOrWhiteSpace(path))
            return "path:" + path.Trim();
        return "title:" + (title ?? "").Trim();
    }

    public static string ItemName(string kind, string itemKey, string? path, string title)
    {
        if (kind == BlockedReviewKinds.ScheduledTask)
            return itemKey;
        if (!string.IsNullOrWhiteSpace(path))
            return WinPath.FileName(path);
        return string.IsNullOrWhiteSpace(title) ? itemKey : title.Trim();
    }

    public static QuarantineSource SourceOf(string kind) => kind switch
    {
        BlockedReviewKinds.ScheduledTask => QuarantineSource.ScheduledTask,
        BlockedReviewKinds.StartupEntry => QuarantineSource.StartupEntry,
        _ => QuarantineSource.HeldChange,
    };

    public static GuardKind StoreKind(string kind)
    {
        if (kind == BlockedReviewKinds.ScheduledTask)
            return GuardKind.ScheduledTasks;
        if (kind == BlockedReviewKinds.StartupEntry)
            return GuardKind.StartupEntries;
        if (Enum.TryParse<GuardKind>(kind, out var parsed))
            return parsed;
        return GuardKind.BlockedPrograms;
    }

    /// <summary>Opens a review when the person is asked. The same open item is updated, not duplicated.</summary>
    public static BlockedReview Open(List<BlockedReview> reviews, BlockedReview incoming, DateTimeOffset now)
    {
        var existing = reviews.FirstOrDefault(item => item.NeedsAttention && item.ItemKey.Equals(incoming.ItemKey, StringComparison.OrdinalIgnoreCase));
        if (existing is not null)
        {
            existing.LastAt = now;
            existing.Count++;
            existing.Title = incoming.Title.Length > 0 ? incoming.Title : existing.Title;
            if (!string.IsNullOrWhiteSpace(incoming.Path))
                existing.Path = incoming.Path;
            if (incoming.Details.Length > 0)
                existing.Details = Cap(incoming.Details);
            if (incoming.ItemName.Length > 0)
                existing.ItemName = incoming.ItemName;
            return existing;
        }

        incoming.AskedAt = now;
        incoming.LastAt = now;
        incoming.NeedsAttention = true;
        incoming.Outcome = BlockedReviewOutcome.Waiting;
        incoming.Answer = null;
        incoming.Details = Cap(incoming.Details);
        reviews.Add(incoming);
        Trim(reviews);
        return incoming;
    }

    /// <summary>The question timed out, the window was closed, or nobody was there. The change stays blocked and still needs the person.</summary>
    public static bool NoteMiss(List<BlockedReview> reviews, string id, string? reason, DateTimeOffset now)
    {
        var item = reviews.FirstOrDefault(review => review.Id == id);
        if (item is null)
            return false;
        item.Outcome = BlockedReviewOutcome.Miss(reason);
        item.LastAt = now;
        item.NeedsAttention = true;
        item.Answer = null;
        item.AnsweredAt = null;
        if (!string.IsNullOrWhiteSpace(reason))
        {
            var line = reason.Trim();
            if (!item.Details.Contains(line, StringComparison.Ordinal))
                item.Details = Cap(item.Details + "\r\n\r\n" + line);
        }

        return true;
    }

    /// <summary>
    /// A later finding reused an earlier miss (or an earlier Block) without asking again.
    /// Each item still gets its own row.
    /// </summary>
    public static BlockedReview NoteSibling(List<BlockedReview> reviews, BlockedReview incoming, string outcome, DateTimeOffset now)
    {
        var existing = reviews.FirstOrDefault(item => item.ItemKey.Equals(incoming.ItemKey, StringComparison.OrdinalIgnoreCase) && item.NeedsAttention);
        if (existing is not null)
        {
            existing.LastAt = now;
            existing.Count++;
            existing.Outcome = outcome;
            existing.NeedsAttention = BlockedReviewOutcome.NeedsAttention(outcome);
            if (incoming.Details.Length > 0 && !existing.Details.Contains(incoming.Details, StringComparison.Ordinal))
                existing.Details = Cap(existing.Details + "\r\n\r\n" + incoming.Details);
            return existing;
        }

        incoming.AskedAt = now;
        incoming.LastAt = now;
        incoming.Outcome = outcome;
        incoming.NeedsAttention = BlockedReviewOutcome.NeedsAttention(outcome);
        incoming.Answer = incoming.NeedsAttention ? null : QuarantineActions.KeepBlocked;
        incoming.AnsweredAt = incoming.NeedsAttention ? null : now;
        incoming.Details = Cap(incoming.Details);
        reviews.Add(incoming);
        Trim(reviews);
        return incoming;
    }

    public static bool Answer(List<BlockedReview> reviews, string id, string action, DateTimeOffset now)
    {
        var item = reviews.FirstOrDefault(review => review.Id == id);
        if (item is null)
            return false;
        Apply(item, action, now);
        return true;
    }

    /// <summary>Resolves every open review for this item. Closing a window does not call this.</summary>
    public static bool AnswerItem(List<BlockedReview> reviews, string itemKey, string action, DateTimeOffset now)
    {
        var found = false;
        foreach (var item in reviews.Where(review => review.NeedsAttention && review.ItemKey.Equals(itemKey, StringComparison.OrdinalIgnoreCase)))
        {
            Apply(item, action, now);
            found = true;
        }

        return found;
    }

    public static List<BlockedReview> Attention(IEnumerable<BlockedReview> reviews) =>
        reviews.Where(review => review.NeedsAttention).OrderByDescending(review => review.LastAt).ToList();

    public static string StatusOf(BlockedReview review) => review.Outcome switch
    {
        BlockedReviewOutcome.Waiting => QuarantineStatus.Waiting,
        BlockedReviewOutcome.TimedOut => QuarantineStatus.TimedOut,
        BlockedReviewOutcome.Unanswered => QuarantineStatus.Unanswered,
        BlockedReviewOutcome.KeptBlocked => QuarantineStatus.Blocked,
        BlockedReviewOutcome.Allowed => QuarantineStatus.Allowed,
        BlockedReviewOutcome.AllowedOnce => QuarantineStatus.AllowedOnce,
        _ => review.NeedsAttention ? QuarantineStatus.Unanswered : QuarantineStatus.Blocked,
    };

    public static QuarantineEntry ToEntry(BlockedReview review)
    {
        var source = SourceOf(review.Kind);
        var status = StatusOf(review);
        var name = review.ItemName.Length > 0 ? review.ItemName : review.Title;
        var what = source switch
        {
            QuarantineSource.ScheduledTask => "Scheduled task: " + name,
            QuarantineSource.StartupEntry => "Startup entry: " + name,
            QuarantineSource.HeldChange => "Blocked: " + name,
            _ => name,
        };
        return new QuarantineEntry
        {
            Id = "review:" + review.Id,
            Source = source,
            When = review.LastAt == default ? review.AskedAt : review.LastAt,
            What = what,
            Path = string.IsNullOrWhiteSpace(review.Path) ? review.ItemKey : review.Path!,
            Reason = ReasonText(review),
            DecidedBy = review.NeedsAttention ? "Not decided yet" : "You",
            Status = status,
            Count = Math.Max(1, review.Count),
            IsThreat = false,
            Actions = QuarantineRules.Offered(source, status),
        };
    }

    public static string ReasonText(BlockedReview review)
    {
        var when = (review.LastAt == default ? review.AskedAt : review.LastAt).ToString("yyyy-MM-dd HH:mm:ss zzz");
        var linked = string.IsNullOrWhiteSpace(review.Path) ? "" : "\r\nLinked program: " + review.Path;
        return review.Outcome + " at " + when + "." + linked + (review.Details.Length == 0 ? "" : "\r\n\r\n" + review.Details);
    }

    private static void Apply(BlockedReview item, string action, DateTimeOffset now)
    {
        item.Answer = action;
        item.AnsweredAt = now;
        item.LastAt = now;
        item.NeedsAttention = false;
        item.Outcome = action switch
        {
            QuarantineActions.Allow => BlockedReviewOutcome.Allowed,
            QuarantineActions.AllowOnce => BlockedReviewOutcome.AllowedOnce,
            QuarantineActions.KeepBlocked or "block" => BlockedReviewOutcome.KeptBlocked,
            _ => item.Outcome,
        };
    }

    private static string Cap(string? text)
    {
        var value = text ?? "";
        return value.Length <= MaxDetails ? value : value[..MaxDetails];
    }

    private static void Trim(List<BlockedReview> reviews)
    {
        var surplus = reviews.Count - MaxKept;
        if (surplus <= 0)
            return;
        foreach (var old in reviews.Where(item => !item.NeedsAttention).OrderBy(item => item.AnsweredAt).Take(surplus).ToList())
            reviews.Remove(old);
    }
}
