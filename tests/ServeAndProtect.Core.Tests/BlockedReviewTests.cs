using System.Text.Json;
using Xunit;

namespace ServeAndProtect.Core.Tests;

public class BlockedReviewTests
{
    private static string App(params string[] parts) =>
        File.ReadAllText(Path.Combine(new[] { Repo.Root(), "src", "ServeAndProtect.App" }.Concat(parts).ToArray())).Replace("\r\n", "\n", StringComparison.Ordinal);

    private static string Between(string text, string start, string end)
    {
        var from = text.IndexOf(start, StringComparison.Ordinal);
        Assert.True(from >= 0, "missing: " + start);
        var to = text.IndexOf(end, from + start.Length, StringComparison.Ordinal);
        Assert.True(to > from, "missing: " + end);
        return text[from..to];
    }

    private static readonly DateTimeOffset AskedAt = new(2026, 12, 28, 5, 54, 16, TimeSpan.FromHours(-5));

    private const string TaskName = @"\SoftLanding\S-1-5-21-1-1105\ActionCenterDeferralTask-{3f4e3635-d36c-4c2c-9a70-a815e57aa3e0}";
    private const string LinkedProgram = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";

    private static BlockedReview ScheduledTask() => new()
    {
        Kind = BlockedReviewKinds.ScheduledTask,
        ItemKey = TaskName,
        Title = "Scheduled task added",
        ItemName = TaskName,
        Path = LinkedProgram,
        Details = "Task: " + TaskName + "\r\nRuns: " + LinkedProgram,
    };

    private static BlockedReview ProcessBlock() => new()
    {
        Kind = BlockedReviewKinds.Process,
        ItemKey = "path:" + @"C:\Tools\setup.exe",
        Title = "New program file",
        ItemName = "setup.exe",
        Path = @"C:\Tools\setup.exe",
        Details = "It wrote a program file.",
    };

    private static BlockedReview StartupBlock() => new()
    {
        Kind = BlockedReviewKinds.StartupEntry,
        ItemKey = @"HKCU|Software\Microsoft\Windows\CurrentVersion\Run|Example",
        Title = "Startup entry",
        ItemName = "Example",
        Path = @"C:\Tools\setup.exe",
        Details = "It added a startup entry.",
    };

    [Fact]
    public void ATimedOutQuestionSurvivesReloadAndStaysFrontAndCenterUntilReviewed()
    {
        var reviews = new List<BlockedReview>();
        var open = BlockedReviews.Open(reviews, ScheduledTask(), AskedAt);
        Assert.Equal(BlockedReviewOutcome.Waiting, open.Outcome);
        Assert.True(open.NeedsAttention);

        Assert.True(BlockedReviews.NoteMiss(reviews, open.Id, "A task was canceled.", AskedAt.AddMinutes(15)));
        var saved = JsonSerializer.Serialize(reviews);
        var loaded = JsonSerializer.Deserialize<List<BlockedReview>>(saved)!;
        var attention = BlockedReviews.Attention(loaded);
        Assert.Single(attention);
        var missed = attention[0];
        Assert.Equal(BlockedReviewOutcome.TimedOut, missed.Outcome);
        Assert.Equal(QuarantineStatus.TimedOut, missed.Outcome);
        Assert.Contains("ActionCenterDeferralTask", missed.ItemKey, StringComparison.Ordinal);
        Assert.Equal(LinkedProgram, missed.Path);
        Assert.Contains("A task was canceled.", missed.Details, StringComparison.Ordinal);
        Assert.Equal(AskedAt, missed.AskedAt);

        var entry = BlockedReviews.ToEntry(missed);
        Assert.Equal(QuarantineSource.ScheduledTask, entry.Source);
        Assert.Equal(QuarantineStatus.TimedOut, entry.Status);
        Assert.Equal(LinkedProgram, entry.Path);
        Assert.Contains("ActionCenterDeferralTask", entry.What, StringComparison.Ordinal);
        Assert.Equal("Not decided yet", entry.DecidedBy);
        Assert.Equal(new[] { QuarantineActions.Allow, QuarantineActions.AllowOnce, QuarantineActions.KeepBlocked }, entry.Actions);
        Assert.DoesNotContain(QuarantineActions.Ban, entry.Actions);

        Assert.Equal(new[] { entry.Id }, QuarantineView.Apply(new[] { entry }, QuarantineFilter.ThreatsOnly).Select(item => item.Id));
        Assert.Equal(new[] { entry.Id }, QuarantineView.Apply(new[] { entry }, QuarantineFilter.WaitingForAnswer).Select(item => item.Id));

        // Closing the window, unlocking the PC, or opening the app reads the same list. None of those is an answer.
        Assert.Single(BlockedReviews.Attention(JsonSerializer.Deserialize<List<BlockedReview>>(saved)!));

        Assert.True(BlockedReviews.Answer(loaded, open.Id, QuarantineActions.KeepBlocked, AskedAt.AddHours(4)));
        Assert.Empty(BlockedReviews.Attention(loaded));
        var kept = BlockedReviews.ToEntry(loaded[0]);
        Assert.Equal(QuarantineStatus.Blocked, kept.Status);
        Assert.Equal(new[] { kept.Id }, QuarantineView.Apply(new[] { kept }, QuarantineFilter.ThreatsOnly).Select(item => item.Id));
        Assert.Empty(QuarantineView.Apply(new[] { kept }, QuarantineFilter.WaitingForAnswer));
        Assert.Contains(QuarantineActions.Allow, kept.Actions);
    }

    [Fact]
    public void AClosedWindowAndAMissingTrayAreAlsoKeptUntilThePersonChooses()
    {
        var reviews = new List<BlockedReview>();
        var closed = BlockedReviews.Open(reviews, ProcessBlock(), AskedAt);
        Assert.True(BlockedReviews.NoteMiss(reviews, closed.Id, "The question was closed without an answer.", AskedAt.AddMinutes(1)));
        Assert.Equal(BlockedReviewOutcome.Unanswered, reviews[0].Outcome);

        var missing = BlockedReviews.Open(reviews, StartupBlock(), AskedAt);
        Assert.True(BlockedReviews.NoteMiss(reviews, missing.Id, "No tray icon connected within 5 minutes. The change stays blocked.", AskedAt.AddMinutes(5)));
        Assert.Equal(BlockedReviewOutcome.TimedOut, reviews.Single(item => item.Id == missing.Id).Outcome);

        var shown = QuarantineView.Apply(reviews.Select(BlockedReviews.ToEntry), QuarantineFilter.ThreatsOnly);
        Assert.Equal(2, shown.Count);
        Assert.Contains(shown, item => item.Source == QuarantineSource.HeldChange && item.Path.EndsWith("setup.exe", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(shown, item => item.Source == QuarantineSource.StartupEntry && item.Status == QuarantineStatus.TimedOut);
        var startup = shown.Single(item => item.Source == QuarantineSource.StartupEntry);
        Assert.Contains(QuarantineActions.Allow, startup.Actions);
        Assert.Contains(QuarantineActions.KeepBlocked, startup.Actions);
        Assert.Contains(QuarantineActions.Ban, startup.Actions);
    }

    [Fact]
    public void SiblingTasksEachStayVisibleWhenTheFirstQuestionTimesOut()
    {
        var reviews = new List<BlockedReview>();
        var first = BlockedReviews.Open(reviews, ScheduledTask(), AskedAt);
        BlockedReviews.NoteMiss(reviews, first.Id, "A task was canceled.", AskedAt.AddMinutes(15));
        var sibling = ScheduledTask();
        sibling.ItemKey = TaskName.Replace("ActionCenterDeferralTask", "ActionCenterRefreshForExpirationTask", StringComparison.Ordinal);
        sibling.ItemName = sibling.ItemKey;
        sibling.Details = "Not answered with the question a moment ago. The change stays blocked.";
        BlockedReviews.NoteSibling(reviews, sibling, BlockedReviewOutcome.TimedOut, AskedAt.AddMinutes(15));

        var attention = BlockedReviews.Attention(reviews);
        Assert.Equal(2, attention.Count);
        Assert.All(attention, item => Assert.Equal(BlockedReviewOutcome.TimedOut, item.Outcome));
        Assert.Equal(2, QuarantineView.Apply(attention.Select(BlockedReviews.ToEntry), QuarantineFilter.WaitingForAnswer).Count);

        // The same task asked again updates the open row instead of dropping it.
        var again = ScheduledTask();
        var updated = BlockedReviews.Open(reviews, again, AskedAt.AddMinutes(20));
        Assert.Equal(first.Id, updated.Id);
        Assert.Equal(2, updated.Count);
        Assert.Equal(2, BlockedReviews.Attention(reviews).Count);
    }

    [Fact]
    public void AllowClearsTheWarningAndDropsItOutOfTheDefaultQuarantineView()
    {
        var reviews = new List<BlockedReview>();
        var open = BlockedReviews.Open(reviews, ScheduledTask(), AskedAt);
        BlockedReviews.NoteMiss(reviews, open.Id, "A task was canceled.", AskedAt.AddMinutes(15));
        Assert.True(BlockedReviews.AnswerItem(reviews, TaskName, QuarantineActions.Allow, AskedAt.AddHours(5)));
        Assert.Empty(BlockedReviews.Attention(reviews));
        var entry = BlockedReviews.ToEntry(reviews[0]);
        Assert.Equal(QuarantineStatus.Allowed, entry.Status);
        Assert.Empty(QuarantineView.Apply(new[] { entry }, QuarantineFilter.ThreatsOnly));
        Assert.Equal(new[] { entry.Id }, QuarantineView.Apply(new[] { entry }, QuarantineFilter.Everything).Select(item => item.Id));
        Assert.False(QuarantineRules.AddsToTrust(QuarantineSource.ScheduledTask, QuarantineActions.Allow));
        Assert.False(QuarantineRules.AddsToTrust(QuarantineSource.HeldChange, QuarantineActions.Allow));
    }

    [Fact]
    public void AnExplicitBlockIsRecordedWithoutAskingAgainOnTheNextOpen()
    {
        var reviews = new List<BlockedReview>();
        var open = BlockedReviews.Open(reviews, ProcessBlock(), AskedAt);
        Assert.True(BlockedReviews.Answer(reviews, open.Id, "block", AskedAt.AddSeconds(5)));
        Assert.Empty(BlockedReviews.Attention(reviews));
        var entry = BlockedReviews.ToEntry(reviews[0]);
        Assert.Equal(QuarantineStatus.Blocked, entry.Status);
        Assert.Equal(QuarantineSource.HeldChange, entry.Source);
        Assert.Contains(entry.Id, QuarantineView.Apply(new[] { entry }, QuarantineFilter.ThreatsOnly).Select(item => item.Id));
    }

    [Fact]
    public void TheServiceWritesTheReviewBeforeItShowsTheQuestionAndKeepsAMissedTaskDisabled()
    {
        var engine = App("GuardEngine.cs");
        var person = Between(engine, "private PersonResult AskPerson(", "private void BlockProgram(");
        Assert.True(person.IndexOf("BeginReview(", StringComparison.Ordinal) < person.IndexOf("_ui.Ask(", StringComparison.Ordinal));
        Assert.Contains("MissReview(", person, StringComparison.Ordinal);
        Assert.Contains("request.FailureChoice", person, StringComparison.Ordinal);

        var task = Between(engine, "private void ResolveTask(", "private static string DescribeTask(");
        var disabled = task.IndexOf("HeldReviewNeedsAttention(", StringComparison.Ordinal);
        var delete = task.IndexOf("ScheduledTaskQuery.Delete(", StringComparison.Ordinal);
        Assert.True(disabled >= 0 && delete > disabled, "a missed task must stay disabled instead of being deleted");
        Assert.Contains("disabled until you review it", task, StringComparison.Ordinal);
        var yesNo = Between(engine, "private bool YesNo(", "private void Alert(");
        Assert.True(yesNo.IndexOf("BeginReview(", StringComparison.Ordinal) < yesNo.IndexOf("_ui.YesNo(", StringComparison.Ordinal));
        Assert.Contains("MissReview(", yesNo, StringComparison.Ordinal);

        var quarantine = App("GuardEngine.Quarantine.cs");
        Assert.Contains("BlockedReviews.ToEntry(", quarantine, StringComparison.Ordinal);
        Assert.Contains("reviews.json", quarantine, StringComparison.Ordinal);
        Assert.Contains("QuarantineStore.UpsertHeld(", quarantine, StringComparison.Ordinal);
    }

    [Fact]
    public void OpeningTheAppAndUnlockingReshowsMissedBlocksAndClosingThePromptIsNotAnAnswer()
    {
        var tray = App("Ui", "TrayApplicationContext.cs");
        var main = Between(tray, "private void ShowMain()", "protected override void ExitThreadCore()");
        Assert.Contains("ShowPendingReviews(forceDialogs: true)", main, StringComparison.Ordinal);
        Assert.Contains("SessionSwitch += OnSessionSwitch", tray, StringComparison.Ordinal);
        Assert.Contains("SessionUnlock", tray, StringComparison.Ordinal);
        Assert.Contains("new BlockedReviewForm(", tray, StringComparison.Ordinal);
        Assert.Contains("PromptForm.Expire(", tray, StringComparison.Ordinal);
        Assert.Contains("PromptForm.Activate(", tray, StringComparison.Ordinal);

        var prompt = App("Ui", "PromptForm.cs");
        Assert.Contains("The question was closed without an answer.", prompt, StringComparison.Ordinal);
        Assert.Contains("public PromptAnswer Result", prompt, StringComparison.Ordinal);
        Assert.Contains("_chose", prompt, StringComparison.Ordinal);
        var show = Between(prompt, "public static PromptAnswer ShowPrompt(", "public static bool Activate(");
        Assert.Contains("return form.Result;", show, StringComparison.Ordinal);
        Assert.DoesNotContain("return form.Choice;", show, StringComparison.Ordinal);

        var reviewForm = App("Ui", "BlockedReviewForm.cs");
        Assert.Contains("\"Keep blocked\"", reviewForm, StringComparison.Ordinal);
        Assert.Contains("\"Allow this one time\"", reviewForm, StringComparison.Ordinal);
        Assert.Contains("Closing this window does not answer.", reviewForm, StringComparison.Ordinal);
        Assert.Contains("Theme.ButtonRow(", reviewForm, StringComparison.Ordinal);

        var pipe = App("PipeServer.cs");
        Assert.Contains("was not answered (", pipe, StringComparison.Ordinal);
        Assert.Contains("The change stays blocked.", pipe, StringComparison.Ordinal);
        Assert.Contains("Answered == false", pipe, StringComparison.Ordinal);
    }
}
