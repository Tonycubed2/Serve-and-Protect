using ServeAndProtect;
using ServeAndProtect.Core;
#if WINDOWS
using System.Reflection;
using Xunit;

namespace ServeAndProtect.App.UiTests;

public class ExaminationLayoutUiTests
{
    private sealed class StubGuard : IGuardControl, IGuardMonitor
    {
        public UserConfig Config { get; } = new();
        public GuardStatus Status { get; } = new();
        public bool? TamperProtected => true;
        public IGuardMonitor Guards => this;
        public bool ProtectionRunning => true;
        public void UpdateCheckedPrograms(IReadOnlyList<string> paths) { }
        public string OverrideAiDecision(string decisionId, string action) => "";
        public QuarantineListBody QuarantineList() => new(new List<QuarantineEntry>(), null);
        public InspectionReport Inspect(InspectRequest request) =>
            BackupReminder.IsNotice(request.Title, request.Body) ? BackupReport() : MalwareReport();
        public QuarantineActReply InspectDelete(string entryId) => new(new List<QuarantineResult>());
        public RestorePointReply CreateRestorePoint() => RestorePointCreation.Created();
        public QuarantineActReply QuarantineAct(IReadOnlyList<string> ids, string action, IReadOnlyList<string>? confirmedThreats) => new(new List<QuarantineResult>());
        public List<PendingUndoOffer> UndoWaiting() => new();
        public List<BlockedReview> ReviewsWaiting() => new();
        public QuarantineActReply UndoAnswer(string journalId, string action) => new(new List<QuarantineResult>());
        public IReadOnlyList<GuardItem>? Read(GuardKind kind) => Array.Empty<GuardItem>();
        public string StatusOf(GuardItem item) => "";
        public IReadOnlyList<GuardEventRecord> Events(GuardKind kind) => Array.Empty<GuardEventRecord>();
        public void RestoreFromWindow(QuarantineRecord record) { }
        public void RunOwnChange(GuardKind kind, Action change) => change();
        public void RequestRecoveryCheck() { }
    }

    private static InspectionReport BackupReport() => new()
    {
        Title = "Backup reminder",
        NoticeBody = "Weekly backup reminder. No restore point was found. File History is not set up. Restore points are not a backup: copy important files to an external drive you unplug afterwards, or to a cloud service with version history.",
        Actions = InspectionPresenter.ActionsFor(null, false, false, "Backup reminder", "Weekly backup reminder. No restore point was found."),
        Raw = "Notice title: Backup reminder",
    };

    private static InspectionReport MalwareReport() => new()
    {
        Title = "Defender found malware",
        NoticeBody = "Microsoft Defender detected malware.",
        Actions = InspectionPresenter.ActionsFor(null, false, false, "Defender found malware", "Microsoft Defender detected malware."),
        Raw = "Notice title: Defender found malware",
    };

    private static ExaminationForm Make(InspectionReport report)
    {
        var form = new ExaminationForm(new StubGuard(), new InspectRequest(null, report.Title, report.NoticeBody, null, null));
        _ = form.Handle;
        form.ApplyReportForTest(report);
        form.PerformLayout();
        return form;
    }

    private static IEnumerable<Control> Descendants(Control parent)
    {
        foreach (Control child in parent.Controls)
        {
            yield return child;
            foreach (var inner in Descendants(child))
                yield return inner;
        }
    }

    private static Rectangle InForm(Form form, Control control)
    {
        var bounds = control.Bounds;
        for (Control? parent = control.Parent; parent is not null && parent != form; parent = parent.Parent)
            bounds.Offset(parent.Left, parent.Top);
        return bounds;
    }

    private static bool DesignedVisible(Control control)
    {
        for (Control? c = control; c is not null && c is not Form; c = c.Parent)
        {
            if (!(bool)typeof(Control).GetMethod("GetState", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(c, new object[] { 2 })!)
                return false;
        }

        return true;
    }

    private static void ScaleLike(Form form, int dpi)
    {
        _ = form.Handle;
        form.PerformLayout();
        if (dpi == 96)
            return;
        var factor = dpi / 96f;
        var fonts = Descendants(form).Select(c => (Control: c, Font: c.Font)).ToList();
        form.Font = new Font(form.Font.FontFamily, form.Font.Size * factor, form.Font.Style);
        foreach (var (control, font) in fonts)
            control.Font = new Font(font.FontFamily, font.Size * factor, font.Style);
        form.ClientSize = new Size((int)Math.Round(form.ClientSize.Width * factor), (int)Math.Round(form.ClientSize.Height * factor));
        form.PerformLayout();
    }

    private static void AssertButtonsFit(Form form, int dpi)
    {
        form.PerformLayout();
        var client = form.ClientRectangle;
        var buttons = Descendants(form).OfType<Button>().Where(c => DesignedVisible(c) && c.Width > 0 && c.Height > 0).ToList();
        Assert.NotEmpty(buttons);
        foreach (var button in buttons)
        {
            Assert.True(client.Contains(InForm(form, button)), $"{button.Text} {InForm(form, button)} is outside {client} at {dpi} dpi");
        }

        for (var i = 0; i < buttons.Count; i++)
            for (var j = i + 1; j < buttons.Count; j++)
                Assert.False(InForm(form, buttons[i]).IntersectsWith(InForm(form, buttons[j])), $"{buttons[i].Text} overlaps {buttons[j].Text} at {dpi} dpi");
    }

    [Theory]
    [InlineData(96)]
    [InlineData(144)]
    [InlineData(192)]
    [InlineData(240)]
    public void TheBackupReminderExaminationWindowHasACreateRestorePointButtonThatFits(int dpi)
    {
        using var form = Make(BackupReport());
        ScaleLike(form, dpi);
        AssertButtonsFit(form, dpi);
        var buttons = Descendants(form).OfType<Button>().Select(b => b.Text).ToList();
        Assert.Contains("Create restore point", buttons);
        Assert.Contains("Leave alone", buttons);
        Assert.Contains("Ask AI to analyze", buttons);
    }

    [Theory]
    [InlineData(96)]
    [InlineData(240)]
    public void AMalwareExaminationWindowDoesNotOfferCreateRestorePoint(int dpi)
    {
        using var form = Make(MalwareReport());
        ScaleLike(form, dpi);
        AssertButtonsFit(form, dpi);
        Assert.DoesNotContain(Descendants(form).OfType<Button>(), b => b.Text == "Create restore point");
        Assert.Contains(Descendants(form).OfType<Button>(), b => b.Text == "Leave alone");
    }
}
#endif
