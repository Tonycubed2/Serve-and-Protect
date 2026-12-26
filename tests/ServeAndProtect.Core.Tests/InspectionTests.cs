using Xunit;

namespace ServeAndProtect.Core.Tests;

public class InspectionTests
{
    private static string App(params string[] parts) => File.ReadAllText(Path.Combine(new[] { Repo.Root(), "src", "ServeAndProtect.App" }.Concat(parts).ToArray())).Replace("\r\n", "\n", StringComparison.Ordinal);

    private static QuarantineEntry Row(string id, QuarantineSource source, string path, string status, int minutesAgo, string? threat = null, bool isThreat = false) => new()
    {
        Id = id,
        Source = source,
        Path = path,
        Status = status,
        ThreatName = threat,
        IsThreat = isThreat,
        When = new DateTimeOffset(2026, 12, 16, 23, 0, 0, TimeSpan.FromHours(-5)).AddMinutes(-minutesAgo),
        Actions = QuarantineRules.Offered(source, status),
    };

    private static List<QuarantineEntry> Entries() => new()
    {
        Row("q:svc1", QuarantineSource.Service, "\"C:\\Program Files (x86)\\LogMeIn\\x64\\LMIGuardianSvc.exe\"  [Automatic]", QuarantineStatus.Allowed, 40),
        Row("q:run1", QuarantineSource.StartupEntry, "HKLM|SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce|{E39956A1}", QuarantineStatus.Allowed, 38),
        Row("def:1", QuarantineSource.DefenderThreat, @"C:\Users\tony\Downloads\Bloodborne [FitGirl Repack]\setup.exe", QuarantineStatus.DefenderQuarantined, 10, "Trojan:Win32/Yomal!rfn", true),
        Row("def:2", QuarantineSource.DefenderThreat, @"F:\vodka\vodka-launcher.exe", QuarantineStatus.DefenderQuarantined, 5, "Trojan:Win32/Wacatac.H!ml", true),
        Row("undo:j1", QuarantineSource.WaitingInstall, @"C:\Steam\steamapps\common\Game\game.exe", QuarantineStatus.Waiting, 20),
    };

    // ---------- Paths in a notice ----------

    [Fact]
    public void PathsAreReadFromDefenderPathLinesAndBarePaths()
    {
        var body = "Microsoft Defender detected malware.\r\nThreat: Trojan:Win32/Yomal!rfn\r\nPath: file:_C:\\Users\\tony\\Downloads\\Bloodborne [FitGirl Repack]\\setup.exe\r\nEvent: 1116";
        Assert.Equal(new[] { @"C:\Users\tony\Downloads\Bloodborne [FitGirl Repack]\setup.exe" }, NoticeRouter.PathsIn(body));
        var container = "Path: containerfile:_C:\\Users\\tony\\Downloads\\Bloodborne [FitGirl Repack].rar; file:_C:\\Users\\tony\\Downloads\\Bloodborne [FitGirl Repack]\\setup.exe";
        Assert.Contains(@"C:\Users\tony\Downloads\Bloodborne [FitGirl Repack]\setup.exe", NoticeRouter.PathsIn(container));
        Assert.Contains(@"F:\vodka\vodka-launcher.exe", NoticeRouter.PathsIn("Process: F:\\vodka\\vodka-launcher.exe"));
        Assert.Empty(NoticeRouter.PathsIn("nothing here"));
    }

    // ---------- Notice click routing ----------

    [Fact]
    public void ADefenderNoticeOpensTheMatchingDefenderItem()
    {
        var body = "Threat: Trojan:Win32/Yomal!rfn\r\nPath: file:_C:\\Users\\tony\\Downloads\\Bloodborne [FitGirl Repack]\\setup.exe\r\nEvent: 1116";
        var target = NoticeRouter.Resolve("Defender found malware", body, Entries());
        Assert.Equal("def:1", target.EntryId);
        Assert.True(target.HasItem);
    }

    [Fact]
    public void ANoticeNamesTheNewestMatchingRow()
    {
        var entries = Entries();
        entries.Add(Row("def:3", QuarantineSource.DefenderThreat, @"F:\vodka\vodka-launcher.exe", QuarantineStatus.DefenderQuarantined, 1, "Trojan:Win32/Wacatac.H!ml", true));
        var target = NoticeRouter.Resolve("Defender found malware", "Path: file:_F:\\vodka\\vodka-launcher.exe", entries);
        Assert.Equal("def:3", target.EntryId);
    }

    [Fact]
    public void AServiceNoticeMatchesTheRowWhoseValueContainsTheProgramPath()
    {
        var target = NoticeRouter.Resolve("New windows service", "A Windows service was added: LMIGuardianSvc \"C:\\Program Files (x86)\\LogMeIn\\x64\\LMIGuardianSvc.exe\"", Entries());
        Assert.Equal("q:svc1", target.EntryId);
    }

    [Fact]
    public void AnUndoNoticeWithAJournalIdOpensThatInstallQuestion()
    {
        var target = NoticeRouter.Resolve("Undo this install?", "", Entries(), "j1");
        Assert.Equal("undo:j1", target.EntryId);
        Assert.Equal("j1", target.JournalId);
    }

    [Fact]
    public void ANoticeWithNoMatchingItemStillOpensTheExaminationWithItsText()
    {
        var target = NoticeRouter.Resolve("Update available", "Version 0.5.11 is ready.", Entries());
        Assert.Null(target.EntryId);
        Assert.False(target.HasItem);
        Assert.Equal("Update available", target.Title);
        Assert.Equal("Version 0.5.11 is ready.", target.Body);
    }

    [Fact]
    public void RelatedRowsAreTheOtherRowsAboutTheSameFile()
    {
        var entries = Entries();
        entries.Add(Row("def:9", QuarantineSource.DefenderThreat, @"f:\VODKA\vodka-launcher.exe", QuarantineStatus.DefenderRestored, 2, "Trojan:Win32/Wacatac.H!ml"));
        var related = NoticeRouter.Related(entries.Single(item => item.Id == "def:2"), entries);
        Assert.Equal(new[] { "def:9" }, related.Select(item => item.Id));
    }

    // ---------- Severity and actions ----------

    [Fact]
    public void ThreatsAreRedAndWaitingQuestionsAreWarnings()
    {
        var entries = Entries();
        Assert.Equal(InspectionPresenter.Severity.Danger, InspectionPresenter.SeverityOf(entries.Single(item => item.Id == "def:1"), ""));
        Assert.Equal(InspectionPresenter.Severity.Warning, InspectionPresenter.SeverityOf(entries.Single(item => item.Id == "undo:j1"), ""));
        Assert.Equal(InspectionPresenter.Severity.Info, InspectionPresenter.SeverityOf(entries.Single(item => item.Id == "q:svc1"), ""));
        Assert.Equal(InspectionPresenter.Severity.Warning, InspectionPresenter.SeverityOf(null, "Defender found malware"));
        Assert.Equal("THREAT", InspectionPresenter.SeverityText(InspectionPresenter.Severity.Danger));
    }

    [Fact]
    public void ActionsFollowTheItemTypeAndAlwaysEndWithLeaveAlone()
    {
        var entries = Entries();
        var defender = InspectionPresenter.ActionsFor(entries.Single(item => item.Id == "def:1"), fileExists: false, fileDeletable: false);
        Assert.Contains(InspectAction.Allow, defender);
        Assert.Contains(InspectAction.Ban, defender);
        Assert.DoesNotContain(InspectAction.DeleteFile, defender);
        Assert.Equal(InspectAction.LeaveAlone, defender[^1]);
        Assert.Equal("Restore from Defender", InspectAction.Label(InspectAction.Allow, QuarantineSource.DefenderThreat));
        Assert.Equal("Allow and remember", InspectAction.Label(InspectAction.Allow, QuarantineSource.StartupEntry));

        var undo = InspectionPresenter.ActionsFor(entries.Single(item => item.Id == "undo:j1"), fileExists: true, fileDeletable: true);
        Assert.Equal(new[] { InspectAction.UndoInstall, InspectAction.KeepInstall, InspectAction.LeaveAlone }, undo);

        var withFile = InspectionPresenter.ActionsFor(entries.Single(item => item.Id == "def:1"), fileExists: true, fileDeletable: true);
        Assert.Contains(InspectAction.DeleteFile, withFile);
        var protectedFile = InspectionPresenter.ActionsFor(entries.Single(item => item.Id == "def:1"), fileExists: true, fileDeletable: false);
        Assert.DoesNotContain(InspectAction.DeleteFile, protectedFile);

        var allowed = InspectionPresenter.ActionsFor(entries.Single(item => item.Id == "q:svc1"), fileExists: false, fileDeletable: false);
        Assert.Equal(new[] { InspectAction.LeaveAlone }, allowed);

        var noticeOnly = InspectionPresenter.ActionsFor(null, fileExists: false, fileDeletable: false);
        Assert.Equal(new[] { InspectAction.LeaveAlone }, noticeOnly);
        Assert.True(InspectAction.IsDestructive(InspectAction.Ban));
        Assert.False(InspectAction.IsDestructive(InspectAction.Allow));
    }

    [Fact]
    public void ABackupReminderOffersCreateRestorePointAndOtherNoticesDoNot()
    {
        var backup = InspectionPresenter.ActionsFor(null, fileExists: false, fileDeletable: false, "Backup reminder", "Weekly backup reminder. No restore point was found.");
        Assert.Equal(new[] { InspectAction.CreateRestorePoint, InspectAction.LeaveAlone }, backup);
        Assert.Equal("Create restore point", InspectAction.Label(InspectAction.CreateRestorePoint, QuarantineSource.Setting));
        var malware = InspectionPresenter.ActionsFor(null, fileExists: false, fileDeletable: false, "Defender found malware", "Threat: example");
        Assert.Equal(new[] { InspectAction.LeaveAlone }, malware);
        Assert.DoesNotContain(InspectAction.CreateRestorePoint, malware);
        var update = InspectionPresenter.ActionsFor(null, fileExists: false, fileDeletable: false, "Update available", "Version 0.5.17 is ready.");
        Assert.DoesNotContain(InspectAction.CreateRestorePoint, update);
    }

    // ---------- File facts text and VirusTotal ----------

    [Fact]
    public void FileFactsAreShownInPlainLines()
    {
        Assert.Contains("No file is named", InspectionPresenter.FileText(null), StringComparison.Ordinal);
        var missing = InspectionPresenter.FileText(new FileFacts { Path = @"C:\x\setup.exe", Exists = false });
        Assert.Contains("On disk: no", missing, StringComparison.Ordinal);
        var facts = new FileFacts { Path = @"C:\x\a.exe", Exists = true, Size = 2048, Sha256 = new string('a', 64), SignatureValid = true, Publisher = "Contoso" };
        var text = InspectionPresenter.FileText(facts);
        Assert.Contains("Size: 2 KB", text, StringComparison.Ordinal);
        Assert.Contains("SHA-256: " + new string('a', 64), text, StringComparison.Ordinal);
        Assert.Contains("valid, signed by Contoso", text, StringComparison.Ordinal);
        Assert.Equal("5 MB", InspectionPresenter.SizeText(5 * 1024 * 1024));
    }

    [Fact]
    public void VirusTotalLinkNeedsARealSha256()
    {
        Assert.Equal("https://www.virustotal.com/gui/file/" + new string('a', 64), InspectionPresenter.VirusTotalUrl(new string('A', 64)));
        Assert.Null(InspectionPresenter.VirusTotalUrl(null));
        Assert.Null(InspectionPresenter.VirusTotalUrl("abc"));
        Assert.Null(InspectionPresenter.VirusTotalUrl(new string('z', 64)));
    }

    // ---------- AI prompt and answer ----------

    [Fact]
    public void TheAiPromptCarriesTheItemFactsAndAsksForRiskAndARecommendation()
    {
        var report = new InspectionReport
        {
            Entry = Entries().Single(item => item.Id == "def:1"),
            Title = "setup.exe - Trojan:Win32/Yomal!rfn",
            File = new FileFacts { Path = @"C:\Users\tony\Downloads\Bloodborne [FitGirl Repack]\setup.exe", Exists = false },
            AiDecision = "AI blocked it",
        };
        report.Entry.What = "setup.exe - Trojan:Win32/Yomal!rfn";
        report.Entry.Reason = "Windows Defender detected Trojan:Win32/Yomal!rfn.";
        var prompt = InspectionAi.Prompt(report);
        Assert.Contains("setup.exe - Trojan:Win32/Yomal!rfn", prompt, StringComparison.Ordinal);
        Assert.Contains("Windows Defender detection", prompt, StringComparison.Ordinal);
        Assert.Contains("On disk: no", prompt, StringComparison.Ordinal);
        Assert.Contains("Earlier AI decision: AI blocked it", prompt, StringComparison.Ordinal);
        Assert.Contains("Risk:", InspectionAi.System, StringComparison.Ordinal);
        Assert.Contains("Recommended action:", InspectionAi.System, StringComparison.Ordinal);
        Assert.True(prompt.Length < 9500);
    }

    [Theory]
    [InlineData("Risk: High\r\nWhat it likely is: a trojan", "High")]
    [InlineData("**Risk:** low", "Low")]
    [InlineData("Risk - Moderate", "Medium")]
    [InlineData("Risk: Critical", "High")]
    [InlineData("No risk level given", null)]
    [InlineData("", null)]
    public void TheRiskLevelIsReadFromTheAnswer(string answer, string? expected) => Assert.Equal(expected, InspectionAi.RiskOf(answer));

    // ---------- Wiring in the app ----------

    [Fact]
    public void ClickingANoticeOpensTheExaminationAndTheNoticeSaysSo()
    {
        var toast = App("Ui", "ToastForm.cs");
        Assert.Contains("control.MouseClick += (_, e) =>", toast, StringComparison.Ordinal);
        Assert.Contains("Click to inspect", toast, StringComparison.Ordinal);
        Assert.Contains("Cursors.Hand", toast, StringComparison.Ordinal);
        Assert.Contains("foreach (var control in new Control[] { this, _heading, _text, _hint })", toast, StringComparison.Ordinal);
        // Dismiss and the other buttons keep their own click; they are not in the inspect list.
        Assert.DoesNotContain("_buttons })", toast, StringComparison.Ordinal);
        var tray = App("Ui", "TrayApplicationContext.cs");
        Assert.Contains("ExaminationForm.Open(null, _guard, new InspectRequest(null, noticeTitle, noticeBody, null, null))", tray, StringComparison.Ordinal);
        Assert.Contains("ExaminationForm.Open(null, _guard, new InspectRequest(null, notice.Title, notice.Body, null, null))", tray, StringComparison.Ordinal);
    }

    [Fact]
    public void QuarantineOpensTheSameWindowOnDoubleClickEnterTheButtonAndTheMenu()
    {
        var form = App("Ui", "QuarantineForm.cs");
        Assert.Contains("_list.DoubleClick += (_, _) => InspectSelected();", form, StringComparison.Ordinal);
        Assert.Contains("e.KeyCode == Keys.Enter", form, StringComparison.Ordinal);
        Assert.Contains("_inspect.Click += (_, _) => InspectSelected();", form, StringComparison.Ordinal);
        Assert.Contains("Inspect (Surgery Room)…", form, StringComparison.Ordinal);
        Assert.Contains("ExaminationForm.Open(this, _guard, new InspectRequest(entry.Id, null, null, null, null), Reload);", form, StringComparison.Ordinal);
    }

    [Fact]
    public void TheExaminationWindowHasTheToolsAiAndActionsAndRefreshesQuarantine()
    {
        var form = App("Ui", "ExaminationForm.cs");
        foreach (var piece in new[] { "Open folder", "Copy path", "Copy SHA-256", "Check on VirusTotal", "Refresh", "Ask AI to analyze", "Changed?.Invoke();", "InspectAction.LeaveAlone", "InspectAction.CreateRestorePoint", "RestorePointPrompt.CreateAsync", "_guard.InspectDelete(", "QuarantineRules.DefenderWarning(entry)" })
            Assert.Contains(piece, form, StringComparison.Ordinal);
        var engine = App("GuardEngine.Inspect.cs");
        Assert.Contains("QuarantineRules.SafeToDelete(", engine, StringComparison.Ordinal);
        Assert.Contains("CreateRestorePoint()", engine, StringComparison.Ordinal);
        var prompt = App("Ui", "PromptForm.cs");
        Assert.Contains("BackupReminder.IsNotice(title, body)", prompt, StringComparison.Ordinal);
        Assert.Contains("RestorePointCreation.ButtonText", prompt, StringComparison.Ordinal);
        var tray = App("Ui", "TrayApplicationContext.cs");
        Assert.Contains("CreateRestorePointFromNoticeAsync", tray, StringComparison.Ordinal);
        var host = File.ReadAllText(Path.Combine(Repo.Root(), "src", "ServeAndProtect.App", "ServiceHost.cs"));
        Assert.Contains("IpcTypes.RestorePointCreate", host, StringComparison.Ordinal);
        var client = File.ReadAllText(Path.Combine(Repo.Root(), "src", "ServeAndProtect.App", "ServiceClient.cs"));
        Assert.Contains("IpcTypes.RestorePointCreate", client, StringComparison.Ordinal);
    }

    [Fact]
    public void TheAlertDialogAndTheOtherQuestionWindowsOpenTheExaminationWindow()
    {
        var prompt = App("Ui", "PromptForm.cs");
        Assert.Contains("internal const string InspectText = \"Inspect (Surgery Room)…\";", prompt, StringComparison.Ordinal);
        Assert.Contains("inspectButton.Click += (_, _) => Inspect();", prompt, StringComparison.Ordinal);
        Assert.Contains("ExaminationForm.Open(null, guard, new InspectRequest(null, _title, _body, null, null));", prompt, StringComparison.Ordinal);
        // The finding question gets the same button, and looking closer does not answer it.
        Assert.Contains("var buttons = Theme.ButtonRow(block, allow, trust, inspect);", prompt, StringComparison.Ordinal);
        Assert.Contains("ExaminationForm.Open(this, guard, new InspectRequest(null, request.Title, request.Details, null, null));", prompt, StringComparison.Ordinal);
        var tray = App("Ui", "TrayApplicationContext.cs");
        Assert.Contains("AlertForm.Guard = _guard;", tray, StringComparison.Ordinal);
        var undo = App("Ui", "UndoOfferForm.cs");
        Assert.Contains("Theme.ButtonRow(_undo, _keep, _show, _inspect, _openLater)", undo, StringComparison.Ordinal);
        Assert.Contains("new InspectRequest(\"undo:\" + _offer.JournalId, null, null, null, _offer.JournalId)", undo, StringComparison.Ordinal);
    }
}
