using Xunit;

namespace ServeAndProtect.Core.Tests;

public class DefenderQuarantineViewTests
{
    // A Windows checkout has CRLF line endings; the assertions are written with LF.
    private static string App(params string[] parts) => File.ReadAllText(Path.Combine(new[] { Repo.Root(), "src", "ServeAndProtect.App" }.Concat(parts).ToArray())).Replace("\r\n", "\n", StringComparison.Ordinal);

    private static string Between(string text, string start, string end)
    {
        var from = text.IndexOf(start, StringComparison.Ordinal);
        Assert.True(from >= 0, "missing: " + start);
        var to = text.IndexOf(end, from + start.Length, StringComparison.Ordinal);
        Assert.True(to > from, "missing: " + end);
        return text[from..to];
    }

    // ---------- Defender is never an install or a suspect ----------

    private const string MsMpEng = @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe";

    [Theory]
    [InlineData(MsMpEng)]
    [InlineData(@"C:\Program Files\Windows Defender\MpCmdRun.exe")]
    [InlineData(@"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\NisSrv.exe")]
    [InlineData(@"C:\Program Files\Windows Defender Advanced Threat Protection\MsSense.exe")]
    public void DefenderProgramsAreRecognizedByTheirFolder(string path) => Assert.True(DefenderComponents.IsDefenderProgram(path));

    [Theory]
    [InlineData(@"C:\Users\tony\AppData\Local\Temp\MsMpEng.exe")]
    [InlineData(@"F:\vodka\vodka-launcher.exe")]
    [InlineData(@"C:\Users\tony\Downloads\Bloodborne [FitGirl Repack]\setup.exe")]
    [InlineData("")]
    public void ADefenderNameOutsideDefendersFoldersIsNotDefender(string path) => Assert.False(DefenderComponents.IsDefenderProgram(path));

    [Fact]
    public void ADefenderProgramIsAWindowsComponentOnlyWithAValidMicrosoftSignature()
    {
        var signed = new ProcessIdentity(MsMpEng, "AA", "Microsoft Windows Publisher", true, null, false);
        Assert.True(ActivityPolicy.IsWindowsComponent(signed));
        Assert.Equal(ActivityDecision.Allow, ActivityPolicy.Decide(signed, SensitiveAction.InstallerFileDrop));
        Assert.False(ActivityPolicy.IsWindowsComponent(signed with { SignatureValid = false }));
        Assert.False(ActivityPolicy.IsWindowsComponent(signed with { Publisher = "Somebody" }));
    }

    [Fact]
    public void LatestDefenderPlatformFolderIsPickedByVersionNotByName()
    {
        Assert.Equal("4.18.26100.10-0", DefenderComponents.LatestPlatformFolder(new[] { "4.18.26100.4-0", "4.18.26100.10-0", "4.18.2500.1-0", "X86", "junk" }));
        Assert.Null(DefenderComponents.LatestPlatformFolder(new[] { "X86" }));
    }

    [Fact]
    public void TheEngineNeverStartsAnInstallOrBlamesDefender()
    {
        var engine = App("GuardEngine.cs");
        Assert.Contains("DefenderComponents.IsDefenderProgram(path)", Between(engine, "private void StartSession(", "var document = new InstallJournalDocument"), StringComparison.Ordinal);
        Assert.Contains("DefenderComponents.IsDefenderProgram(process.Path)", Between(engine, "private void EnsureSession(", "private sealed record InstallBaseline"), StringComparison.Ordinal);
        Assert.Contains("DefenderComponents.IsDefenderProgram(process.Path)", Between(engine, "private TrackedProcess? RecentCandidate()", "private void EnsureSession("), StringComparison.Ordinal);
        var file = Between(engine, "private void HandleFile(", "private void ScanWindows(");
        Assert.True(file.IndexOf("DefenderComponents.IsDefenderProgram(writer.Path)", StringComparison.Ordinal) < file.IndexOf("ActivityPolicy.Decide(identity, SensitiveAction.InstallerFileDrop)", StringComparison.Ordinal));
    }

    [Fact]
    public void AnUndoQuestionForDefenderMalwareNeedsAnInstallThatTouchedTheFile()
    {
        var engine = App("GuardEngine.cs");
        var scan = Between(engine, "var threatPath = ThreatPathOf(body);", "if (ev.Time > _threatBaseline.Value)");
        Assert.Contains("InstallTouched(threatPath)", scan, StringComparison.Ordinal);
        Assert.Equal(@"C:\a\setup.exe", ThreatPath("Defender found malware\r\nThreat: T\r\nPath: file:_C:\\a\\setup.exe\r\nEvent: 1116"));
    }

    private static string? ThreatPath(string body)
    {
        foreach (var raw in body.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            var line = raw.Trim();
            if (line.StartsWith("Path:", StringComparison.OrdinalIgnoreCase))
                return QuarantineRules.FileOfResource(line["Path:".Length..].Trim())?.Replace(@"\\", @"\", StringComparison.Ordinal);
        }

        return null;
    }

    [Fact]
    public void RecordsThatBlamedDefenderAreCleanedUpAtStart()
    {
        var engine = App("GuardEngine.cs");
        Assert.Contains("_ = Task.Run(PurgeDefenderRecords);", engine, StringComparison.Ordinal);
        var purge = Between(App("GuardEngine.Quarantine.cs"), "private void PurgeDefenderRecords()", "Could not clean up records about Defender");
        foreach (var piece in new[] { "_config.Trusted.RemoveAll", "File.Delete(file)", "offers.RemoveAll", "AiVetter.Remove(" })
            Assert.Contains(piece, purge, StringComparison.Ordinal);
        // The clean-up only deletes our own records; it never touches Defender's folders or settings.
        Assert.DoesNotContain("Remove-MpPreference", purge, StringComparison.Ordinal);
        Assert.DoesNotContain("Set-MpPreference", purge, StringComparison.Ordinal);
    }

    // ---------- Defender restore ----------

    [Fact]
    public void RestoreErrorsAreInPlainWords()
    {
        const string path = @"F:\bloodborne\setup.exe";
        Assert.Equal("Defender restored setup.exe.", DefenderRestoreOutcome.Explain(0, "", true, path));
        Assert.Contains("removed it again right away", DefenderRestoreOutcome.Explain(0, "", false, path), StringComparison.Ordinal);
        Assert.Contains("administrator", DefenderRestoreOutcome.Explain(1, "CmdTool: Failed with hr = 0x80070005.", false, path), StringComparison.Ordinal);
        Assert.Contains("no longer has setup.exe", DefenderRestoreOutcome.Explain(2, "no quarantine item was found", false, path), StringComparison.Ordinal);
        Assert.Contains("does not exist any more", DefenderRestoreOutcome.Explain(2, "hr = 0x80070003", false, path), StringComparison.Ordinal);
        var other = DefenderRestoreOutcome.Explain(7, "something odd", false, path);
        Assert.Contains("code 7", other, StringComparison.Ordinal);
        Assert.Contains("something odd", other, StringComparison.Ordinal);
    }

    [Fact]
    public void TheRealRestoreFailureWasADuplicateKeyAndCannotHappenAgain()
    {
        var source = App("GuardEngine.Quarantine.cs");
        Assert.DoesNotContain("Entries.ToDictionary(", source, StringComparison.Ordinal);
        Assert.Contains("GroupBy(item => item.Id", source, StringComparison.Ordinal);
        // One row per install question, however many times it was raised and answered.
        Assert.Contains("offers.GroupBy(item => item.JournalId", source, StringComparison.Ordinal);
        var offers = new List<PendingUndoOffer>();
        UndoOffers.Raise(offers, "j", "first", DateTimeOffset.Now);
        UndoOffers.Answer(offers, "j", "kept", DateTimeOffset.Now);
        UndoOffers.Raise(offers, "j", "second", DateTimeOffset.Now);
        Assert.Equal(2, offers.Count); // two records for one install is exactly what broke the list
        Assert.Single(offers.GroupBy(item => item.JournalId));
    }

    [Fact]
    public void RestoreUsesTheNewestPlatformCopyAndWaitsForTheFileToComeBack()
    {
        var source = App("GuardEngine.Quarantine.cs");
        var find = Between(source, "private static string? FindMpCmdRun()", "// ---------- Ban list");
        Assert.Contains("DefenderComponents.LatestPlatformFolder", find, StringComparison.Ordinal);
        var defender = Between(source, "private string ActDefender(", "private static string? FindMpCmdRun()");
        Assert.Contains("DefenderRestoreOutcome.Explain(", defender, StringComparison.Ordinal);
        Assert.Contains("Thread.Sleep(500)", defender, StringComparison.Ordinal);
        Assert.DoesNotContain("-All", defender, StringComparison.Ordinal);
    }

    // ---------- What the Quarantine window shows ----------

    private static QuarantineEntry Row(string id, QuarantineSource source, string status, bool threat, int minutesAgo, int count = 1) => new()
    {
        Id = id,
        Source = source,
        Status = status,
        IsThreat = threat,
        When = new DateTimeOffset(2026, 12, 13, 22, 0, 0, TimeSpan.FromHours(-5)).AddMinutes(-minutesAgo),
        Count = count,
    };

    private static List<QuarantineEntry> Sample() => new()
    {
        Row("startup-old", QuarantineSource.StartupEntry, QuarantineStatus.Allowed, false, 600),
        Row("startup-open", QuarantineSource.StartupEntry, QuarantineStatus.Quarantined, false, 300),
        Row("vodka", QuarantineSource.DefenderThreat, QuarantineStatus.DefenderQuarantined, true, 30),
        Row("bloodborne", QuarantineSource.DefenderThreat, QuarantineStatus.DefenderQuarantined, true, 5, 3),
        Row("question", QuarantineSource.WaitingInstall, QuarantineStatus.Waiting, false, 90),
        Row("blocked", QuarantineSource.NetworkBlock, QuarantineStatus.Blocked, true, 200),
        Row("kept", QuarantineSource.WaitingInstall, QuarantineStatus.Kept, false, 100),
    };

    [Fact]
    public void ThreatsOnlyShowsMalwareAndBlockedProgramsAndOpenQuestionsWithThreatsInRedFirst()
    {
        var shown = QuarantineView.Apply(Sample(), QuarantineFilter.ThreatsOnly).Select(item => item.Id).ToList();
        Assert.Equal(new[] { "question", "bloodborne", "vodka", "blocked" }, shown);
        Assert.DoesNotContain("startup-old", shown);
        Assert.DoesNotContain("startup-open", shown);
        Assert.DoesNotContain("kept", shown);
    }

    [Fact]
    public void WaitingForAnswerShowsOnlyOpenQuestionsAndEverythingShowsAll()
    {
        Assert.Equal(new[] { "question" }, QuarantineView.Apply(Sample(), QuarantineFilter.WaitingForAnswer).Select(item => item.Id));
        var all = QuarantineView.Apply(Sample(), QuarantineFilter.Everything);
        Assert.Equal(Sample().Count, all.Count);
        Assert.Equal("question", all[0].Id);
        // Threats stay above the rest, newest first.
        Assert.Equal(new[] { "bloodborne", "vodka", "blocked" }, all.Skip(1).Take(3).Select(item => item.Id));
    }

    [Fact]
    public void TheSameFileDetectedSeveralTimesIsOneRowWithACount()
    {
        var at = new DateTimeOffset(2026, 12, 13, 19, 0, 0, TimeSpan.FromHours(-5));
        var detections = new List<DefenderDetection>
        {
            new("{1}", 9, "Trojan:Win32/Yomal!rfn", at, 2, true, null, @"F:\bloodborne\setup.exe"),
            new("{2}", 9, "Trojan:Win32/Yomal!rfn", at.AddHours(1), 2, true, null, @"F:\bloodborne\setup.exe"),
            new("{3}", 9, "Trojan:Win32/Yomal!rfn", at.AddHours(2), 2, true, null, @"f:\BLOODBORNE\setup.exe"),
            new("{4}", 5, "Trojan:Win32/Wacatac.H!ml", at.AddHours(3), 2, true, null, @"F:\vodka\vodka-launcher.exe"),
        };
        var collapsed = DefenderDetections.Collapse(detections);
        Assert.Equal(2, collapsed.Count);
        Assert.Equal("{4}", collapsed[0].Latest.DetectionId);
        Assert.Equal(1, collapsed[0].Count);
        Assert.Equal("{3}", collapsed[1].Latest.DetectionId);
        Assert.Equal(3, collapsed[1].Count);
    }

    [Fact]
    public void ThePathColumnIsReadableAndKeepsTheFileName()
    {
        Assert.Equal(@"~\Downloads\Bloodborne [FitGirl Repack]\setup.exe", QuarantineView.WhereText(@"C:\Users\tony.TONYCUBED\Downloads\Bloodborne [FitGirl Repack]\setup.exe"));
        Assert.Equal(@"F:\vodka\vodka-launcher.exe", QuarantineView.WhereText(@"F:\vodka\vodka-launcher.exe"));
        var shortened = QuarantineView.WhereText(@"C:\Program Files\WindowsApps\OpenAI.Codex_26.1209.1234.0_x64__2p2nqsd0c76g0\app\resources\service.exe", 50);
        Assert.EndsWith(@"\service.exe", shortened, StringComparison.Ordinal);
        Assert.Contains("…", shortened, StringComparison.Ordinal);
        Assert.True(shortened.Length <= 52);
        Assert.Equal("vodka-launcher.exe", QuarantineView.NameOf(@"F:\vodka\vodka-launcher.exe"));
        Assert.Equal("", QuarantineView.WhereText(null));
    }

    [Fact]
    public void TheWindowHasTheThreeFiltersRedRowsAndStartsOnThreatsOnly()
    {
        var form = App("Ui", "QuarantineForm.cs");
        Assert.Contains("_filter.SelectedIndex = 0;", form, StringComparison.Ordinal);
        Assert.Equal("Threats only", QuarantineView.FilterName(QuarantineFilter.ThreatsOnly));
        Assert.Equal("Waiting for answer", QuarantineView.FilterName(QuarantineFilter.WaitingForAnswer));
        Assert.Equal("Everything", QuarantineView.FilterName(QuarantineFilter.Everything));
        Assert.Contains("item.ForeColor = Theme.Danger;", form, StringComparison.Ordinal);
        Assert.Contains("QuarantineView.WhereText(entry.Path)", form, StringComparison.Ordinal);
        Assert.Contains("QuarantineView.Apply(body.Entries, CurrentFilter)", form, StringComparison.Ordinal);
    }

    // ---------- Notices with buttons ----------

    [Theory]
    [InlineData("Defender found malware")]
    [InlineData("Defender blocked or removed malware")]
    [InlineData("AI blocked New program file: x.exe")]
    [InlineData("Possible encryption stopped")]
    [InlineData("Banned file stopped")]
    public void FindingsGetAnOpenQuarantineButton(string title)
    {
        var buttons = ToastPolicy.ButtonsFor(title);
        Assert.Equal(new[] { ToastAction.OpenQuarantine, ToastAction.Dismiss }, buttons);
        Assert.True(ToastPolicy.IsDanger(title) || title.StartsWith("AI ", StringComparison.Ordinal));
    }

    [Fact]
    public void EveryNoticeHasButtonsAndEndsWithDismiss()
    {
        Assert.Equal(new[] { ToastAction.CheckForUpdates, ToastAction.Dismiss }, ToastPolicy.ButtonsFor("Update available"));
        Assert.Equal(new[] { ToastAction.CreateRestorePoint, ToastAction.Dismiss }, ToastPolicy.ButtonsFor("Backup reminder"));
        Assert.Equal("Create restore point", ToastPolicy.ButtonText(ToastAction.CreateRestorePoint));
        Assert.DoesNotContain(ToastAction.CreateRestorePoint, ToastPolicy.ButtonsFor("Defender found malware"));
        Assert.Equal(new[] { ToastAction.Dismiss }, ToastPolicy.ButtonsFor("Protection started"));
        foreach (var title in new[] { "Protection stopped", "Defender found malware", "Update available", "anything" })
            Assert.Equal(ToastAction.Dismiss, ToastPolicy.ButtonsFor(title)[^1]);
        Assert.Equal("Open Quarantine", ToastPolicy.ButtonText(ToastAction.OpenQuarantine));
    }

    [Fact]
    public void NoQuestionOrFindingUsesAPlainTrayBalloon()
    {
        var tray = App("Ui", "TrayApplicationContext.cs");
        Assert.Contains("ToastForm.Show(title, body", Between(tray, "private void ShowBalloon(", "private void EditPrograms()"), StringComparison.Ordinal);
        // The only balloon left is "Still running in the tray" when the window is closed: nothing to answer.
        Assert.Equal(1, tray.Split("ShowBalloonTip(").Length - 1);
        Assert.Contains("Still running in the tray", tray, StringComparison.Ordinal);
        var toast = App("Ui", "ToastForm.cs");
        Assert.Contains("ShowWithoutActivation => true", toast, StringComparison.Ordinal);
        Assert.Contains("ToastPolicy.ButtonsFor(title)", toast, StringComparison.Ordinal);
        Assert.Contains("Theme.Primary(label)", toast, StringComparison.Ordinal);
    }

    [Fact]
    public void WindowsRunsTheTestsInCiTooSoLineEndingsCannotBreakTheReleaseAgain()
    {
        var ci = File.ReadAllText(Path.Combine(Repo.Root(), ".github", "workflows", "build.yml"));
        var windows = ci[ci.IndexOf("windows:", StringComparison.Ordinal)..];
        Assert.Contains("dotnet test -c Release", windows, StringComparison.Ordinal);
    }
}
