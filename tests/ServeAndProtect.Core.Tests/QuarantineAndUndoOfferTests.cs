using System.Text.Json;
using Xunit;

namespace ServeAndProtect.Core.Tests;

public class QuarantineAndUndoOfferTests
{
    // A Windows checkout has CRLF line endings; the assertions below are written with LF.
    private static string App(params string[] parts) => File.ReadAllText(Path.Combine(new[] { Repo.Root(), "src", "ServeAndProtect.App" }.Concat(parts).ToArray())).Replace("\r\n", "\n", StringComparison.Ordinal);

    private static string Between(string text, string start, string end)
    {
        var from = text.IndexOf(start, StringComparison.Ordinal);
        Assert.True(from >= 0, "missing: " + start);
        var to = text.IndexOf(end, from + start.Length, StringComparison.Ordinal);
        Assert.True(to > from, "missing: " + end);
        return text[from..to];
    }

    // ---------- The "Undo this install?" question ----------

    [Fact]
    public void ThreeFindingsInOneInstallAreOneQuestionThatStaysUntilAnswered()
    {
        // The Bloodborne test raised three offers inside a minute for one install session.
        var offers = new List<PendingUndoOffer>();
        var start = new DateTimeOffset(2026, 12, 13, 21, 24, 37, TimeSpan.FromHours(-5));
        Assert.True(UndoOffers.Raise(offers, "20261213-212241-51512", "Defender found malware", start, "Trojan:Win32/Yomal!rfn"));
        Assert.False(UndoOffers.Raise(offers, "20261213-212241-51512", "Defender found malware", start.AddSeconds(1), "Trojan:Win32/Yomal!rfn"));
        Assert.False(UndoOffers.Raise(offers, "20261213-212241-51512", "Possible encryption stopped", start.AddSeconds(42)));
        var waiting = UndoOffers.Waiting(offers);
        Assert.Single(waiting);
        Assert.Equal(2, waiting[0].Findings.Count);
        Assert.Contains("Yomal", waiting[0].Findings[0], StringComparison.Ordinal);
    }

    [Fact]
    public void ClosingTheWindowDoesNotAnswerTheQuestion()
    {
        var offers = new List<PendingUndoOffer>();
        UndoOffers.Raise(offers, "j1", "Defender found malware", DateTimeOffset.Now);
        // Closing the window, a restart, or a later balloon changes nothing: only Answer resolves it.
        var saved = JsonSerializer.Serialize(offers);
        var reloaded = JsonSerializer.Deserialize<List<PendingUndoOffer>>(saved)!;
        Assert.Single(UndoOffers.Waiting(reloaded));
        Assert.True(UndoOffers.Answer(reloaded, "j1", "kept", DateTimeOffset.Now));
        Assert.Empty(UndoOffers.Waiting(reloaded));
        Assert.False(UndoOffers.Answer(reloaded, "j1", "undone", DateTimeOffset.Now));
    }

    [Fact]
    public void AnAnsweredInstallAskedAgainBecomesANewQuestion()
    {
        var offers = new List<PendingUndoOffer>();
        UndoOffers.Raise(offers, "j1", "first", DateTimeOffset.Now);
        UndoOffers.Answer(offers, "j1", "kept", DateTimeOffset.Now);
        Assert.True(UndoOffers.Raise(offers, "j1", "second", DateTimeOffset.Now));
        Assert.Single(UndoOffers.Waiting(offers));
    }

    [Fact]
    public void TheUndoQuestionWindowHasRealButtonsAndIsDpiSafe()
    {
        var form = App("Ui", "UndoOfferForm.cs");
        Assert.Contains("\"Undo the install\"", form, StringComparison.Ordinal);
        Assert.Contains("\"Keep it\"", form, StringComparison.Ordinal);
        Assert.Contains("\"Show details\"", form, StringComparison.Ordinal);
        Assert.Contains("Theme.ButtonRow(", form, StringComparison.Ordinal);
        Assert.DoesNotContain(".Location = new Point", form, StringComparison.Ordinal);
        var theme = App("Ui", "Theme.cs");
        Assert.Contains("AutoScaleMode = AutoScaleMode.Dpi", theme, StringComparison.Ordinal);
        Assert.Contains("AutoSize = true", Between(theme, "public static FlowLayoutPanel ButtonRow", "public static Label Heading"), StringComparison.Ordinal);
    }

    [Fact]
    public void TheTrayShowsTheQuestionWindowNotJustABalloon()
    {
        var tray = App("Ui", "TrayApplicationContext.cs");
        var offer = Between(tray, "private void ShowUndoOffer(", "private void CheckWaitingQuestions(");
        Assert.Contains("CheckWaitingQuestions(", offer, StringComparison.Ordinal);
        var waiting = Between(tray, "private void CheckWaitingQuestions(", "private void ShowBalloon(");
        Assert.Contains("new UndoOfferForm(", waiting, StringComparison.Ordinal);
        // A later balloon must not erase the question: it lives in the service, not in a tray field.
        Assert.Contains("UndoWaiting()", waiting, StringComparison.Ordinal);
        Assert.Contains("QuarantineForm.ShowFor", tray, StringComparison.Ordinal);
    }

    [Fact]
    public void TheServiceWritesTheQuestionDownBeforeTellingTheTray()
    {
        var engine = App("GuardEngine.cs");
        var offer = Between(engine, "private void OfferUndo(", "/// <summary>");
        Assert.True(offer.IndexOf("RaiseUndoOffer(", StringComparison.Ordinal) < offer.IndexOf("_ui.OfferUndo(", StringComparison.Ordinal));
    }

    // ---------- Quarantine actions ----------

    [Fact]
    public void OfferedActionsFollowTheStatus()
    {
        Assert.Equal(new[] { QuarantineActions.UndoInstall, QuarantineActions.KeepInstall }, QuarantineRules.Offered(QuarantineSource.WaitingInstall, QuarantineStatus.Waiting));
        Assert.Empty(QuarantineRules.Offered(QuarantineSource.WaitingInstall, QuarantineStatus.Kept));
        var quarantined = QuarantineRules.Offered(QuarantineSource.StartupEntry, QuarantineStatus.Quarantined);
        Assert.Equal(new[] { QuarantineActions.Allow, QuarantineActions.AllowOnce, QuarantineActions.Ban }, quarantined);
        Assert.Equal(quarantined, QuarantineRules.Offered(QuarantineSource.NetworkBlock, QuarantineStatus.Blocked));
        Assert.Equal(quarantined, QuarantineRules.Offered(QuarantineSource.DefenderThreat, QuarantineStatus.DefenderQuarantined));
        Assert.Empty(QuarantineRules.Offered(QuarantineSource.DefenderThreat, QuarantineStatus.DefenderRemoved));
        Assert.Empty(QuarantineRules.Offered(QuarantineSource.StartupEntry, QuarantineStatus.Banned));
        Assert.DoesNotContain(QuarantineActions.AllowOnce, QuarantineRules.Offered(QuarantineSource.StartupEntry, QuarantineStatus.AllowedOnce));
    }

    [Fact]
    public void AllowThisOneTimeIsNotRemembered()
    {
        Assert.False(QuarantineRules.RemembersDecision(QuarantineActions.AllowOnce));
        foreach (var source in Enum.GetValues<QuarantineSource>())
            Assert.False(QuarantineRules.AddsToTrust(source, QuarantineActions.AllowOnce));
        Assert.True(QuarantineRules.AddsToTrust(QuarantineSource.StartupEntry, QuarantineActions.Allow));
        Assert.True(QuarantineRules.AddsToTrust(QuarantineSource.NetworkBlock, QuarantineActions.Allow));
        // Defender items are never put on our trust list, even with Allow.
        Assert.False(QuarantineRules.AddsToTrust(QuarantineSource.DefenderThreat, QuarantineActions.Allow));

        // The trust list is untouched by a one-time allow, so the same program is asked about again.
        var trusted = new List<TrustedProgramRecord>();
        Assert.False(TrustList.IsTrusted(trusted, "ABC123", @"C:\Games\setup.exe", null));
    }

    [Fact]
    public void OneTimeAllowOnTheFindingPromptIsOnlyReusedForTheQuestionsAlreadyWaiting()
    {
        var answers = new PromptDeduper<int>(PromptDeduper<int>.DefaultWindow);
        var now = new DateTimeOffset(2026, 12, 13, 22, 0, 0, TimeSpan.FromHours(-5));
        const int allowOnce = 1;
        const int trust = 2;
        answers.Record("a", allowOnce, now, PromptDeduper<int>.OneTimeWindow);
        answers.Record("b", trust, now);
        // The burst right behind the answer shares it.
        Assert.True(answers.TryReuse("a", now.AddSeconds(3), out var burst));
        Assert.Equal(allowOnce, burst);
        // A later change by the same program is asked again; a remembered answer still holds.
        Assert.False(answers.TryReuse("a", now.AddMinutes(1), out _));
        Assert.True(answers.TryReuse("b", now.AddMinutes(5), out var remembered));
        Assert.Equal(trust, remembered);
        Assert.True(PromptDeduper<int>.OneTimeWindow < TimeSpan.FromMinutes(1));
    }

    [Fact]
    public void TheEngineRemembersTrustOnlyForTrustAndNeverForAllowOnce()
    {
        var engine = App("GuardEngine.cs");
        var settle = Between(engine, "ProcessInspector.Resume(process.Pid);\n        undoAllow?.Invoke();\n        if (choice == PromptChoice.Trust)", "Log.Info(choice + \" for \"");
        Assert.Contains("RememberTrust(process)", settle, StringComparison.Ordinal);
        Assert.DoesNotContain("AllowOnce", settle, StringComparison.Ordinal);
        Assert.Contains("choice == PromptChoice.AllowOnce ? PromptDeduper<PromptChoice>.OneTimeWindow", engine, StringComparison.Ordinal);

        var quarantine = App("GuardEngine.Quarantine.cs");
        var once = Between(quarantine, "if (action == QuarantineActions.AllowOnce)", "_monitor.RestoreFromWindow(record)");
        Assert.DoesNotContain("TrustPath", once, StringComparison.Ordinal);
        Assert.DoesNotContain("_config.Trusted", once, StringComparison.Ordinal);
        Assert.Contains("RestoreOnce", once, StringComparison.Ordinal);

        var monitor = App("SystemGuardMonitor.cs");
        var restoreOnce = Between(monitor, "public void RestoreOnce(", "/// <summary>The current items");
        Assert.DoesNotContain("Trusted", restoreOnce, StringComparison.Ordinal);
    }

    [Fact]
    public void ThePromptHasAllowThisOneTimeNextToBlockAndAlwaysAllow()
    {
        var prompt = App("Ui", "PromptForm.cs");
        Assert.Contains("\"Allow this one time\"", prompt, StringComparison.Ordinal);
        Assert.Contains("Theme.ButtonRow(block, allow, trust, inspect)", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("block.Location", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("allow.Location", prompt, StringComparison.Ordinal);
        Assert.Contains("NOT remembered", prompt, StringComparison.Ordinal);
    }

    // ---------- Defender ----------

    private static QuarantineEntry DefenderEntry() => new()
    {
        Id = "def:{1}",
        Source = QuarantineSource.DefenderThreat,
        ThreatName = "Trojan:Win32/Yomal!rfn",
        Path = @"F:\bloodborne\setup.exe",
        Status = QuarantineStatus.DefenderQuarantined,
    };

    [Fact]
    public void ADefenderRestoreNeedsTheThreatNameConfirmed()
    {
        var entry = DefenderEntry();
        Assert.True(QuarantineRules.NeedsDefenderWarning(QuarantineSource.DefenderThreat, QuarantineActions.Allow));
        Assert.True(QuarantineRules.NeedsDefenderWarning(QuarantineSource.DefenderThreat, QuarantineActions.AllowOnce));
        Assert.False(QuarantineRules.NeedsDefenderWarning(QuarantineSource.DefenderThreat, QuarantineActions.Ban));
        Assert.False(QuarantineRules.NeedsDefenderWarning(QuarantineSource.StartupEntry, QuarantineActions.Allow));
        Assert.False(QuarantineRules.IsConfirmed(entry, null));
        Assert.False(QuarantineRules.IsConfirmed(entry, new List<string>()));
        Assert.False(QuarantineRules.IsConfirmed(entry, new[] { "Trojan:Win32/Other" }));
        Assert.True(QuarantineRules.IsConfirmed(entry, new[] { "trojan:win32/yomal!rfn" }));
        Assert.Contains("Trojan:Win32/Yomal!rfn", QuarantineRules.DefenderWarning(entry), StringComparison.Ordinal);

        // The service checks it before it acts, whatever the tray sent.
        var act = Between(App("GuardEngine.Quarantine.cs"), "public QuarantineActReply QuarantineAct(", "private static string ActionName");
        Assert.True(act.IndexOf("NeedsDefenderWarning", StringComparison.Ordinal) < act.IndexOf("ActOne(", StringComparison.Ordinal));
    }

    [Fact]
    public void DefenderRestoreUsesDefendersOwnRestoreForOneFileAndNeverAddsAnExclusion()
    {
        var args = QuarantineRules.DefenderRestoreArguments(@"F:\bloodborne\setup.exe", "Trojan:Win32/Yomal!rfn");
        Assert.Equal(new[] { "-Restore", "-FilePath", @"F:\bloodborne\setup.exe" }, args);
        Assert.DoesNotContain("-All", QuarantineRules.DefenderRestoreArguments(null, "Trojan:Win32/Yomal!rfn"));
        Assert.Throws<ArgumentException>(() => QuarantineRules.DefenderRestoreArguments(null, null));

        var source = App("GuardEngine.Quarantine.cs");
        var defender = Between(source, "private string ActDefender(", "private static string? FindMpCmdRun()");
        Assert.DoesNotContain("Add-MpPreference", source, StringComparison.Ordinal);
        Assert.DoesNotContain("ExclusionPath", source, StringComparison.Ordinal);
        Assert.DoesNotContain("TrustPath", defender, StringComparison.Ordinal);
    }

    [Fact]
    public void DefenderDetectionsAreReadFromThePowerShellJson()
    {
        const string json = "{\"Threats\":[{\"ThreatID\":\"2147927549\",\"ThreatName\":\"Trojan:Win32/Yomal!rfn\"},{\"ThreatID\":\"2147794830\",\"ThreatName\":\"Trojan:Win32/Malgent\"}],"
            + "\"Detections\":[{\"DetectionID\":\"{A}\",\"ThreatID\":\"2147927549\",\"Time\":\"2026-12-14T00:33:22.0000000Z\",\"ActionID\":2,\"Success\":true,\"Process\":\"C:\\\\Program Files\\\\WinRAR\\\\WinRAR.exe\","
            + "\"Resources\":[\"file:_F:\\\\bloodborne\\\\setup.exe\"]},"
            + "{\"DetectionID\":\"{B}\",\"ThreatID\":\"2147794830\",\"Time\":\"2026-12-05T16:11:00.0000000Z\",\"ActionID\":3,\"Success\":true,\"Process\":\"Unknown\","
            + "\"Resources\":[\"webfile:_C:\\\\x.zip|https://example.test/x\",\"file:_C:\\\\Users\\\\a\\\\Downloads\\\\x.zip\"]}]}";
        var found = DefenderDetections.Parse(json);
        Assert.Equal(2, found.Count);
        Assert.Equal("Trojan:Win32/Yomal!rfn", found[0].ThreatName);
        Assert.Equal(@"F:\bloodborne\setup.exe", found[0].Path);
        Assert.Contains("WinRAR", found[0].Process, StringComparison.Ordinal);
        Assert.Equal(QuarantineStatus.DefenderQuarantined, DefenderDetections.StatusOf(found[0]));
        Assert.Equal(@"C:\Users\a\Downloads\x.zip", found[1].Path);
        Assert.Null(found[1].Process);
        Assert.Equal(QuarantineStatus.DefenderRemoved, DefenderDetections.StatusOf(found[1]));
        Assert.Empty(DefenderDetections.Parse("not json"));
        Assert.Empty(DefenderDetections.Parse(""));
        Assert.Single(DefenderDetections.Parse("{\"Threats\":{\"ThreatID\":\"1\",\"ThreatName\":\"T\"},\"Detections\":{\"DetectionID\":\"{C}\",\"ThreatID\":\"1\",\"Time\":\"2026-12-01T00:00:00Z\",\"ActionID\":2,\"Success\":true,\"Resources\":\"file:_C:\\\\a.exe\"}}"));
        Assert.DoesNotContain("\"", DefenderDetections.ReadScript.Replace("\\\"", ""), StringComparison.Ordinal);
    }

    [Fact]
    public void RepeatedDetectionsOfOneFileShowOnceWithTheNewestOutcome()
    {
        var at = new DateTimeOffset(2026, 12, 13, 19, 0, 0, TimeSpan.FromHours(-5));
        var repeated = new List<DefenderDetection>
        {
            new("{1}", 9, "Trojan:Win32/Yomal!rfn", at, 2, true, null, @"F:\bloodborne\setup.exe"),
            new("{2}", 9, "Trojan:Win32/Yomal!rfn", at.AddHours(2), 3, true, null, @"f:\bloodborne\SETUP.exe"),
            new("{3}", 9, "Trojan:Win32/Yomal!rfn", at.AddHours(1), 2, true, null, @"D:\Downloads\setup.exe"),
        };
        var latest = DefenderDetections.Latest(repeated);
        Assert.Equal(2, latest.Count);
        Assert.Equal("{2}", latest[0].DetectionId);
        Assert.Equal(QuarantineStatus.DefenderRemoved, DefenderDetections.StatusOf(latest[0]));
    }

    [Fact]
    public void ResourcesAreReducedToTheirFile()
    {
        Assert.Equal(@"C:\a\b.exe", QuarantineRules.FileOfResource(@"file:_C:\a\b.exe"));
        Assert.Equal(@"C:\a.zip", QuarantineRules.FileOfResource(@"file:_C:\a.zip->inner\b.exe"));
        Assert.Null(QuarantineRules.FileOfResource("webfile:_C:\\a.zip|https://x"));
        Assert.Null(QuarantineRules.FileOfResource(null));
    }

    // ---------- Ban and delete ----------

    [Fact]
    public void ABannedFileIsMatchedByItsHashNotItsName()
    {
        var banned = new List<BannedRecord>();
        BanList.Add(banned, new BannedRecord { Sha256 = "AABBCC", Path = @"C:\x\setup.exe", BannedAt = DateTimeOffset.Now });
        Assert.True(BanList.IsBanned(banned, "aabbcc"));
        Assert.False(BanList.IsBanned(banned, "DDEEFF"));
        Assert.False(BanList.IsBanned(banned, null));
        Assert.False(BanList.IsBanned(banned, ""));
        BanList.Add(banned, new BannedRecord { Sha256 = "aabbcc", Path = @"D:\y\setup.exe", BannedAt = DateTimeOffset.Now });
        Assert.Single(banned);
        BanList.Add(banned, new BannedRecord { SourceId = "def:{A}", ThreatName = "T" });
        Assert.True(BanList.IsSourceBanned(banned, "DEF:{a}"));
        Assert.False(BanList.IsBanned(banned, ""));
    }

    [Fact]
    public void BanAndDeleteNeverDeletesWindowsOrSelfOrADriveRoot()
    {
        const string windows = @"C:\Windows";
        const string own = @"C:\Program Files\Serve and Protect";
        Assert.False(QuarantineRules.SafeToDelete(@"C:\Windows\System32\cmd.exe", windows, own));
        Assert.False(QuarantineRules.SafeToDelete(@"C:\Program Files\Serve and Protect\ServeAndProtect.exe", windows, own));
        Assert.False(QuarantineRules.SafeToDelete(@"C:\", windows, own));
        Assert.False(QuarantineRules.SafeToDelete("", windows, own));
        Assert.False(QuarantineRules.SafeToDelete("setup.exe", windows, own));
        Assert.True(QuarantineRules.SafeToDelete(@"F:\bloodborne\setup.exe", windows, own));
    }

    [Fact]
    public void BanAndDeleteChecksTheBanListWhenAFileComesBack()
    {
        var engine = App("GuardEngine.Quarantine.cs");
        Assert.Contains("BanList.IsBanned(banned, sha)", engine, StringComparison.Ordinal);
        var core = App("GuardEngine.cs");
        Assert.Contains("EnforceBan(row.Path, row.Pid)", core, StringComparison.Ordinal);
        Assert.Contains("EnforceBan(pending.Path, 0)", core, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("\"C:\\Program Files\\Steam\\steam.exe\" -silent", "C:\\Program Files\\Steam\\steam.exe")]
    [InlineData("C:\\Tools\\a b\\tool.exe /x", "C:\\Tools\\a b\\tool.exe")]
    [InlineData("C:\\Tools\\tool.bat", "C:\\Tools\\tool.bat")]
    public void TheProgramOfAStartupCommandIsFound(string command, string expected) =>
        Assert.Equal(expected, QuarantineRules.ExecutableOf(command));

    // ---------- The pipe ----------

    [Fact]
    public void QuarantineMessagesSurviveThePipe()
    {
        var message = IpcMessage.Create(IpcTypes.QuarantineAct, new QuarantineActBody(new List<string> { "def:{A}", "q:1" }, QuarantineActions.AllowOnce, new List<string> { "Trojan:Win32/Yomal!rfn" }));
        var round = IpcCodec.Decode(IpcCodec.Encode(message).AsSpan(4));
        var body = round!.Read<QuarantineActBody>()!;
        Assert.Equal(QuarantineActions.AllowOnce, body.Action);
        Assert.Equal(2, body.Ids.Count);
        Assert.Equal("Trojan:Win32/Yomal!rfn", body.ConfirmedThreats![0]);

        var list = IpcMessage.Create(IpcTypes.QuarantineList, new QuarantineListBody(new List<QuarantineEntry> { DefenderEntry() }, null));
        var listed = IpcCodec.Decode(IpcCodec.Encode(list).AsSpan(4))!.Read<QuarantineListBody>()!;
        Assert.Equal(QuarantineSource.DefenderThreat, listed.Entries[0].Source);
        Assert.Equal("Trojan:Win32/Yomal!rfn", listed.Entries[0].ThreatName);
    }

    [Fact]
    public void TheServiceAnswersTheQuarantineRequests()
    {
        var host = App("ServiceHost.cs");
        foreach (var type in new[] { "IpcTypes.QuarantineList", "IpcTypes.QuarantineAct", "IpcTypes.UndoWaiting", "IpcTypes.UndoAnswer" })
            Assert.Contains("case " + type + ":", host, StringComparison.Ordinal);
    }

    [Fact]
    public void QuarantineIsInTheTrayMenuAndTheMainWindow()
    {
        Assert.Contains("Quarantine (allow or ban)…", App("Ui", "TrayApplicationContext.cs"), StringComparison.Ordinal);
        Assert.Contains("Theme.Secondary(\"Quarantine\")", App("Ui", "MainForm.cs"), StringComparison.Ordinal);
        var form = App("Ui", "QuarantineForm.cs");
        foreach (var label in new[] { "\"Allow\"", "\"Allow this one time\"", "\"Ban and delete\"" })
            Assert.Contains(label, form, StringComparison.Ordinal);
        foreach (var column in new[] { "\"When\"", "\"What\"", "\"Where\"", "\"Why\"", "\"Decided by\"", "\"Status\"" })
            Assert.Contains(column, form, StringComparison.Ordinal);
        Assert.Contains("MultiSelect = true", form, StringComparison.Ordinal);
        // Ban and delete asks first, and a Defender restore shows its own warning per threat.
        Assert.Contains("MessageBoxDefaultButton.Button2", Between(form, "case QuarantineActions.Ban:", "case QuarantineActions.UndoInstall:"), StringComparison.Ordinal);
        Assert.Contains("QuarantineRules.DefenderWarning(entry)", form, StringComparison.Ordinal);
    }
}
