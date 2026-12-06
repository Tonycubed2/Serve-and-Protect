using Xunit;
using System.Text.Json;

namespace ServeAndProtect.Core.Tests;

public class TrustAndPromptFlowTests
{
    // ---------- AI key readable by the service (DPAPI scope) ----------

    private static byte[] Blob(uint flags)
    {
        var blob = new byte[64];
        BitConverter.GetBytes(1u).CopyTo(blob, 0);
        DpapiBlob.ProviderGuid.ToByteArray().CopyTo(blob, 4);
        BitConverter.GetBytes(flags).CopyTo(blob, 40);
        return blob;
    }

    [Fact]
    public void UserScopeKeyIsNotMachineScopeEvenThoughItDecryptsForTheUser()
    {
        // The key on the PC had flags 0: saved for one Windows account, unreadable by the service.
        Assert.True(DpapiBlob.LooksLikeBlob(Blob(0)));
        Assert.False(DpapiBlob.IsMachineScope(Blob(0)));
        Assert.True(DpapiBlob.IsMachineScope(Blob(DpapiBlob.LocalMachineFlag)));
        Assert.True(DpapiBlob.IsMachineScope(Blob(DpapiBlob.LocalMachineFlag | 0x1)));
        Assert.False(DpapiBlob.IsMachineScope(new byte[10]));
        Assert.False(DpapiBlob.LooksLikeBlob(new byte[64]));
    }

    [Fact]
    public void SecretMigrationUsesTheBlobFlagsNotATrialDecrypt()
    {
        var source = File.ReadAllText(Path.Combine(Repo.Root(), "src", "ServeAndProtect.App", "SecretStore.cs"));
        var migrate = source[source.IndexOf("public static void MigrateSecrets()", StringComparison.Ordinal)..];
        migrate = migrate[..migrate.IndexOf("    /// <summary>", StringComparison.Ordinal)];
        Assert.Contains("DpapiBlob.IsMachineScope(stored)", migrate, StringComparison.Ordinal);
        Assert.DoesNotContain("DataProtectionScope.LocalMachine);\n                    CryptographicOperations.ZeroMemory(check)", migrate, StringComparison.Ordinal);
    }

    // ---------- Auto-vet runs before any question ----------

    [Fact]
    public void AiIsAskedBeforeThePersonAndThePersonOnlyWhenTheAiDoesNotSettleIt()
    {
        var calls = new List<string>();
        var result = PromptFlow.Settle(false, 2, () => { calls.Add("reuse"); return (false, 0); }, () => { calls.Add("ai"); return (int?)1; }, () => { calls.Add("user"); return 0; });
        Assert.Equal((1, PromptFlow.Source.Ai), result);
        Assert.Equal(new[] { "reuse", "ai" }, calls);

        calls.Clear();
        result = PromptFlow.Settle(false, 2, () => { calls.Add("reuse"); return (false, 0); }, () => { calls.Add("ai"); return null; }, () => { calls.Add("user"); return 0; });
        Assert.Equal((0, PromptFlow.Source.User), result);
        Assert.Equal(new[] { "reuse", "ai", "user" }, calls);
    }

    [Fact]
    public void RememberedTrustIsNeverAskedAgainNotEvenTheAi()
    {
        var calls = new List<string>();
        var result = PromptFlow.Settle(true, 2, () => { calls.Add("reuse"); return (false, 0); }, () => { calls.Add("ai"); return (int?)1; }, () => { calls.Add("user"); return 0; });
        Assert.Equal((2, PromptFlow.Source.Remembered), result);
        Assert.Empty(calls);
    }

    [Fact]
    public void GuardEngineAskGoesThroughThePromptFlow()
    {
        var source = File.ReadAllText(Path.Combine(Repo.Root(), "src", "ServeAndProtect.App", "GuardEngine.cs"));
        var ask = source[source.IndexOf("private PromptChoice Ask(PromptRequest request)", StringComparison.Ordinal)..];
        ask = ask[..ask.IndexOf("    private PromptChoice? Vet(", StringComparison.Ordinal)];
        Assert.Contains("PromptFlow.Settle(", ask, StringComparison.Ordinal);
        Assert.Contains("_config.IsTrusted(sha, facts.Path, facts.Publisher)", ask, StringComparison.Ordinal);
        Assert.DoesNotContain("_ui.Ask(", ask, StringComparison.Ordinal);
    }

    // ---------- Bursts ----------

    [Fact]
    public void BurstOfQuestionsAboutOneProgramIsAskedOnce()
    {
        var dedupe = new PromptDeduper<int>(TimeSpan.FromMinutes(10));
        var now = new DateTimeOffset(2026, 12, 6, 15, 49, 3, TimeSpan.FromHours(-5));
        var key = PromptDeduper<int>.SubjectKey("227f03fc", @"C:\Windows\System32\LogonUI.exe", "HKCU|Run|Parsec.App.0", "Startup entry");
        Assert.False(dedupe.TryReuse(key, now, out _));
        dedupe.Record(key, 7, now);
        Assert.True(dedupe.TryReuse(PromptDeduper<int>.SubjectKey("227F03FC", null, "HKCU|Run|Steam", "Startup entry"), now.AddMinutes(5), out var again));
        Assert.Equal(7, again);
        Assert.False(dedupe.TryReuse(key, now.AddMinutes(11), out _));
    }

    [Fact]
    public void SubjectKeyPrefersHashThenPathThenItem()
    {
        Assert.StartsWith("sha256:", PromptDeduper<int>.SubjectKey("ab", "p", "i", "t"));
        Assert.Equal("path:" + @"c:\a\b.exe", PromptDeduper<int>.SubjectKey(null, @"C:\A\B.exe", "i", "t"));
        Assert.Equal("item:i", PromptDeduper<int>.SubjectKey(null, null, "i", "t"));
        Assert.Equal("title:t", PromptDeduper<int>.SubjectKey(null, null, null, " t "));
    }

    // ---------- Sign-in burst ----------

    [Fact]
    public void SignInRebaselinesTheUsersStartupEntriesInsteadOfFlaggingThem()
    {
        var before = UserHivePolicy.State("S-1-5-21-1", loaded: false);
        var after = UserHivePolicy.State("s-1-5-21-1", loaded: true);
        Assert.Equal(UserHivePolicy.Step.Skip, UserHivePolicy.Next(null, before));
        Assert.Equal(UserHivePolicy.Step.Rebaseline, UserHivePolicy.Next(before, after));
        Assert.Equal(UserHivePolicy.Step.Compare, UserHivePolicy.Next(after, after));
        Assert.Equal(UserHivePolicy.Step.Compare, UserHivePolicy.Next(null, after));
        Assert.Equal(UserHivePolicy.Step.Rebaseline, UserHivePolicy.Next(after, UserHivePolicy.State("S-1-5-21-2", true)));
        Assert.Equal(UserHivePolicy.Step.Skip, UserHivePolicy.Next(after, before));
    }

    // ---------- Program-level trust and self-trust ----------

    [Theory]
    [InlineData(@"C:\Program Files\Parsec\parsecd.exe", @"c:\program files\parsec")]
    [InlineData(@"C:\Program Files\Parsec\vdd\parsec-vdd.exe", @"c:\program files\parsec")]
    [InlineData(@"C:\Program Files\Sunshine\tools\sunshinesvc.exe", @"c:\program files\sunshine")]
    [InlineData(@"C:\Program Files (x86)\Steam\steam.exe", @"c:\program files (x86)\steam")]
    [InlineData(@"C:\Windows\System32\LogonUI.exe", null)]
    [InlineData(@"C:\Program Files\Common Files\microsoft shared\ClickToRun\AppVShNotify.exe", null)]
    [InlineData(@"C:\Program Files\WindowsApps\OpenAI.Codex_1\app.exe", null)]
    [InlineData(@"C:\Program Files\tool.exe", null)]
    [InlineData(@"C:\Users\me\AppData\Local\Temp\x.exe", null)]
    public void ProgramFolderIsTheInstallFolderUnderProgramFiles(string path, string? expected)
    {
        Assert.Equal(expected, ProgramTrust.ProgramFolder(path, @"C:\Program Files", @"C:\Program Files (x86)"));
    }

    [Fact]
    public void ProgramTrustCoversUpdatesFromTheSamePublisherOnly()
    {
        Assert.True(ProgramTrust.Covers(@"C:\Program Files\Parsec", "Unity Technologies SF", @"c:\program files\parsec\parsecd.exe", "Unity Technologies SF"));
        Assert.False(ProgramTrust.Covers(@"C:\Program Files\Parsec", "Unity Technologies SF", @"C:\Program Files\Parsec\evil.exe", "Someone Else"));
        Assert.False(ProgramTrust.Covers(@"C:\Program Files\Parsec", "Unity Technologies SF", @"C:\Program Files\Parsec\evil.exe", null));
        Assert.False(ProgramTrust.Covers(@"C:\Program Files\Parsec", "Unity Technologies SF", @"C:\Program Files\ParsecX\a.exe", "Unity Technologies SF"));
        // An unsigned program (Sunshine): its folder, which only administrators can write.
        Assert.True(ProgramTrust.Covers(@"C:\Program Files\Sunshine", null, @"C:\Program Files\Sunshine\sunshine.exe", null));
        Assert.False(ProgramTrust.Covers(null, null, @"C:\Program Files\Sunshine\sunshine.exe", null));
    }

    [Fact]
    public void ServeAndProtectAlwaysTrustsItsOwnInstallFolder()
    {
        const string install = @"C:\Program Files\Serve and Protect\";
        Assert.True(ProgramTrust.IsSelf(@"C:\Program Files\Serve and Protect\ServeAndProtect.exe", install));
        Assert.True(ProgramTrust.IsSelf(@"c:\program files\serve and protect\ServeAndProtect.Service.exe", install));
        Assert.False(ProgramTrust.IsSelf(@"C:\Program Files\Serve and Protect Evil\x.exe", install));
        Assert.False(ProgramTrust.IsSelf(@"C:\Users\me\Downloads\ServeAndProtect.exe", install));
        Assert.False(ProgramTrust.IsSelf(@"C:\x.exe", null));
    }

    [Fact]
    public void SelfTrustIsWiredIntoAttributionSnapshotsAndIdentity()
    {
        var root = Path.Combine(Repo.Root(), "src", "ServeAndProtect.App");
        var engine = File.ReadAllText(Path.Combine(root, "GuardEngine.cs"));
        var candidate = engine[engine.IndexOf("private TrackedProcess? RecentCandidate()", StringComparison.Ordinal)..];
        Assert.Contains("ProgramTrust.IsSelf(process.Path, AppContext.BaseDirectory)", candidate[..candidate.IndexOf("return found;", StringComparison.Ordinal)], StringComparison.Ordinal);
        Assert.Contains("ProgramTrust.IsSelf(path, AppContext.BaseDirectory)", File.ReadAllText(Path.Combine(root, "InstallSnapshotManager.cs")), StringComparison.Ordinal);
    }

    // ---------- Allow and remember persists ----------

    private sealed class ConfigShape
    {
        public List<TrustedProgramRecord> Trusted { get; set; } = new();
    }

    [Fact]
    public void AllowAndRememberSurvivesARestartAndCoversTheProgramsUpdates()
    {
        var config = new ConfigShape();
        TrustList.Add(config.Trusted, new TrustedProgramRecord { Sha256 = "AA", Path = @"C:\Program Files\Parsec\parsecd.exe", Publisher = "Unity Technologies SF", DisplayName = "parsecd.exe", TrustedAt = DateTimeOffset.Now }, @"C:\Program Files", @"C:\Program Files (x86)");
        Assert.Equal(@"C:\Program Files\Parsec", config.Trusted[0].Folder);

        // The service writes config.json; a restart reads it back.
        var json = JsonSerializer.Serialize(config, new JsonSerializerOptions { WriteIndented = true });
        var reloaded = JsonSerializer.Deserialize<ConfigShape>(json)!;
        Assert.True(TrustList.IsTrusted(reloaded.Trusted, "aa", null, null));
        Assert.True(TrustList.IsTrusted(reloaded.Trusted, "BB-new-version", @"C:\Program Files\Parsec\parsecd.exe", "Unity Technologies SF"));
        Assert.False(TrustList.IsTrusted(reloaded.Trusted, "CC", @"C:\Program Files\Other\x.exe", "Unity Technologies SF"));
    }

    [Fact]
    public void TrustsSavedByOlderVersionsGainTheirProgramFolder()
    {
        // 0.5.3 wrote no Folder field; casing on disk differs from the running program's path.
        const string old = """{"Trusted":[{"Sha256":"B5E1","Path":"C:\\Program Files\\Sunshine\\sunshine.exe","Publisher":null,"DisplayName":"sunshine.exe","TrustedAt":"2026-12-06T16:50:00-05:00"},{"Sha256":"227F","Path":"C:\\Windows\\System32\\LogonUI.exe","Publisher":null,"DisplayName":"logonui.exe","TrustedAt":"2026-12-06T16:20:31-05:00"}]}""";
        var config = JsonSerializer.Deserialize<ConfigShape>(old)!;
        Assert.True(TrustList.FillProgramFolders(config.Trusted, @"C:\Program Files", @"C:\Program Files (x86)"));
        Assert.Equal(@"C:\Program Files\Sunshine", config.Trusted[0].Folder);
        Assert.Null(config.Trusted[1].Folder);
        Assert.True(TrustList.IsTrusted(config.Trusted, null, @"c:\PROGRAM FILES\sunshine\tools\sunshinesvc.exe", null));
        Assert.False(TrustList.FillProgramFolders(config.Trusted, @"C:\Program Files", @"C:\Program Files (x86)"));
    }

    [Fact]
    public void ATraySaveCannotOverwriteTheServicesTrustList()
    {
        // The tray sends only the user's settings; trusts are made and saved by the service.
        Assert.Null(typeof(UserSettingsPatch).GetProperty("Trusted"));
        Assert.Null(typeof(UserSettingsPatch).GetProperty("FirewallRuleNames"));
        var userConfig = File.ReadAllText(Path.Combine(Repo.Root(), "src", "ServeAndProtect.App", "UserConfig.cs"));
        var apply = userConfig[userConfig.IndexOf("public void Apply(UserSettingsPatch patch)", StringComparison.Ordinal)..];
        apply = apply[..apply.IndexOf("public bool IsTrusted", StringComparison.Ordinal)];
        Assert.DoesNotContain("Trusted", apply.Replace("TrustedAt", ""), StringComparison.Ordinal);
    }

    [Fact]
    public void RestoredStartupEntryIsAcceptedBeforeItIsWrittenBack()
    {
        // The Run key is checked every second; writing first let the restored value be caught again.
        var engine = File.ReadAllText(Path.Combine(Repo.Root(), "src", "ServeAndProtect.App", "GuardEngine.cs"));
        var lambda = engine[engine.IndexOf("ui.Add(() => ResolvePrompt(captured, \"Startup entry\"", StringComparison.Ordinal)..];
        lambda = lambda[..lambda.IndexOf("itemKey: capturedId", StringComparison.Ordinal)];
        Assert.True(lambda.IndexOf("_acceptedRuns.Add(capturedId)", StringComparison.Ordinal) < lambda.IndexOf("RegistryGuard.RestoreRunValue(capturedId", StringComparison.Ordinal));
    }
}
