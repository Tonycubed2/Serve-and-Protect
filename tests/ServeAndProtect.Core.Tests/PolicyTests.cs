using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using Xunit;

namespace ServeAndProtect.Core.Tests;

public class DefenderPausePolicyTests
{
    [Fact]
    public void Pauses_only_when_a_checked_executable_is_running()
    {
        var checkedGame = @"C:\Games\Example\Game.exe";
        var modTool = @"C:\Tools\ModManager\ModManager.exe";
        var installer = @"D:\Downloads\mod-setup.exe";

        Assert.False(DefenderPausePolicy.ShouldPauseRealtimeProtection(new[] { checkedGame }, new[] { modTool, installer }));
        Assert.False(DefenderPausePolicy.ShouldPauseRealtimeProtection(Array.Empty<string>(), new[] { checkedGame }));
        Assert.True(DefenderPausePolicy.ShouldPauseRealtimeProtection(new[] { checkedGame }, new[] { modTool, checkedGame }));
        Assert.True(DefenderPausePolicy.ShouldPauseRealtimeProtection(
            new[] { @"C:/Games/Example/Game.exe" },
            new[] { @"\\?\C:\Games\Example\Game.exe" }));
    }

    [Fact]
    public void Core_source_does_not_hardcode_a_game()
    {
        var root = Path.Combine(Repo.Root(), "src");
        foreach (var file in Directory.GetFiles(root, "*.cs", SearchOption.AllDirectories))
        {
            if (file.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}")
                || file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}"))
            {
                continue;
            }

            var text = File.ReadAllText(file);
            Assert.DoesNotContain("Skyrim", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("wscapi", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("WscRegister", text, StringComparison.OrdinalIgnoreCase);
        }
    }
}

public class PhishingGuardTests
{
    private static readonly PhishingGuard Guard = PhishingGuard.LoadEmbedded();

    [Fact]
    public void Shared_cases_match()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "phishing-cases.json");
        var cases = JsonSerializer.Deserialize<List<PhishingCase>>(File.ReadAllText(path))!;
        Assert.NotEmpty(cases);
        foreach (var item in cases)
        {
            var verdict = Guard.Evaluate(item.Url);
            Assert.True(item.Block == verdict.Block, item.Url + " => " + verdict.Reason);
        }
    }

    private sealed class PhishingCase
    {
        public string Url { get; set; } = "";
        public bool Block { get; set; }
    }
}

public class MicrosoftSignInGuardTests
{
    [Fact]
    public void Fake_prompt_is_blocked_and_real_broker_is_not()
    {
        var fake = MicrosoftSignInGuard.Evaluate(new WindowOwner(
            @"C:\Users\A\AppData\Local\Temp\Invoice.exe",
            null,
            false,
            "Sign in to your Microsoft account",
            @"C:\Users\A\Downloads\setup.exe",
            null));
        Assert.Equal(SignInWindowKind.FakePrompt, fake.Kind);
        Assert.True(fake.BlockPasswordEntry);
        Assert.True(fake.ShowOpener);

        var broker = MicrosoftSignInGuard.Evaluate(new WindowOwner(
            @"C:\Windows\System32\CredentialUIBroker.exe",
            "Microsoft Windows",
            true,
            "Windows Security",
            @"C:\Program Files\Example\App.exe",
            "Example Publisher"));
        Assert.Equal(SignInWindowKind.NotASignInPrompt, broker.Kind);

        var brokerSignIn = MicrosoftSignInGuard.Evaluate(new WindowOwner(
            @"C:\Windows\System32\CredentialUIBroker.exe",
            "Microsoft Windows",
            true,
            "Enter your password",
            @"C:\Program Files\Browser\chrome.exe",
            "Google LLC"));
        Assert.Equal(SignInWindowKind.GenuineMicrosoftBroker, brokerSignIn.Kind);
        Assert.False(brokerSignIn.BlockPasswordEntry);
        Assert.True(brokerSignIn.ShowOpener);

        var browser = MicrosoftSignInGuard.Evaluate(new WindowOwner(
            @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "Google LLC",
            true,
            "Sign in to your Microsoft account - Google Chrome",
            @"C:\Users\A\bad.exe",
            null));
        Assert.Equal(SignInWindowKind.BrowserWindow, browser.Kind);
        Assert.False(browser.BlockPasswordEntry);
        Assert.True(browser.ShowOpener);
    }
}

public class RestorePointGuardTests
{
    [Fact]
    public void Always_blocks_deletion_and_disable_tools()
    {
        var vssadmin = Actor(@"C:\Windows\System32\vssadmin.exe", "vss" + new string('a', 1) + "dmin delete sha" + new string('d', 1) + "ows /all /quiet", signed: true);
        Assert.True(RestorePointGuard.ShouldBlock(vssadmin));

        var powershell = Actor(
            @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "powershell.exe -Command Disable-ComputerRestore -Drive 'C:\\'",
            signed: true);
        Assert.Equal(RestoreAction.DisableSystemRestore, RestorePointGuard.ClassifyCommand(powershell.CommandLine));
        Assert.True(RestorePointGuard.ShouldBlock(powershell));

        var script = "vss" + new string('a', 1) + "dmin delete sha" + new string('d', 1) + "ows /all /quiet";
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        var encodedActor = Actor(
            @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "powershell.exe -NoProfile -EncodedCommand " + encoded,
            signed: true);
        Assert.Equal(RestoreAction.DeleteRestorePoints, RestorePointGuard.ClassifyCommand(encodedActor.CommandLine));
        Assert.True(RestorePointGuard.ShouldBlock(encodedActor));
    }

    [Fact]
    public void Does_not_treat_windows_storage_management_as_an_attack_tool()
    {
        var service = Actor(
            @"C:\Windows\System32\svchost.exe",
            @"C:\Windows\System32\svchost.exe -k swprv -s swprv",
            signed: true);
        Assert.True(RestorePointGuard.IsWindowsQuotaService(service));
        Assert.False(RestorePointGuard.ShouldBlock(service));

        var cleanup = Actor(@"C:\Windows\System32\cleanmgr.exe", "cleanmgr.exe /d C:", signed: true);
        Assert.True(RestorePointGuard.IsWindowsDiskCleanup(cleanup));
        Assert.False(RestorePointGuard.ShouldBlock(cleanup));

        Assert.Equal(
            ShadowLossKind.LikelyWindowsMaintenance,
            RestorePointGuard.ExplainShadowLoss(new[] { service, cleanup }, blockedToolRecently: false));
        Assert.Equal(
            ShadowLossKind.Unattributed,
            RestorePointGuard.ExplainShadowLoss(new[] { Actor(@"C:\Windows\explorer.exe", "explorer.exe", true) }, false));
    }

    [Fact]
    public void Disable_flag_is_always_reverted()
    {
        Assert.True(RestorePointGuard.ShouldRevertSystemRestoreDisabled(1));
        Assert.False(RestorePointGuard.ShouldRevertSystemRestoreDisabled(0));
    }

    private static ProcessActor Actor(string path, string command, bool signed) =>
        new(path, command, signed ? "Microsoft Windows" : null, signed, @"C:\Windows\explorer.exe");
}

public class HostsDnsGuardTests
{
    [Fact]
    public void Hosts_changes_fail_closed_unless_the_user_is_editing()
    {
        Assert.Equal(HostsDnsDecision.Revert, HostsDnsGuard.DecideHosts(ChangeActorKind.Unknown));
        Assert.Equal(HostsDnsDecision.Revert, HostsDnsGuard.DecideHosts(ChangeActorKind.BackgroundProgram));
        Assert.Equal(HostsDnsDecision.Revert, HostsDnsGuard.DecideHosts(ChangeActorKind.WindowsSettings));
        Assert.Equal(HostsDnsDecision.PromptUser, HostsDnsGuard.DecideHosts(ChangeActorKind.InteractiveUser));
    }

    [Fact]
    public void Dns_accepts_foreground_settings_and_reverts_programs()
    {
        Assert.Equal(HostsDnsDecision.Accept, HostsDnsGuard.DecideDns(ChangeActorKind.WindowsSettings));
        Assert.Equal(HostsDnsDecision.PromptUser, HostsDnsGuard.DecideDns(ChangeActorKind.InteractiveUser));
        Assert.Equal(HostsDnsDecision.Revert, HostsDnsGuard.DecideDns(ChangeActorKind.BackgroundProgram));
        Assert.Equal(HostsDnsDecision.Revert, HostsDnsGuard.DecideDns(ChangeActorKind.Unknown));

        var settings = HostsDnsGuard.ClassifyWriter(
            @"C:\Windows\ImmersiveControlPanel\SystemSettings.exe",
            null,
            isForeground: true,
            launchedByInteractiveUser: true);
        Assert.Equal(ChangeActorKind.WindowsSettings, settings);

        var malware = HostsDnsGuard.ClassifyWriter(
            @"C:\Users\A\AppData\Local\Temp\update.exe",
            null,
            isForeground: false,
            launchedByInteractiveUser: false);
        Assert.Equal(ChangeActorKind.BackgroundProgram, malware);
    }
}

public class RansomwareDetectorTests
{
    [Fact]
    public void Canary_and_bursts_alert_without_killing_protected_processes()
    {
        var detector = new RansomwareDetector();
        var now = DateTimeOffset.Parse("2026-12-04T00:00:00Z");
        var canary = detector.Observe(new FileObservation(
            100,
            @"C:\Temp\encrypt.exe",
            @"C:\Users\A\Documents\$sap-canary-do-not-delete.txt",
            null,
            null,
            FileChangeKind.Changed,
            now));
        Assert.NotNull(canary);
        Assert.Equal(RansomwareSignal.CanaryTouched, canary.Signal);
        Assert.True(canary.TerminateProcess);

        var protectedCanary = detector.Observe(new FileObservation(
            4,
            @"C:\Windows\System32\svchost.exe",
            @"C:\Users\A\Desktop\$sap-canary-do-not-delete.txt",
            null,
            null,
            FileChangeKind.Changed,
            now));
        Assert.NotNull(protectedCanary);
        Assert.False(protectedCanary.TerminateProcess);

        detector = new RansomwareDetector();
        RansomwareVerdict? burst = null;
        for (var i = 0; i < RansomwareDetector.RansomExtensionBurstCount; i++)
        {
            burst = detector.Observe(new FileObservation(
                50,
                @"C:\Temp\encrypt.exe",
                $@"C:\Users\A\Documents\file{i}.locked",
                $@"C:\Users\A\Documents\file{i}.docx",
                null,
                FileChangeKind.Renamed,
                now.AddSeconds(i)));
        }

        Assert.NotNull(burst);
        Assert.Equal(RansomwareSignal.RansomExtensionBurst, burst.Signal);
        Assert.True(burst.TerminateProcess);
    }

    [Fact]
    public void Copying_new_files_is_not_an_entropy_burst()
    {
        var detector = new RansomwareDetector();
        var now = DateTimeOffset.Parse("2026-12-04T00:00:00Z");
        var random = new byte[256];
        for (var i = 0; i < random.Length; i++)
            random[i] = (byte)i;
        var entropy = RansomwareDetector.ShannonEntropy(random);
        Assert.True(entropy > RansomwareDetector.EntropyThreshold);

        RansomwareVerdict? verdict = null;
        for (var i = 0; i < RansomwareDetector.EntropyBurstCount + 2; i++)
        {
            verdict = detector.Observe(new FileObservation(
                9,
                @"C:\Tools\copy.exe",
                $@"C:\Users\A\Pictures\photo{i}.jpg",
                null,
                entropy,
                FileChangeKind.Created,
                now));
        }

        Assert.Null(verdict);
    }
}

public class ActivityPolicyTests
{
    [Fact]
    public void Unclear_install_behavior_asks_and_encryption_does_not()
    {
        var unknown = new ProcessIdentity(@"C:\Users\A\Downloads\setup.exe", "abc", null, false, "https://example.invalid/setup.exe", false);
        Assert.Equal(ActivityDecision.Prompt, ActivityPolicy.Decide(unknown, SensitiveAction.RegistryPersistence));
        Assert.Equal(ActivityDecision.BlockAndStop, ActivityPolicy.Decide(unknown, SensitiveAction.EncryptFiles));

        var trusted = unknown with { UserTrusted = true };
        Assert.Equal(ActivityDecision.Allow, ActivityPolicy.Decide(trusted, SensitiveAction.InstallerFileDrop));
        Assert.Equal(ActivityDecision.BlockAndStop, ActivityPolicy.Decide(trusted, SensitiveAction.EncryptFiles));

        var lolbin = new ProcessIdentity(@"C:\Windows\System32\msiexec.exe", "def", "Microsoft Windows", true, null, true);
        Assert.Equal(ActivityDecision.Prompt, ActivityPolicy.Decide(lolbin, SensitiveAction.InstallerFileDrop));
        Assert.False(ActivityPolicy.CanRememberTrust(lolbin));

        var component = new ProcessIdentity(@"C:\Windows\System32\svchost.exe", "fff", "Microsoft Windows", true, null, false);
        Assert.Equal(ActivityDecision.Allow, ActivityPolicy.Decide(component, SensitiveAction.RegistryPersistence));
    }
}

public class InstallUndoTests
{
    [Fact]
    public void Plans_file_registry_service_and_task_undo_with_safety_rails()
    {
        var document = new InstallJournalDocument
        {
            ShadowDevice = @"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy12",
            Files =
            {
                new FileChangeRecord { Kind = "Created", Path = @"C:\Program Files\Bad\bad.exe" },
                new FileChangeRecord { Kind = "Created", Path = @"C:\Windows\System32\kernel32.dll" },
                new FileChangeRecord { Kind = "Changed", Path = @"C:\Program Files\Game\Engine.dll" },
            },
            RunEntriesAdded = { new SnapshotItem { Key = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", ValueName = "Bad", Data = "bad.exe" } },
            ServicesAdded =
            {
                new SnapshotItem { Key = "BadUpdate", ValueName = "BadUpdate" },
                new SnapshotItem { Key = "WinDefend", ValueName = "WinDefend" },
            },
            TasksAdded = { @"\BadUpdate", @"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan", "Serve and Protect" },
        };

        var plan = InstallUndoPlanner.Plan(document);
        Assert.Contains(plan, action => action.Kind == UndoKind.DeleteAddedFile && action.PathOrKey.EndsWith("bad.exe", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(plan, action => action.PathOrKey.Contains("kernel32", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(plan, action => action.Kind == UndoKind.RestoreBinary && action.BackupPath!.Contains("Engine.dll", StringComparison.Ordinal));
        Assert.Contains(plan, action => action.Kind == UndoKind.RemoveService && action.ValueName == "BadUpdate");
        Assert.DoesNotContain(plan, action => action.ValueName == "WinDefend");
        Assert.Contains(plan, action => action.Kind == UndoKind.RemoveScheduledTask && action.PathOrKey == @"\BadUpdate");
        Assert.DoesNotContain(plan, action => action.PathOrKey.Contains("UpdateOrchestrator", StringComparison.Ordinal));
        Assert.Equal(
            @"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy12\Program Files\Game\Engine.dll",
            ShadowPath.Map(document.ShadowDevice, @"C:\Program Files\Game\Engine.dll"));
    }
}

public class MailAndStartupTests
{
    [Fact]
    public void Mail_settings_have_no_password_and_outlook_is_oauth()
    {
        var settings = new AlertSettings
        {
            Email = "person@example.com",
            Provider = MailProvider.Outlook,
            OutlookClientId = Guid.NewGuid().ToString(),
        };
        var json = JsonSerializer.Serialize(settings);
        Assert.DoesNotContain("password", json, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("smtp.gmail.com", AlertMailDefaults.Host(MailProvider.Gmail));
        Assert.Equal(587, AlertMailDefaults.Port(MailProvider.Gmail));
        Assert.Equal("smtp-mail.outlook.com", AlertMailDefaults.Host(MailProvider.Outlook));
        Assert.Equal(587, AlertMailDefaults.Port(MailProvider.Outlook));
        Assert.Equal("https://outlook.office.com/SMTP.Send", AlertMailDefaults.OutlookSmtpScope);
        Assert.Equal("https://login.microsoftonline.com/common", AlertMailDefaults.OutlookAuthority);
        Assert.True(AlertMailValidator.IsValidEmail("person@example.com"));
        Assert.False(AlertMailValidator.IsValidEmail("not an email"));
    }

    [Fact]
    public void User_picks_personal_or_microsoft_365_smtp()
    {
        Assert.Equal("smtp.gmail.com", AlertMailDefaults.Host(MailProvider.Gmail, OutlookSmtp.Microsoft365));
        Assert.Equal(587, AlertMailDefaults.Port(MailProvider.Gmail));
        Assert.Equal("smtp-mail.outlook.com", AlertMailDefaults.Host(MailProvider.Outlook, OutlookSmtp.Personal));
        Assert.Equal("smtp.office365.com", AlertMailDefaults.Host(MailProvider.Outlook, OutlookSmtp.Microsoft365));
        Assert.Equal(587, AlertMailDefaults.Port(MailProvider.Outlook));
        Assert.Equal(AlertMailDefaults.OutlookPersonalHost, AlertMailDefaults.Host(MailProvider.Outlook));
        Assert.Equal("http://localhost", AlertMailDefaults.OutlookRedirectUri);
        Assert.Contains("Mobile and desktop applications", AlertMailDefaults.OutlookAppRegistrationHelp, StringComparison.Ordinal);
        Assert.Contains("http://localhost", AlertMailDefaults.OutlookAppRegistrationHelp, StringComparison.Ordinal);
        Assert.Contains("Allow public client flows", AlertMailDefaults.OutlookAppRegistrationHelp, StringComparison.Ordinal);

        var settings = new AlertSettings
        {
            Email = "person@contoso.com",
            Provider = MailProvider.Outlook,
            OutlookSmtp = OutlookSmtp.Microsoft365,
            OutlookClientId = Guid.NewGuid().ToString(),
        };
        var json = JsonSerializer.Serialize(settings);
        Assert.Contains("Microsoft365", json, StringComparison.Ordinal);
        Assert.DoesNotContain("password", json, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Interactive_outlook_sign_in_uses_loopback_redirect()
    {
        var path = Path.Combine(Repo.Root(), "src", "ServeAndProtect.App", "AlertSender.cs");
        var text = File.ReadAllText(path);
        Assert.Contains(".WithRedirectUri(AlertMailDefaults.OutlookRedirectUri)", text, StringComparison.Ordinal);
        Assert.DoesNotContain("WithDefaultRedirectUri", text, StringComparison.Ordinal);
        Assert.DoesNotContain("urn:ietf:wg:oauth:2.0:oob", text, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("OutlookSignInError.ForLog", File.ReadAllText(Path.Combine(Repo.Root(), "src", "ServeAndProtect.App", "Ui", "WizardForm.cs")), StringComparison.Ordinal);
    }

    [Fact]
    public void Sign_in_error_keeps_the_msal_code_and_AADSTS_detail()
    {
        var server = new FakeMsalException(
            "invalid_client",
            "A configuration issue is preventing authentication - check the error message from the server for details. You can modify the configuration in the application registration portal. Original exception: AADSTS7000218: The request body must contain the following parameter: 'client_assertion' or 'client_secret'.");
        var text = OutlookSignInError.Format(server);
        Assert.Contains("invalid_client", text, StringComparison.Ordinal);
        Assert.Contains("AADSTS7000218", text, StringComparison.Ordinal);
        Assert.Contains("client_secret", text, StringComparison.Ordinal);
        Assert.Contains("AADSTS7000218", OutlookSignInError.ForLog(server), StringComparison.Ordinal);
        Assert.Equal("Outlook needs an Azure public client id.", OutlookSignInError.Format(new InvalidOperationException("Outlook needs an Azure public client id.")));
    }

    private sealed class FakeMsalException : Exception
    {
        public FakeMsalException(string errorCode, string message) : base(message) => ErrorCode = errorCode;

        public string ErrorCode { get; }
    }

    [Fact]
    public void Grok_link_prefills_the_question_and_strips_secrets()
    {
        var link = GrokReview.Create(
            "Startup entry",
            "Program: C:\\Temp\\setup.exe\r\nPublisher: Example Publisher\r\nSignature: signed\r\nSHA-256: ABCDEF\r\nDownload source: https://example.invalid/setup.exe\r\npassword=super-secret-value\r\nAuthorization: Bearer abc.def.ghi");
        Assert.Contains(@"C:\Temp\setup.exe", link.Question, StringComparison.Ordinal);
        Assert.Contains("Example Publisher", link.Question, StringComparison.Ordinal);
        Assert.Contains("ABCDEF", link.Question, StringComparison.Ordinal);
        Assert.Contains("check the web", link.Question, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("super-secret-value", link.Question, StringComparison.Ordinal);
        Assert.DoesNotContain("abc.def.ghi", link.Question, StringComparison.Ordinal);
        Assert.StartsWith("https://grok.com/?q=", link.OpenUrl, StringComparison.Ordinal);
        Assert.True(link.PrefillsQuestion);
        Assert.Contains("setup.exe", Uri.UnescapeDataString(link.OpenUrl), StringComparison.Ordinal);

        var tooLong = GrokReview.Create("Ransomware alert", new string('a', 5000));
        Assert.False(tooLong.PrefillsQuestion);
        Assert.Equal("https://grok.com/", tooLong.OpenUrl);
    }

    [Fact]
    public void Ai_account_requests_do_not_include_a_key_and_ask_for_web_search()
    {
        const string secret = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz";
        Assert.Equal(3, AiProviderCatalog.All.Count);
        foreach (var provider in AiProviderCatalog.All)
        {
            Assert.True(AiProviderCatalog.ApiWebSearchIsDocumented(provider));
            var call = AiAskRequest.Create(provider, "Publisher Example SHA-256 ABCDEF " + secret);
            Assert.Contains("web_search", call.Body, StringComparison.Ordinal);
            Assert.DoesNotContain(secret, call.Body, StringComparison.Ordinal);
            Assert.DoesNotContain("sk-ant", call.Body, StringComparison.Ordinal);
            Assert.DoesNotContain(secret, string.Join(" ", call.PublicHeaders.Values), StringComparison.Ordinal);
        }

        var claude = AiAskRequest.Create(AiProvider.Claude, "hello");
        Assert.Equal("x-api-key", claude.SecretHeaderName);
        Assert.Equal("", claude.SecretHeaderPrefix);
        Assert.Equal(AiModelCatalog.AnthropicVersion, claude.PublicHeaders["anthropic-version"]);
        var grok = AiAskRequest.Create(AiProvider.Grok, "hello");
        Assert.Equal("Authorization", grok.SecretHeaderName);
        Assert.Equal("Bearer ", grok.SecretHeaderPrefix);

        Assert.StartsWith("https://grok.com/?q=", AiReview.Website(AiProvider.Grok, "Hosts change", "Writer: C:\\Temp\\a.exe").OpenUrl, StringComparison.Ordinal);
        Assert.StartsWith("https://chatgpt.com/?q=", AiReview.Website(AiProvider.ChatGpt, "Hosts change", "Writer: C:\\Temp\\a.exe").OpenUrl, StringComparison.Ordinal);
        Assert.StartsWith("https://claude.ai/new?q=", AiReview.Website(AiProvider.Claude, "Hosts change", "Writer: C:\\Temp\\a.exe").OpenUrl, StringComparison.Ordinal);
        Assert.Equal("Answer text", AiAskRequest.ReadAnswer("{\"output_text\":\"Answer text\"}"));
        Assert.Contains("From Claude", AiAskRequest.ReadAnswer("{\"content\":[{\"type\":\"text\",\"text\":\"From Claude\"}]}"), StringComparison.Ordinal);

        var config = File.ReadAllText(Path.Combine(Repo.Root(), "src", "ServeAndProtect.App", "UserConfig.cs"));
        Assert.DoesNotContain("ApiKey", config, StringComparison.Ordinal);
        Assert.DoesNotContain("sk-", config, StringComparison.Ordinal);
    }

    [Fact]
    public void Closing_the_window_keeps_the_guard_running()
    {
        Assert.True(ScheduledTaskGuard.ShouldKeepRunning(AppCloseReason.UserClosedWindow));
        Assert.False(ScheduledTaskGuard.ShouldKeepRunning(AppCloseReason.ExitMenu));
        Assert.False(ScheduledTaskGuard.ShouldKeepRunning(AppCloseReason.Uninstall));
        Assert.False(ScheduledTaskGuard.ShouldKeepRunning(AppCloseReason.WindowsShutdown));
    }

    [Fact]
    public void Scheduled_task_changes_are_parsed_and_judged_without_windows()
    {
        const string list = """
            Folder: \
            TaskName: \Serve and Protect
            Task To Run: C:\Program Files\Serve and Protect\ServeAndProtect.exe
            Author: PC\User
            Scheduled Task State: Enabled

            Folder: \
            TaskName: \Microsoft\Windows\UpdateOrchestrator\Schedule Scan
            Task To Run: C:\Windows\System32\usoclient.exe Start
            Author: Microsoft
            Scheduled Task State: Enabled

            Folder: \
            TaskName: \TempUpdater
            Task To Run: C:\Users\A\AppData\Local\Temp\update.exe
            Author: PC\User
            Scheduled Task State: Enabled

            Folder: \
            TaskName: \Encoded
            Task To Run: powershell.exe -enc SQBFAFgA
            Author: PC\User
            Scheduled Task State: Disabled
            """;

        var tasks = ScheduledTaskGuard.ParseList(list);
        Assert.Equal(4, tasks.Count);
        Assert.Equal(@"\TempUpdater", tasks[2].Name);
        Assert.False(tasks[3].Enabled);
        Assert.Equal(ScheduledTaskSuspicion.None, ScheduledTaskGuard.Classify(tasks[0]));
        Assert.Equal(ScheduledTaskSuspicion.None, ScheduledTaskGuard.Classify(tasks[1]));
        Assert.Equal(ScheduledTaskSuspicion.UserWritableTarget, ScheduledTaskGuard.Classify(tasks[2]));
        Assert.Equal(ScheduledTaskSuspicion.EncodedOrDownload, ScheduledTaskGuard.Classify(tasks[3]));

        Assert.Equal(TaskWatchDecision.Allow, ScheduledTaskGuard.Decide(tasks[0], false, false));
        Assert.Equal(TaskWatchDecision.Allow, ScheduledTaskGuard.Decide(tasks[1], false, true));
        Assert.Equal(TaskWatchDecision.Prompt, ScheduledTaskGuard.Decide(tasks[2], false, false));
        Assert.Equal(TaskWatchDecision.Allow, ScheduledTaskGuard.Decide(tasks[2], creatorIsTrusted: true, creatorIsWindowsComponent: false));

        var previous = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [tasks[1].Name] = ScheduledTaskGuard.Fingerprint(tasks[1]),
        };
        var changes = ScheduledTaskGuard.Diff(previous, tasks);
        Assert.Contains(changes, change => change.IsNew && change.Task.Name == @"\TempUpdater");
        Assert.DoesNotContain(changes, change => change.Task.Name == tasks[1].Name);
        Assert.False(ScheduledTaskGuard.IsSafeToDelete(@"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan"));
        Assert.False(ScheduledTaskGuard.IsSafeToDelete(@"\Serve and Protect"));
        Assert.True(ScheduledTaskGuard.IsSafeToDelete(@"\TempUpdater"));
    }

    [Fact]
    public void Program_icon_contains_tray_sizes()
    {
        var path = Path.Combine(Repo.Root(), "src", "ServeAndProtect.App", "Assets", "ServeAndProtect.ico");
        var data = File.ReadAllBytes(path);
        Assert.Equal(0, data[0]);
        Assert.Equal(0, data[1]);
        Assert.Equal(1, data[2]);
        var count = data[4] + (data[5] << 8);
        var sizes = new List<int>();
        for (var i = 0; i < count; i++)
        {
            var width = data[6 + i * 16];
            sizes.Add(width == 0 ? 256 : width);
        }

        Assert.Contains(16, sizes);
        Assert.Contains(32, sizes);
    }

    [Fact]
    public void Startup_tasks_restore_defender_and_do_not_disable_it()
    {
        var exe = @"C:\Program Files\Serve and Protect\ServeAndProtect.exe";
        foreach (var xml in new[]
        {
            StartupTasks.InteractiveXml(exe),
            StartupTasks.BootRestoreXml(exe),
            StartupTasks.WatchdogXml(exe),
        })
        {
            var document = XDocument.Parse(xml);
            Assert.Contains(exe, xml, StringComparison.Ordinal);
            Assert.DoesNotContain("DisableRealtimeMonitoring $true", xml, StringComparison.Ordinal);
        }

        Assert.Contains("--ensure-defender", StartupTasks.BootRestoreXml(exe), StringComparison.Ordinal);
        Assert.Contains("--ensure-defender", StartupTasks.WatchdogXml(exe), StringComparison.Ordinal);
        Assert.DoesNotContain("--ensure-defender", StartupTasks.InteractiveXml(exe), StringComparison.Ordinal);
        Assert.Equal(3, StartupTasks.AllNames.Count);
    }

    [Fact]
    public void Honest_product_text_and_redaction()
    {
        Assert.Contains("not 100%", ProductText.NotPerfect, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("does not replace Defender", ProductText.AddsToDefender, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("not exempt", ProductText.GamePauseScope, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("password=[redacted]", SecretRedactor.Redact("password=super-secret-value"));
        Assert.Contains("[redacted]", SecretRedactor.Redact("Authorization: Bearer abc.def.ghi"), StringComparison.Ordinal);
    }

    [Fact]
    public void Defender_commands_are_paired_and_quoted()
    {
        Assert.Contains("-DisableRealtimeMonitoring $false", DefenderCommands.EnableRealtime, StringComparison.Ordinal);
        Assert.Contains("-DisableRealtimeMonitoring $true", DefenderCommands.DisableRealtime, StringComparison.Ordinal);
        Assert.Equal(
            "Add-MpPreference -ControlledFolderAccessAllowedApplications 'C:\\Games\\O''Brien\\Game.exe'",
            DefenderCommands.AllowControlledFolderApplication(@"C:\Games\O'Brien\Game.exe"));
    }

    [Fact]
    public void Extension_does_not_read_passwords_and_shares_rules()
    {
        var root = Repo.Root();
        var content = File.ReadAllText(Path.Combine(root, "extension", "content.js"));
        Assert.DoesNotContain(".value", content, StringComparison.Ordinal);
        Assert.DoesNotContain("keylog", content, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("localStorage", content, StringComparison.Ordinal);
        var canonical = File.ReadAllText(Path.Combine(root, "rules", "phishing-rules.json"));
        var copy = File.ReadAllText(Path.Combine(root, "extension", "rules.json"));
        Assert.Equal(canonical.Trim(), copy.Trim());
    }

    [Fact]
    public void Dns_restore_rejects_shell_metacharacters()
    {
        var commands = DnsRestoreCommands.BuildNetsh("Wi-Fi", dhcp: false, new[] { "1.1.1.1", "8.8.8.8" });
        Assert.Equal(2, commands.Count);
        Assert.Contains("1.1.1.1", commands[0]);
        Assert.Throws<ArgumentException>(() => DnsRestoreCommands.BuildNetsh("Eth&netsh", true, Array.Empty<string>()));
    }
}
