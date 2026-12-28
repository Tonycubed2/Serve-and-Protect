using System.Text;
using System.Text.Json;
using ServeAndProtect.Core;
using Xunit;

namespace ServeAndProtect.Core.Tests;

public class ServiceUpgradeTests
{
    [Fact]
    public void Ipc_messages_round_trip_through_frames()
    {
        var message = IpcMessage.Create(IpcTypes.Prompt, new PromptBody("Startup entry", "C:\\Temp\\a.exe", true, "Trust"), id: 7);
        using var stream = new MemoryStream();
        IpcCodec.WriteAsync(stream, message, CancellationToken.None).GetAwaiter().GetResult();
        Assert.Equal(BitConverter.ToInt32(stream.ToArray(), 0), (int)stream.Length - 4);
        stream.Position = 0;
        var back = IpcCodec.ReadAsync(stream, CancellationToken.None).GetAwaiter().GetResult();
        Assert.NotNull(back);
        Assert.Equal(7, back!.Id);
        Assert.Equal(IpcTypes.Prompt, back.Type);
        var body = back.Read<PromptBody>();
        Assert.Equal("Startup entry", body!.Title);
        Assert.True(body.OfferTrust);
        Assert.Contains("\"type\"", Encoding.UTF8.GetString(IpcCodec.Encode(message)), StringComparison.Ordinal);
    }

    [Fact]
    public void Ipc_rejects_oversized_frames_and_ends_cleanly()
    {
        using var huge = new MemoryStream(BitConverter.GetBytes(IpcCodec.MaxFrameBytes + 1));
        Assert.ThrowsAny<Exception>(() => IpcCodec.ReadAsync(huge, CancellationToken.None).GetAwaiter().GetResult());
        using var empty = new MemoryStream();
        Assert.Null(IpcCodec.ReadAsync(empty, CancellationToken.None).GetAwaiter().GetResult());
    }

    [Fact]
    public void Ipc_accepts_only_the_installed_tray_exe()
    {
        const string tray = @"C:\Program Files\Serve and Protect\ServeAndProtect.exe";
        Assert.True(IpcPolicy.AcceptClient(tray, @"c:\program files\serve and protect\ServeAndProtect.exe", null, false, null, false));
        Assert.False(IpcPolicy.AcceptClient(tray, @"C:\Users\x\Downloads\ServeAndProtect.exe", null, false, null, false));
        Assert.False(IpcPolicy.AcceptClient(tray, null, null, false, null, false));
        Assert.False(IpcPolicy.AcceptClient(tray, tray, "Pub", true, "Other", true));
        Assert.True(IpcPolicy.AcceptClient(tray, tray, "Pub", true, "Pub", true));
        Assert.Contains("(A;;GRGW;;;IU)", IpcPolicy.PipeSddl, StringComparison.Ordinal);
        Assert.DoesNotContain(";;;WD)", IpcPolicy.PipeSddl, StringComparison.Ordinal);
        Assert.Equal("Block", IpcPolicy.SafePromptDefault);
        Assert.False(IpcPolicy.SafeYesNoDefault);
    }

    [Theory]
    [InlineData("0.5.0", "0.4.9", 1)]
    [InlineData("v0.5.0", "0.5.0", 0)]
    [InlineData("0.5.0", "0.5.0-beta.1", 1)]
    [InlineData("0.5.0-beta.2", "0.5.0-beta.10", -1)]
    [InlineData("1.0.0", "0.99.99", 1)]
    [InlineData("0.5.0+abc", "0.5.0", 0)]
    public void Versions_compare_like_semver(string left, string right, int sign)
    {
        Assert.True(AppVersion.TryParse(left, out var a));
        Assert.True(AppVersion.TryParse(right, out var b));
        Assert.Equal(sign, Math.Sign(a.CompareTo(b)));
    }

    [Fact]
    public void Old_release_tags_and_junk_parse_safely()
    {
        Assert.True(AppVersion.TryParse("v0.4.0-0c54229", out var old));
        Assert.True(AppVersion.Parse("0.5.0") > old);
        Assert.False(AppVersion.TryParse("latest", out _));
        Assert.False(AppVersion.TryParse("", out _));
    }

    private static ReleaseInfo Release(string tag, bool pre, params string[] assets) =>
        new(tag, tag, "notes", pre, false, DateTimeOffset.Now,
            assets.Select(name => new ReleaseAsset(name, "https://github.com/Tonycubed2/Serve-and-Protect/releases/download/" + tag + "/" + name, name.EndsWith(".exe") ? 5_175_393 : 100, name.EndsWith(".exe") ? "sha256:" + new string('a', 64) : null)).ToList(), "");

    [Fact]
    public void Update_picks_the_newest_release_with_an_installer()
    {
        var releases = new[]
        {
            Release("v0.6.0", true, "ServeAndProtect-Setup-0.6.0.exe", "ServeAndProtect-Setup-0.6.0.exe.sha256"),
            Release("v0.5.1", false, "ServeAndProtect-Setup-0.5.1.exe", "SHA256SUMS.txt"),
            Release("v0.7.0", false, "ServeAndProtect-0.7.0-win-x64.zip"),
            Release("v0.4.0", false, "ServeAndProtect-Setup-0.4.0.exe"),
        };
        var current = AppVersion.Parse("0.5.0");
        var withPre = UpdatePolicy.Newest(current, releases, includePrereleases: true);
        Assert.Equal("0.6.0", withPre!.Version.ToString());
        Assert.Equal("ServeAndProtect-Setup-0.6.0.exe.sha256", withPre.ChecksumFile!.Name);
        var stable = UpdatePolicy.Newest(current, releases, includePrereleases: false);
        Assert.Equal("0.5.1", stable!.Version.ToString());
        Assert.Equal("SHA256SUMS.txt", stable.ChecksumFile!.Name);
        Assert.Null(UpdatePolicy.Newest(AppVersion.Parse("0.6.0"), releases, true));
    }

    [Fact]
    public void Update_checksums_come_from_digest_or_checksum_file()
    {
        var hex = new string('b', 64);
        Assert.Equal(hex, UpdatePolicy.FromDigest("sha256:" + hex.ToUpperInvariant()));
        Assert.Null(UpdatePolicy.FromDigest("md5:abc"));
        Assert.Null(UpdatePolicy.FromDigest("sha256:short"));
        Assert.Equal(hex, UpdatePolicy.FromChecksumFile(hex + "  ServeAndProtect-Setup-0.5.0.exe\n" + new string('c', 64) + " *other.zip", "ServeAndProtect-Setup-0.5.0.exe"));
        Assert.Equal(hex, UpdatePolicy.FromChecksumFile(hex + "\n", "anything.exe"));
        var hash = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes("x"));
        Assert.True(UpdatePolicy.HashMatches(Convert.ToHexString(hash), hash));
        Assert.False(UpdatePolicy.HashMatches(hex, hash));
        Assert.True(UpdatePolicy.DueForDailyCheck(null, DateTimeOffset.Now));
        Assert.False(UpdatePolicy.DueForDailyCheck(DateTimeOffset.Now.AddHours(-2), DateTimeOffset.Now));
        Assert.True(UpdatePolicy.DueForDailyCheck(DateTimeOffset.Now.AddHours(-25), DateTimeOffset.Now));
    }

    [Fact]
    public void Settings_migrate_from_schema_one_and_keep_user_values()
    {
        const string old = "[setup]\nfirst_run_complete=true\n[alerts]\nemail_only_on_malware=false\n[ai]\ngrok_model=grok-4\n";
        var result = SettingsMigrator.Migrate(old);
        Assert.Equal(1, result.FromVersion);
        Assert.Equal(SettingsMigrator.CurrentSchema, result.ToVersion);
        Assert.NotEmpty(result.Changes);
        var ini = SetupIni.FromIni(result.Text);
        Assert.True(ini.FirstRunComplete);
        Assert.False(ini.EmailOnlyOnMalware);
        Assert.Equal("grok-4", ini.GrokModel);
        Assert.False(ini.AiAutoVet);
        Assert.True(ini.CheckForUpdatesDaily);
        Assert.True(ini.AutoUpdate);
        Assert.Equal(SettingsMigrator.CurrentSchema, SettingsMigrator.SchemaOf(result.Text));
        var again = SettingsMigrator.Migrate(result.Text);
        Assert.Empty(again.Changes);
        var newer = SettingsMigrator.Migrate("[meta]\nschema=99\n[setup]\nfirst_run_complete=true\n");
        Assert.Equal(99, newer.ToVersion);
        Assert.Empty(newer.Changes);
    }

    [Fact]
    public void Settings_keep_ai_engines_base_urls_and_models()
    {
        var ini = new SetupIni { AiProvidersChecked = ["Ollama", "Claude"], AiAutoVet = true };
        ini.SetAiModel(AiProvider.Ollama, "qwen3:8b");
        ini.SetAiBaseUrl(AiProvider.Ollama, "http://192.168.1.5:11434/v1");
        ini.SetAiBaseUrl(AiProvider.Claude, "https://api.anthropic.com");
        var back = SetupIni.FromIni(ini.ToIni());
        Assert.Equal("qwen3:8b", back.AiModel(AiProvider.Ollama));
        Assert.Equal("http://192.168.1.5:11434/v1", back.AiBaseUrl(AiProvider.Ollama));
        Assert.Equal("https://api.anthropic.com", back.AiBaseUrl(AiProvider.Claude));
        Assert.Equal(new[] { "Ollama", "Claude" }, back.AiProvidersChecked);
        Assert.True(back.AiAutoVet);
        Assert.DoesNotContain("sk-", ini.ToIni(), StringComparison.Ordinal);
    }

    private static UninstallOptions Options(bool delete, string folder = @"C:\ProgramData\ServeAndProtect") => new(
        delete,
        folder,
        ["Path|C:\\Games\\Skyrim\\SkyrimSE.exe"],
        ["{12345678-1234-1234-1234-1234567890AB}", "not-a-guid; rm -rf"],
        [@"C:\Program Files\Serve and Protect\ServeAndProtect.exe"],
        [@"SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist|abc;https://x"]);

    [Fact]
    public void Uninstall_turns_defender_on_and_never_turns_anything_off()
    {
        var steps = UninstallPlanner.Plan(Options(delete: false));
        Assert.Equal(UninstallStepKind.StopService, steps[0].Kind);
        Assert.Equal(UninstallStepKind.DeleteService, steps[1].Kind);
        Assert.Contains(steps, step => step.Kind == UninstallStepKind.TurnOnRealtimeProtection);
        Assert.Equal(3, steps.Count(step => step.Kind == UninstallStepKind.DeleteScheduledTask));
        Assert.Contains(steps, step => step.Kind == UninstallStepKind.RemoveDefenderExclusion);
        Assert.Contains(steps, step => step.Kind == UninstallStepKind.RemoveExtensionPolicy);
        Assert.Contains(steps, step => step.Kind == UninstallStepKind.KeepDataFolder);
        Assert.DoesNotContain(steps, step => step.Kind is UninstallStepKind.DeleteOwnSnapshot or UninstallStepKind.DeleteDataFolder);
        var names = Enum.GetNames<UninstallStepKind>();
        Assert.DoesNotContain(names, name => name.Contains("Asr", StringComparison.OrdinalIgnoreCase) || name.Contains("Disable", StringComparison.OrdinalIgnoreCase));
        var exclusionIndex = steps.ToList().FindIndex(step => step.Kind == UninstallStepKind.RemoveDefenderExclusion);
        var realtimeIndex = steps.ToList().FindIndex(step => step.Kind == UninstallStepKind.TurnOnRealtimeProtection);
        Assert.True(exclusionIndex < realtimeIndex);
    }

    [Fact]
    public void Uninstall_deletes_data_and_own_snapshots_only_when_asked_and_safe()
    {
        var steps = UninstallPlanner.Plan(Options(delete: true));
        var snapshots = steps.Where(step => step.Kind == UninstallStepKind.DeleteOwnSnapshot).ToList();
        Assert.Single(snapshots);
        Assert.Equal("{12345678-1234-1234-1234-1234567890AB}", snapshots[0].Target);
        Assert.Contains(steps, step => step.Kind == UninstallStepKind.DeleteDataFolder);
        Assert.DoesNotContain(UninstallPlanner.Plan(Options(true, @"C:\")), step => step.Kind == UninstallStepKind.DeleteDataFolder);
        Assert.DoesNotContain(UninstallPlanner.Plan(Options(true, @"C:\Users")), step => step.Kind == UninstallStepKind.DeleteDataFolder);
        Assert.False(UninstallPlanner.IsSafeDataFolder(@"C:\ProgramData"));
        Assert.True(UninstallPlanner.IsSafeDataFolder(@"C:\ProgramData\ServeAndProtect"));
    }

    [Fact]
    public void Service_registration_is_quoted_auto_start_and_restarts_three_times()
    {
        var create = ServiceSetup.CreateArguments(@"C:\Program Files\Serve and Protect\ServeAndProtect.Service.exe");
        Assert.Equal("create", create[0]);
        Assert.Contains("\"C:\\Program Files\\Serve and Protect\\ServeAndProtect.Service.exe\"", create);
        Assert.Equal("auto", create[create.ToList().IndexOf("start=") + 1]);
        Assert.Equal("LocalSystem", create[create.ToList().IndexOf("obj=") + 1]);
        var failure = ServiceSetup.FailureArguments();
        var actions = failure[failure.ToList().IndexOf("actions=") + 1];
        Assert.Equal(3, actions.Split('/').Count(part => part == "restart"));
        Assert.Equal(new[] { "failureflag", ServiceSetup.ServiceName, "1" }, ServiceSetup.FailureFlagArguments());
        Assert.Contains(StartupTasks.BootRestoreTaskName, StartupTasks.RetiredNames);
        Assert.DoesNotContain(StartupTasks.BootRestoreTaskName, StartupTasks.InstalledNames);
        var tray = StartupTasks.TrayXml(@"C:\Program Files\Serve and Protect\ServeAndProtect.exe");
        Assert.Contains("S-1-5-32-545", tray, StringComparison.Ordinal);
        Assert.Contains("--tray", tray, StringComparison.Ordinal);
        Assert.Contains("LeastPrivilege", tray, StringComparison.Ordinal);
        Assert.DoesNotContain("HighestAvailable", tray, StringComparison.Ordinal);
        Assert.Contains("0x1301bf", DataFolderAcl.SharedSddl, StringComparison.Ordinal);
        Assert.Contains("S-1-5-21-1-2-3-1105", DataFolderAcl.SecretsSddl("S-1-5-21-1-2-3-1105"), StringComparison.Ordinal);
        Assert.Equal("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", DataFolderAcl.SecretsSddl(null));
        Assert.False(DataFolderAcl.IsSafeSid("SYSTEM"));
        Assert.False(DataFolderAcl.IsSafeSid("S-1-5-21;calc.exe"));
        Assert.True(DataFolderAcl.IsSafeSid("S-1-5-21-1859620503-769484849-1074495151-1105"));
    }

    [Fact]
    public void Installer_script_and_release_workflow_exist_and_match_the_app()
    {
        var iss = File.ReadAllText(Path.Combine(Repo.Root(), "installer", "ServeAndProtect.iss"));
        Assert.Contains(ServiceSetup.InstallerAppId.Trim('{', '}'), iss, StringComparison.Ordinal);
        Assert.Contains("--post-install", iss, StringComparison.Ordinal);
        Assert.Contains("--uninstall-cleanup", iss, StringComparison.Ordinal);
        Assert.Contains(ServiceSetup.InstallFolderName, iss, StringComparison.Ordinal);
        var release = File.ReadAllText(Path.Combine(Repo.Root(), ".github", "workflows", "release.yml"));
        Assert.Contains("SHA256SUMS.txt", release, StringComparison.Ordinal);
        Assert.Contains("ServeAndProtect-Setup-", release, StringComparison.Ordinal);
        var props = File.ReadAllText(Path.Combine(Repo.Root(), "Directory.Build.props"));
        Assert.Contains("<Version>0.5.19</Version>", props, StringComparison.Ordinal);
        Assert.Contains("ReleaseDate", props, StringComparison.Ordinal);
        Assert.Contains("AssemblyMetadata", props, StringComparison.Ordinal);
        Assert.Contains("WizardSilent", iss, StringComparison.Ordinal);
        Assert.Contains("PrivilegesRequired=admin", iss, StringComparison.Ordinal);
        Assert.Contains("runasoriginaluser", iss, StringComparison.Ordinal);
        Assert.Contains("{cmd}", iss, StringComparison.Ordinal);
        var manifest = File.ReadAllText(Path.Combine(Repo.Root(), "src", "ServeAndProtect.App", "app.manifest"));
        Assert.Contains("asInvoker", manifest, StringComparison.Ordinal);
        Assert.DoesNotContain("requireAdministrator", manifest, StringComparison.Ordinal);
    }

    [Fact]
    public void Application_manifests_are_valid_xml_and_comments_do_not_contain_a_double_hyphen()
    {
        var root = Repo.Root();
        var manifests = Directory.GetFiles(root, "*.manifest", SearchOption.AllDirectories)
            .Where(path => !path.Split(Path.DirectorySeparatorChar).Contains("obj")
                && !path.Split(Path.DirectorySeparatorChar).Contains("bin"))
            .ToList();
        Assert.NotEmpty(manifests);
        foreach (var path in manifests)
        {
            var xml = File.ReadAllText(path);
            var settings = new System.Xml.XmlReaderSettings
            {
                DtdProcessing = System.Xml.DtdProcessing.Prohibit,
                XmlResolver = null,
                CheckCharacters = true,
            };
            using var reader = System.Xml.XmlReader.Create(new StringReader(xml), settings);
            var document = new System.Xml.XmlDocument();
            document.Load(reader);
            Assert.NotNull(document.DocumentElement);
            foreach (System.Text.RegularExpressions.Match comment in System.Text.RegularExpressions.Regex.Matches(xml, "<!--.*?-->", System.Text.RegularExpressions.RegexOptions.Singleline))
            {
                var inner = comment.Value[4..^3];
                Assert.DoesNotContain("--", inner, StringComparison.Ordinal);
            }
        }
    }
}
