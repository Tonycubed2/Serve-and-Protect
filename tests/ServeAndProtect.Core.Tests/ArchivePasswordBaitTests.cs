using ServeAndProtect.Core;
using Xunit;

namespace ServeAndProtect.Core.Tests;

public class ArchivePasswordBaitTests
{
    private const string WinRarTitle = "Enter password";
    private const string WinRarText =
        "Enter password for the encrypted archive 7L9DMFINMPOpkbZ0MElryi.7z.001\n" +
        "Show password\nUse for all archives\nOrganize passwords...\nOK\nCancel\nHelp";

    [Fact]
    public void WinRar_encrypted_archive_dialog_is_not_a_fake_microsoft_sign_in()
    {
        var decision = MicrosoftSignInGuard.Evaluate(WinRarOwner(WinRarTitle, WinRarText));
        Assert.Equal(SignInWindowKind.NotASignInPrompt, decision.Kind);
        Assert.False(decision.BlockPasswordEntry);
        Assert.False(decision.ShowOpener);
    }

    [Theory]
    [InlineData(@"C:\Program Files\WinRAR\WinRAR.exe", "Enter password", null)]
    [InlineData(@"C:\Program Files\7-Zip\7zFM.exe", "Enter password", "Enter password")]
    [InlineData(@"C:\Program Files\7-Zip\7zG.exe", "Enter password", null)]
    [InlineData(@"C:\Program Files\PeaZip\peazip.exe", "Enter password", "Password")]
    [InlineData(@"C:\Program Files\Bandizip\Bandizip.exe", "Password", "Enter password")]
    public void Generic_archive_password_titles_are_not_microsoft_sign_in(string path, string title, string? text)
    {
        var decision = MicrosoftSignInGuard.Evaluate(new WindowOwner(path, "Example", true, title, @"C:\Windows\explorer.exe", "Microsoft Windows", text));
        Assert.Equal(SignInWindowKind.NotASignInPrompt, decision.Kind);
        Assert.False(decision.BlockPasswordEntry);
    }

    [Fact]
    public void Bare_enter_password_from_an_unknown_program_is_not_a_microsoft_sign_in()
    {
        var decision = MicrosoftSignInGuard.Evaluate(new WindowOwner(
            @"C:\Users\A\AppData\Local\Temp\Invoice.exe",
            null,
            false,
            "Enter password",
            @"C:\Users\A\Downloads\setup.exe",
            null));
        Assert.Equal(SignInWindowKind.NotASignInPrompt, decision.Kind);
    }

    [Fact]
    public void Fake_microsoft_sign_in_still_fires_for_microsoft_account_titles()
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
    }

    [Fact]
    public void Fake_prompt_with_generic_title_still_fires_when_the_window_names_microsoft()
    {
        var fake = MicrosoftSignInGuard.Evaluate(new WindowOwner(
            @"C:\Users\A\AppData\Local\Temp\Invoice.exe",
            null,
            false,
            "Enter your password",
            @"C:\Users\A\Downloads\setup.exe",
            null,
            "Sign in to your Microsoft account\nPassword"));
        Assert.Equal(SignInWindowKind.FakePrompt, fake.Kind);
        Assert.True(fake.BlockPasswordEntry);
    }

    [Fact]
    public void Genuine_broker_enter_your_password_is_still_recognized()
    {
        var broker = MicrosoftSignInGuard.Evaluate(new WindowOwner(
            @"C:\Windows\System32\CredentialUIBroker.exe",
            "Microsoft Windows",
            true,
            "Enter your password",
            @"C:\Program Files\Browser\chrome.exe",
            "Google LLC"));
        Assert.Equal(SignInWindowKind.GenuineMicrosoftBroker, broker.Kind);
        Assert.False(broker.BlockPasswordEntry);
        Assert.True(broker.ShowOpener);
    }

    [Fact]
    public void WinRar_password_dialog_raises_the_archive_bait_alert()
    {
        var prompt = ArchivePasswordBaitGuard.Evaluate(
            @"C:\Program Files\WinRAR\WinRAR.exe",
            WinRarTitle,
            WinRarText,
            @"""C:\Program Files\WinRAR\WinRAR.exe"" ""D:\Parts\7L9DMFINMPOpkbZ0MElryi.7z.001""",
            new[] { "Extracting from 7L9DMFINMPOpkbZ0MElryi.7z.001" });
        Assert.True(prompt.Detected);
        Assert.Equal("7L9DMFINMPOpkbZ0MElryi.7z.001", prompt.ArchiveName);
        Assert.Equal(@"D:\Parts\7L9DMFINMPOpkbZ0MElryi.7z.001", prompt.ArchivePath);
        Assert.Contains("not a Microsoft sign-in", prompt.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(@"C:\Program Files\7-Zip\7zFM.exe", "Enter password")]
    [InlineData(@"C:\Program Files\7-Zip\7zG.exe", "Enter password")]
    [InlineData(@"C:\Program Files\PeaZip\peazip.exe", "Enter password")]
    [InlineData(@"C:\Program Files\Bandizip\Bandizip.exe", "Enter password")]
    public void Other_archive_tools_raise_the_archive_bait_alert(string path, string title)
    {
        var prompt = ArchivePasswordBaitGuard.Evaluate(path, title, "Enter password for the encrypted archive movie.7z");
        Assert.True(prompt.Detected);
        Assert.Equal("movie.7z", prompt.ArchiveName);
    }

    [Fact]
    public void WinRar_main_window_is_not_an_archive_password_prompt()
    {
        var prompt = ArchivePasswordBaitGuard.Evaluate(
            @"C:\Program Files\WinRAR\WinRAR.exe",
            @"D:\Parts\holiday.rar - WinRAR",
            "Add Extract Test View Delete Find");
        Assert.False(prompt.Detected);
    }

    [Fact]
    public void Command_line_and_window_text_identify_the_archive()
    {
        Assert.Equal(
            @"C:\Users\A\Downloads\show.7z.001",
            ArchivePasswordBaitGuard.ArchivePathFromCommandLine(
                @"""C:\Program Files\7-Zip\7zG.exe"" x ""C:\Users\A\Downloads\show.7z.001"""));
        Assert.Equal(
            "show.part1.rar",
            ArchivePasswordBaitGuard.ArchiveNameFromText("Enter password for the encrypted archive show.part1.rar"));
        Assert.Equal(
            "clip.7z.001",
            ArchivePasswordBaitGuard.ArchiveNameFromText("Extracting from clip.7z.001"));
    }

    [Fact]
    public void Resolve_finds_the_archive_in_downloads_when_the_window_only_shows_the_file_name()
    {
        var files = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
        {
            [@"C:\Users\A\Downloads"] = new[] { @"C:\Users\A\Downloads\7L9DMFINMPOpkbZ0MElryi.7z.001" },
        };
        var path = ArchivePasswordBaitGuard.ResolveArchivePath(
            @"""C:\Program Files\WinRAR\WinRAR.exe""",
            new[] { WinRarText },
            candidate => files.Values.SelectMany(item => item).Contains(candidate, StringComparer.OrdinalIgnoreCase),
            folder => files.TryGetValue(folder, out var list) ? list : Array.Empty<string>(),
            new[] { @"C:\Users\A\Downloads" });
        Assert.Equal(@"C:\Users\A\Downloads\7L9DMFINMPOpkbZ0MElryi.7z.001", path);
    }

    [Fact]
    public void Split_7z_siblings_are_discovered()
    {
        var folder = new[]
        {
            @"D:\Parts\7L9DMFINMPOpkbZ0MElryi.7z.001",
            @"D:\Parts\7L9DMFINMPOpkbZ0MElryi.7z.002",
            @"D:\Parts\7L9DMFINMPOpkbZ0MElryi.7z.003",
            @"D:\Parts\other.7z.001",
            @"D:\Parts\readme.txt",
        };
        var parts = ArchivePasswordBaitGuard.SiblingParts(@"D:\Parts\7L9DMFINMPOpkbZ0MElryi.7z.001", folder);
        Assert.Equal(
            new[]
            {
                @"D:\Parts\7L9DMFINMPOpkbZ0MElryi.7z.001",
                @"D:\Parts\7L9DMFINMPOpkbZ0MElryi.7z.002",
                @"D:\Parts\7L9DMFINMPOpkbZ0MElryi.7z.003",
            },
            parts);
    }

    [Fact]
    public void Split_rar_part_and_old_volume_siblings_are_discovered()
    {
        var parts = ArchivePasswordBaitGuard.SiblingParts(
            @"D:\Parts\movie.part1.rar",
            new[]
            {
                @"D:\Parts\movie.part1.rar",
                @"D:\Parts\movie.part2.rar",
                @"D:\Parts\other.part1.rar",
            });
        Assert.Equal(new[] { @"D:\Parts\movie.part1.rar", @"D:\Parts\movie.part2.rar" }, parts);

        var volumes = ArchivePasswordBaitGuard.SiblingParts(
            @"D:\Parts\show.r00",
            new[]
            {
                @"D:\Parts\show.rar",
                @"D:\Parts\show.r00",
                @"D:\Parts\show.r01",
                @"D:\Parts\other.rar",
            });
        Assert.Equal(new[] { @"D:\Parts\show.rar", @"D:\Parts\show.r00", @"D:\Parts\show.r01" }, volumes);
    }

    [Fact]
    public void Delete_recycles_existing_parts_and_reports_failures()
    {
        var root = Path.Combine(Path.GetTempPath(), "sap-archive-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var first = Path.Combine(root, "bait.7z.001");
            var second = Path.Combine(root, "bait.7z.002");
            var locked = Path.Combine(root, "bait.7z.003");
            File.WriteAllText(first, "one");
            File.WriteAllText(second, "two");
            File.WriteAllText(locked, "three");

            var plan = ArchivePasswordBaitGuard.PlanDeletion(first, Directory.GetFiles, File.Exists);
            Assert.Equal(3, plan.Parts.Count);

            var outcome = ArchivePasswordBaitGuard.Delete(
                plan.Parts,
                path =>
                {
                    if (path.Equals(locked, StringComparison.OrdinalIgnoreCase))
                        return false;
                    File.Delete(path);
                    return true;
                },
                File.Exists);

            Assert.Equal(2, outcome.Recycled.Count);
            Assert.Contains(outcome.Failed, item => item.Contains("bait.7z.003", StringComparison.OrdinalIgnoreCase));
            Assert.Contains("Moved to the Recycle Bin", outcome.Summary, StringComparison.Ordinal);
            Assert.Contains("Could not remove", outcome.Summary, StringComparison.Ordinal);
            Assert.False(File.Exists(first));
            Assert.False(File.Exists(second));
            Assert.True(File.Exists(locked));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void Alert_text_says_this_is_not_a_microsoft_sign_in()
    {
        var text = ArchivePasswordBaitGuard.DescribeAlert(
            @"C:\Program Files\WinRAR\WinRAR.exe",
            "win.rar GmbH",
            @"D:\Parts\7L9DMFINMPOpkbZ0MElryi.7z.001",
            new[]
            {
                @"D:\Parts\7L9DMFINMPOpkbZ0MElryi.7z.001",
                @"D:\Parts\7L9DMFINMPOpkbZ0MElryi.7z.002",
            },
            null,
            null);
        Assert.Contains("not a Microsoft sign-in", text, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Recycle Bin", text, StringComparison.Ordinal);
        Assert.Contains("7L9DMFINMPOpkbZ0MElryi.7z.002", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Fake Microsoft", text, StringComparison.OrdinalIgnoreCase);
    }

    private static WindowOwner WinRarOwner(string title, string text) => new(
        @"C:\Program Files\WinRAR\WinRAR.exe",
        "win.rar GmbH",
        true,
        title,
        @"C:\Windows\System32\dllhost.exe",
        null,
        text);
}
