using ServeAndProtect.Core;
using Xunit;

namespace ServeAndProtect.Core.Tests;

public class ProgramExeResolverTests
{
    [Fact]
    public void Prefers_the_known_game_exe_over_launcher_and_uninstaller()
    {
        var files = Files(
            ("unins000.exe", 700_000),
            ("SkyrimSELauncher.exe", 4_000_000),
            ("SkyrimSE.exe", 34_000_000));
        Assert.Equal(@"C:\game\SkyrimSE.exe", ProgramExeResolver.Choose(files, "Skyrim.SE.REPACK-KaOs Uninstaller v3.0"));
    }

    [Fact]
    public void Prefers_the_vr_exe_when_the_product_name_is_vr()
    {
        var files = Files(("unins000.exe", 1_000_000), ("SkyrimVR.exe", 35_000_000));
        Assert.Equal(@"F:\vr\SkyrimVR.exe", ProgramExeResolver.Choose(files, "The Elder Scrolls V Skyrim VR 22947"));
    }

    [Fact]
    public void Prefers_creation_kit_when_that_is_the_product_name()
    {
        var files = Files(
            ("SkyrimSE.exe", 37_000_000),
            ("CreationKit.exe", 47_000_000),
            ("SkyrimSELauncher.exe", 4_000_000),
            ("skse64_loader.exe", 200_000));
        Assert.Equal(@"C:\se\CreationKit.exe", ProgramExeResolver.Choose(files, "Skyrim Special Edition: Creation Kit"));
        Assert.Equal(@"C:\se\SkyrimSE.exe", ProgramExeResolver.Choose(files, "The Elder Scrolls V: Skyrim Special Edition"));
    }

    [Fact]
    public void Never_returns_an_uninstaller_or_crash_handler()
    {
        Assert.True(ProgramExeResolver.IsUninstallerOrSetup("unins000.exe"));
        Assert.True(ProgramExeResolver.IsUninstallerOrSetup("Uninstall.exe"));
        Assert.True(ProgramExeResolver.IsUninstallerOrSetup("Setup.exe"));
        Assert.True(ProgramExeResolver.IsCrashHandler("UnityCrashHandler64.exe"));
        Assert.Null(ProgramExeResolver.Choose(Files(("unins000.exe", 800_000), ("setup.exe", 900_000)), "Thing Uninstaller"));
        Assert.Null(ProgramExeResolver.ParseDisplayIcon(@"C:\game\unins000.exe"));
        Assert.Null(ProgramExeResolver.ParseDisplayIcon(@"C:\Steam\steam\games\icon.ico"));
        Assert.Equal(@"C:\game\App.exe", ProgramExeResolver.ParseDisplayIcon(@"C:\game\App.exe,0"));
    }

    [Fact]
    public void Falls_back_to_the_largest_real_exe()
    {
        var files = Files(("Helper.exe", 100_000), ("GameMain.exe", 50_000_000), ("UnityCrashHandler64.exe", 2_000_000));
        Assert.Equal(@"C:\other\GameMain.exe", ProgramExeResolver.Choose(files, "Some Game"));
    }

    [Fact]
    public void Offers_script_extender_loaders_as_extra_paths()
    {
        var files = Files(("SkyrimSE.exe", 37_000_000), ("skse64_loader.exe", 200_000));
        var chosen = ProgramExeResolver.Choose(files, "The Elder Scrolls V: Skyrim Special Edition");
        var extras = ProgramExeResolver.ScriptExtenderLoaders(files, chosen);
        Assert.Equal(@"C:\se\skse64_loader.exe", Assert.Single(extras));
        Assert.Equal("The Elder Scrolls V: Skyrim Special Edition (SKSE loader)", ProgramExeResolver.ScriptExtenderDisplayName("The Elder Scrolls V: Skyrim Special Edition"));
    }

    [Fact]
    public void Candidate_directories_include_install_location_and_parent_of_uninstall_folder()
    {
        var dirs = ProgramExeResolver.CandidateDirectories(
            @"D:\Games\The.Elder.Scrolls.V.Skyrim.AE.REPACK-KaOs\",
            @"""D:\Games\The.Elder.Scrolls.V.Skyrim.AE.REPACK-KaOs\Uninstall\unins000.exe""",
            null);
        Assert.Contains(@"D:\Games\The.Elder.Scrolls.V.Skyrim.AE.REPACK-KaOs", dirs, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(dirs, dir => dir.Contains("Steam", StringComparison.OrdinalIgnoreCase) && dir.EndsWith("Steam", StringComparison.OrdinalIgnoreCase));

        var steamUninstall = ProgramExeResolver.CandidateDirectories(
            @"C:\Steam\steamapps\common\Skyrim Special Edition",
            @"""C:\Steam\steam.exe"" steam://uninstall/489830",
            @"C:\Steam\steam\games\88cb.ico");
        Assert.Single(steamUninstall);
        Assert.Equal(@"C:\Steam\steamapps\common\Skyrim Special Edition", steamUninstall[0]);
    }

    [Fact]
    public void Preferred_names_load_from_the_resource_and_core_source_still_has_no_game_name()
    {
        Assert.Contains("SkyrimSE.exe", ProgramExeResolver.PreferredFileNames, StringComparer.OrdinalIgnoreCase);
        Assert.Contains("CreationKit.exe", ProgramExeResolver.PreferredFileNames, StringComparer.OrdinalIgnoreCase);
        Assert.Contains("skse64_loader.exe", ProgramExeResolver.PreferredFileNames, StringComparer.OrdinalIgnoreCase);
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
        }
    }

    [Fact]
    public void Steam_vdf_reads_libraries_app_ids_and_install_dirs()
    {
        const string vdf = """
            "libraryfolders"
            {
            	"0"
            	{
            		"path"		"C:\\Steam"
            		"apps"
            		{
            			"489830"		"1"
            			"202480"		"1"
            		}
            	}
            }
            """;
        const string manifest = """
            "AppState"
            {
            	"appid"		"489830"
            	"name"		"The Elder Scrolls V: Skyrim Special Edition"
            	"installdir"		"Skyrim Special Edition"
            }
            """;
        Assert.Equal(@"C:\Steam", Assert.Single(SteamVdf.LibraryPaths(vdf)));
        var app = SteamVdf.ParseAppState(manifest);
        Assert.NotNull(app);
        Assert.Equal("489830", app!.AppId);
        Assert.Equal("Skyrim Special Edition", app.InstallDir);
        Assert.Equal(@"C:\Steam\steamapps\common\Skyrim Special Edition", SteamVdf.CommonFolder(@"C:\Steam", app.InstallDir));
        Assert.Equal("489830", SteamVdf.AppIdFrom("Steam App 489830", null));
        Assert.Equal("202480", SteamVdf.AppIdFrom(null, @"""C:\steam\steam.exe"" steam://uninstall/202480"));
    }

    private static List<ProgramExeResolver.TopLevelFile> Files(params (string Name, long Length)[] files)
    {
        var folder = files.Any(file => file.Name.Contains("VR", StringComparison.OrdinalIgnoreCase))
            ? @"F:\vr"
            : files.Any(file => file.Name.Contains("CreationKit", StringComparison.OrdinalIgnoreCase)
                || file.Name.Contains("skse", StringComparison.OrdinalIgnoreCase))
                ? @"C:\se"
                : files.Any(file => file.Name.Equals("GameMain.exe", StringComparison.OrdinalIgnoreCase))
                    ? @"C:\other"
                    : @"C:\game";
        return files.Select(file => new ProgramExeResolver.TopLevelFile(folder + "\\" + file.Name, file.Name, file.Length)).ToList();
    }
}

public class SettingsIniTests
{
    [Fact]
    public void Round_trips_setup_choices_and_refuses_secrets()
    {
        var original = new SetupIni
        {
            WizardPage = 4,
            FirstRunComplete = false,
            AlertEmail = "person@example.com",
            Provider = "Outlook",
            OutlookSmtp = "Microsoft365",
            OutlookClientId = "9f16bf51-c0a7-48b8-9bfc-9ca18b544e00",
            CheckedExecutables = { @"C:\Games\Game.exe", @"C:\Modding\MO2\ModOrganizer.exe" },
            ControlledFolderAllowedByUser = { @"C:\Games\Game.exe" },
            ControlledFolderAccessWanted = true,
            RecommendedAsrWanted = false,
            AiProvidersChecked = { "Grok" },
        };

        var text = original.ToIni();
        Assert.Contains("person@example.com", text, StringComparison.Ordinal);
        Assert.Contains("wizard_page=4", text, StringComparison.Ordinal);
        foreach (var section in SettingsIni.Parse(text).Values)
        {
            Assert.DoesNotContain(section.Keys, key => SettingsIni.IsSecretKey(key));
            Assert.DoesNotContain(section.Values, value => value.Contains("password", StringComparison.OrdinalIgnoreCase) || value.Contains("token", StringComparison.OrdinalIgnoreCase));
        }

        var loaded = SetupIni.FromIni(text);
        Assert.Equal(4, loaded.WizardPage);
        Assert.False(loaded.FirstRunComplete);
        Assert.Equal("person@example.com", loaded.AlertEmail);
        Assert.Equal("Outlook", loaded.Provider);
        Assert.Equal("Microsoft365", loaded.OutlookSmtp);
        Assert.Equal("9f16bf51-c0a7-48b8-9bfc-9ca18b544e00", loaded.OutlookClientId);
        Assert.Equal(original.CheckedExecutables, loaded.CheckedExecutables);
        Assert.Equal(original.ControlledFolderAllowedByUser, loaded.ControlledFolderAllowedByUser);
        Assert.True(loaded.ControlledFolderAccessWanted);
        Assert.False(loaded.RecommendedAsrWanted);
        Assert.Equal(new[] { "Grok" }, loaded.AiProvidersChecked);

        var sneaky = SettingsIni.Write(new Dictionary<string, Dictionary<string, string>>
        {
            ["mail"] = new()
            {
                ["email"] = "a@b.com",
                ["gmail_password"] = "super-secret",
                ["refresh_token"] = "tok",
            },
        });
        Assert.DoesNotContain("super-secret", sneaky, StringComparison.Ordinal);
        Assert.DoesNotContain("tok", sneaky, StringComparison.Ordinal);
        var parsed = SettingsIni.Parse("gmail_password=super-secret\n[mail]\nemail=a@b.com\napi_key=abcd\n");
        Assert.Equal("a@b.com", SettingsIni.Get(SettingsIni.Section(parsed, "mail"), "email"));
        Assert.False(SettingsIni.Section(parsed, "mail").ContainsKey("api_key"));
        Assert.True(SettingsIni.IsSecretKey("gmail_password"));
        Assert.True(SettingsIni.IsSecretKey("msal_cache"));
    }
}
