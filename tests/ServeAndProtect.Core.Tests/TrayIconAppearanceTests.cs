using ServeAndProtect.Core;
using Xunit;

namespace ServeAndProtect.Core.Tests;

public class TrayIconAppearanceTests
{
    [Fact]
    public void Kind_is_red_when_paused_grey_when_stopped_and_normal_when_protecting()
    {
        Assert.Equal(TrayIconKind.Paused, TrayIconAppearance.Kind(true, true));
        Assert.Equal(TrayIconKind.Normal, TrayIconAppearance.Kind(true, false));
        Assert.Equal(TrayIconKind.Stopped, TrayIconAppearance.Kind(false, false));
        Assert.Equal(TrayIconKind.Stopped, TrayIconAppearance.Kind(false, true));
        Assert.Equal(TrayIconKind.Stopped, TrayIconAppearance.Kind((PauseStateBody?)null));
    }

    [Fact]
    public void Tooltip_lists_running_checked_programs_by_file_name()
    {
        var state = new PauseStateBody(true, true, new List<string>
        {
            @"C:\Games\MyGame.exe",
            @"D:\Tools\editor.exe",
            @"C:\Games\MyGame.exe",
        });
        Assert.Equal("Serve and Protect: Defender paused for MyGame.exe, editor.exe", TrayIconAppearance.Tooltip("Serve and Protect", state));
        Assert.Equal("Serve and Protect: Defender paused for a checked program", TrayIconAppearance.Tooltip("Serve and Protect", new PauseStateBody(true, true, new List<string>())));
        Assert.Equal("Serve and Protect: protection is stopped", TrayIconAppearance.Tooltip("Serve and Protect", new PauseStateBody(false, false, null)));
        Assert.Equal("Serve and Protect 0.5.3", TrayIconAppearance.Tooltip("Serve and Protect", new PauseStateBody(true, false, null), "0.5.3"));
    }

    [Fact]
    public void Tooltip_stays_within_the_windows_length_limit()
    {
        var programs = Enumerable.Range(1, 40).Select(i => @"C:\Games\VeryLongProgramName" + i + ".exe").ToList();
        var text = TrayIconAppearance.Tooltip("Serve and Protect", new PauseStateBody(true, true, programs));
        Assert.True(text.Length <= TrayIconAppearance.TooltipMaxLength, text);
        Assert.StartsWith("Serve and Protect: Defender paused for ", text, StringComparison.Ordinal);
        Assert.Contains("more", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Pause_state_round_trips_on_the_pipe()
    {
        var body = new PauseStateBody(true, true, new List<string> { @"C:\Games\MyGame.exe" });
        var message = IpcMessage.Create(IpcTypes.PauseState, body, id: 9);
        using var stream = new MemoryStream();
        IpcCodec.WriteAsync(stream, message, CancellationToken.None).GetAwaiter().GetResult();
        stream.Position = 0;
        var read = IpcCodec.ReadAsync(stream, CancellationToken.None).GetAwaiter().GetResult();
        Assert.NotNull(read);
        Assert.Equal(IpcTypes.PauseState, read!.Type);
        var parsed = read.Read<PauseStateBody>();
        Assert.NotNull(parsed);
        Assert.True(parsed!.ProtectionRunning);
        Assert.True(parsed.DefenderPaused);
        Assert.Equal(@"C:\Games\MyGame.exe", parsed.Programs![0]);
    }

    [Fact]
    public void Running_checked_programs_are_the_ones_that_are_both_listed_and_running()
    {
        var checkedPaths = new[] { @"C:\Games\MyGame.exe", @"C:\Tools\editor.exe" };
        var running = new[] { @"C:\Windows\explorer.exe", @"C:\Games\MyGame.exe" };
        var result = DefenderPausePolicy.RunningChecked(checkedPaths, running);
        Assert.Equal(new[] { @"C:\Games\MyGame.exe" }, result);
        Assert.True(DefenderPausePolicy.ShouldPauseRealtimeProtection(checkedPaths, running));
    }

    [Fact]
    public void Tray_icon_files_include_the_required_sizes()
    {
        var assets = Path.Combine(Repo.Root(), "src", "ServeAndProtect.App", "Assets");
        foreach (var name in new[] { "ServeAndProtect.ico", "ServeAndProtect-paused.ico", "ServeAndProtect-stopped.ico" })
        {
            var path = Path.Combine(assets, name);
            Assert.True(File.Exists(path), path);
            var sizes = ReadIcoSizes(path);
            foreach (var need in new[] { 16, 20, 24, 32, 48 })
                Assert.True(sizes.Contains(need), name + " is missing " + need + "px. Has: " + string.Join(",", sizes));
        }
    }

    private static HashSet<int> ReadIcoSizes(string path)
    {
        var data = File.ReadAllBytes(path);
        Assert.True(data.Length >= 6);
        Assert.Equal(0, BitConverter.ToInt16(data, 0));
        Assert.Equal(1, BitConverter.ToInt16(data, 2));
        var count = BitConverter.ToUInt16(data, 4);
        var sizes = new HashSet<int>();
        for (var i = 0; i < count; i++)
        {
            var width = data[6 + i * 16];
            sizes.Add(width == 0 ? 256 : width);
        }

        return sizes;
    }
}
