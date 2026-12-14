using Xunit;

namespace ServeAndProtect.Core.Tests;

/// <summary>
/// 2026-12-13 23:17: three game screenshots (6 MB PNG files) were each written in four steps within 14 seconds. The detector counted
/// the steps, not the files, reached 12 "documents overwritten", and the Undo question blamed the game that was running.
/// </summary>
public class FalsePositiveEncryptionTests
{
    private static readonly DateTimeOffset Start = DateTimeOffset.Parse("2026-12-13T23:17:14-05:00");
    private static readonly double High = RansomwareDetector.ShannonEntropy(Enumerable.Range(0, 256).Select(i => (byte)i).ToArray());

    private static FileObservation Obs(string path, FileChangeKind kind, double seconds, int pid = 0, string process = "", double? entropy = null, string? old = null, bool trusted = false) =>
        new(pid, process, path, old, entropy, kind, Start.AddSeconds(seconds), trusted);

    private static RansomwareVerdict? Feed(RansomwareDetector detector, IEnumerable<FileObservation> events)
    {
        RansomwareVerdict? last = null;
        foreach (var item in events)
            last = detector.Observe(item) ?? last;
        return last;
    }

    [Fact]
    public void ThreeScreenshotsWrittenInSeveralStepsEachAreNotTwelveDocuments()
    {
        var detector = new RansomwareDetector();
        var events = new List<FileObservation>();
        var t = 0.0;
        foreach (var name in new[] { "Skyrim 2026-12-13 23-17-14.png", "Skyrim 2026-12-13 23-17-20.png", "Skyrim 2026-12-13 23-17-27.png" })
        {
            var path = @"C:\Users\tony\Pictures\" + name;
            events.Add(Obs(path, FileChangeKind.Created, t));
            for (var i = 0; i < 5; i++)
                events.Add(Obs(path, FileChangeKind.Changed, t + 0.02 * (i + 1), entropy: High));
            t += 6.5;
        }

        Assert.Null(Feed(detector, events));
    }

    [Fact]
    public void TheSameFileChangedManyTimesCountsOnce()
    {
        var detector = new RansomwareDetector();
        // An existing document (not created in the window), saved over and over: still one document.
        var events = Enumerable.Range(0, 40).Select(i => Obs(@"C:\Users\tony\Documents\report.docx", FileChangeKind.Changed, i * 0.2, 7, @"C:\Program Files\Word\word.exe", High));
        Assert.Null(Feed(detector, events));
    }

    [Fact]
    public void ManyDifferentExistingDocumentsOverwrittenWithRandomDataIsStillRansomware()
    {
        var detector = new RansomwareDetector();
        var events = Enumerable.Range(0, RansomwareDetector.EntropyBurstCount)
            .Select(i => Obs($@"C:\Users\tony\Documents\work\file{i}.docx", FileChangeKind.Changed, i * 0.5, 77, @"C:\Users\tony\AppData\Local\Temp\x.exe", High));
        var verdict = Feed(detector, events);
        Assert.NotNull(verdict);
        Assert.Equal(RansomwareSignal.HighEntropyDocumentBurst, verdict!.Signal);
        Assert.True(verdict.TerminateProcess);
        Assert.Contains("different documents", verdict.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void ExistingPicturesOverwrittenWithRandomDataIsStillRansomware()
    {
        var detector = new RansomwareDetector();
        var events = Enumerable.Range(0, RansomwareDetector.EntropyBurstCount)
            .Select(i => Obs($@"C:\Users\tony\Pictures\2019\img{i}.jpg", FileChangeKind.Changed, i, 0, "", High));
        Assert.NotNull(Feed(detector, events));
    }

    [Fact]
    public void RenamingToANewExtensionAndOverwritingStillTrips()
    {
        var detector = new RansomwareDetector();
        var verdict = Feed(detector, Enumerable.Range(0, RansomwareDetector.RansomExtensionBurstCount)
            .Select(i => Obs($@"C:\Users\tony\Documents\d{i}.docx.locked", FileChangeKind.Renamed, i, 5, @"C:\Temp\e.exe", old: $@"C:\Users\tony\Documents\d{i}.docx")));
        Assert.NotNull(verdict);
        Assert.Equal(RansomwareSignal.RansomExtensionBurst, verdict!.Signal);
    }

    [Fact]
    public void ARansomExtensionBurstOfOneFileCountsOnce()
    {
        var detector = new RansomwareDetector();
        var verdict = Feed(detector, Enumerable.Range(0, 30).Select(i => Obs(@"C:\Users\tony\Documents\a.docx.locked", FileChangeKind.Renamed, i * 0.1, 5, @"C:\Temp\e.exe")));
        Assert.Null(verdict);
    }

    [Fact]
    public void ATrustedWriterOnTheProgramsListOrASignedDevToolIsNotCounted()
    {
        var detector = new RansomwareDetector();
        var events = Enumerable.Range(0, 30)
            .Select(i => Obs($@"C:\Users\tony\Documents\build\out{i}.zip", FileChangeKind.Changed, i * 0.3, 12, @"C:\Program Files\dotnet\dotnet.exe", High, trusted: true));
        Assert.Null(Feed(detector, events));
        Assert.True(RansomwareDetector.IsKnownDevTool(@"C:\Program Files\Git\cmd\git.exe", signatureValid: false));
        Assert.True(RansomwareDetector.IsKnownDevTool(@"D:\tools\cl.exe", signatureValid: true));
        Assert.False(RansomwareDetector.IsKnownDevTool(@"C:\Users\tony\AppData\Local\Temp\git.exe", signatureValid: false));
        Assert.False(RansomwareDetector.IsKnownDevTool(@"C:\Users\tony\Downloads\encrypt.exe", signatureValid: true));
    }

    [Theory]
    [InlineData(@"D:\repo\.git\objects\ab\cdef0123.zip")]
    [InlineData(@"D:\repo\src\App\obj\Release\net8.0\app.zip")]
    [InlineData(@"C:\Users\tony\Documents\My Games\Skyrim Special Edition\Saves\Save1.zip")]
    [InlineData(@"F:\ModManager\overwrite\textures\a.png")]
    [InlineData(@"C:\Steam\steamapps\common\Some Game\Data\a.zip")]
    [InlineData(@"C:\Users\tony\AppData\Local\Temp\x.zip")]
    public void FoldersWhereProgramsWriteRandomLookingFilesAreNotCounted(string path)
    {
        Assert.True(RansomwareDetector.IsBulkWriteFolder(path));
        var detector = new RansomwareDetector();
        var dir = path[..path.LastIndexOf('\\')];
        var extension = path[path.LastIndexOf('.')..];
        var events = Enumerable.Range(0, 30).Select(i => Obs(dir + "\\f" + i + extension, FileChangeKind.Changed, i * 0.3, 0, "", High));
        Assert.Null(Feed(detector, events));
    }

    [Fact]
    public void TheCanaryAndRansomNamesAreNeverIgnored()
    {
        var detector = new RansomwareDetector();
        var canary = detector.Observe(Obs(@"C:\Users\tony\Documents\$sap-canary-1.txt", FileChangeKind.Changed, 0, 9, @"C:\Users\tony\Documents\my games\x.exe", trusted: true));
        Assert.NotNull(canary);
        Assert.Equal(RansomwareSignal.CanaryTouched, canary!.Signal);
    }

    // ---------- Starting a game is not an install ----------

    private static SnapshotCandidate Launch(string path, bool signed = false, bool motw = false, bool seen = false, bool listed = false) =>
        new(path, null, signed ? "Publisher" : null, signed, motw, false, seen, false, false, listed);

    [Fact]
    public void AGameOnTheProgramsListGetsNoSnapshotAndNoInstallSession()
    {
        var decision = SnapshotPolicy.Decide(Launch(@"C:\Steam\steamapps\common\Skyrim Special Edition\SkyrimSE.exe", listed: true));
        Assert.False(decision.Snapshot);
        Assert.Equal(SnapshotTrigger.None, decision.Trigger);
        // Not listed, but in a game library folder.
        Assert.False(SnapshotPolicy.Decide(Launch(@"C:\Steam\steamapps\common\Some Game\game.exe")).Snapshot);
        Assert.False(SnapshotPolicy.Decide(Launch(@"D:\Epic Games\Other\bin\other.exe")).Snapshot);
    }

    [Fact]
    public void InstallersAndDownloadsStillGetASnapshotEvenWhenListedOrInAGameFolder()
    {
        Assert.Equal(SnapshotTrigger.InstallerName, SnapshotPolicy.Decide(Launch(@"C:\Steam\steamapps\common\Game\Setup.exe", listed: true)).Trigger);
        Assert.Equal(SnapshotTrigger.InstallerName, SnapshotPolicy.Decide(Launch(@"C:\Steam\steamapps\common\Game\vcredist\install.exe")).Trigger);
        Assert.Equal(SnapshotTrigger.DownloadedFromInternet, SnapshotPolicy.Decide(Launch(@"C:\Users\tony\Downloads\game.exe", motw: true, listed: true)).Trigger);
    }

    [Fact]
    public void AnUnknownUnsignedProgramThatIsNotListedStillGetsASnapshot()
    {
        Assert.Equal(SnapshotTrigger.Unsigned, SnapshotPolicy.Decide(Launch(@"C:\Users\tony\AppData\Local\Temp\unknown.exe")).Trigger);
        Assert.Equal(SnapshotTrigger.NewProgram, SnapshotPolicy.Decide(Launch(@"C:\Tools\new.exe", signed: true)).Trigger);
    }

    [Fact]
    public void TheEnginePassesTheProgramsListAndOnlyBlamesTheInstallWhenTheWriterIsPartOfIt()
    {
        string App(params string[] parts) => File.ReadAllText(Path.Combine(new[] { Repo.Root(), "src", "ServeAndProtect.App" }.Concat(parts).ToArray())).Replace("\r\n", "\n", StringComparison.Ordinal);
        var engine = App("GuardEngine.cs");
        Assert.Contains("ListedPrograms = () => _config.CheckedExecutables,", engine, StringComparison.Ordinal);
        Assert.Contains("DateTimeOffset.Now, entropy is not null && IsTrustedBulkWriter(writer)));", engine, StringComparison.Ordinal);
        Assert.Contains("if (pid <= 0 || _sessionPids.ContainsKey(pid))\n                    OfferUndo(\"Possible encryption stopped\");", engine, StringComparison.Ordinal);
        var manager = App("InstallSnapshotManager.cs");
        Assert.Contains("IsListed(ProcessInspector.QueryPath(item.ParentPid))", manager, StringComparison.Ordinal);
        Assert.Contains("own, listed)", manager, StringComparison.Ordinal);
    }

    [Fact]
    public void CoreCodeNamesNoGame()
    {
        foreach (var file in Directory.GetFiles(Path.Combine(Repo.Root(), "src", "ServeAndProtect.Core"), "*.cs", SearchOption.AllDirectories))
            Assert.DoesNotContain("Skyrim", File.ReadAllText(file), StringComparison.OrdinalIgnoreCase);
    }
}
