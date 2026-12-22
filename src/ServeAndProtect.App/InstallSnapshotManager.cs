using System.Collections.Concurrent;
using System.Text.Json;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>The app's own snapshots, kept in snapshots.json so only these are ever deleted.</summary>
internal static class InstallSnapshotStore
{
    private static readonly object Sync = new();

    public static string FilePath => Path.Combine(AppPaths.Root, "snapshots.json");

    public static List<AppSnapshot> Load()
    {
        lock (Sync)
        {
            try
            {
                return File.Exists(FilePath)
                    ? JsonSerializer.Deserialize<List<AppSnapshot>>(File.ReadAllText(FilePath)) ?? new List<AppSnapshot>()
                    : new List<AppSnapshot>();
            }
            catch (Exception ex)
            {
                Log.Error("snapshots.json could not be read. " + ex.Message);
                return new List<AppSnapshot>();
            }
        }
    }

    public static void Save(List<AppSnapshot> list)
    {
        lock (Sync)
        {
            AppPaths.Ensure();
            File.WriteAllText(FilePath, JsonSerializer.Serialize(list, new JsonSerializerOptions { WriteIndented = true }));
        }
    }

    public static void Update(Action<List<AppSnapshot>> change)
    {
        lock (Sync)
        {
            var list = Load();
            change(list);
            Save(list);
        }
    }
}

/// <summary>
/// Takes a Volume Shadow Copy snapshot the moment an installer or unknown program starts, before it
/// can change files. The new process is suspended (capped at 10 seconds) until the snapshot exists.
/// A burst of child processes shares one snapshot; at most one snapshot per drive every 10 minutes.
/// </summary>
internal sealed class InstallSnapshotManager : IDisposable
{
    private const int MaxSeen = 5000;
    private readonly BlockingCollection<StartedProcess> _queue = new(new ConcurrentQueue<StartedProcess>(), 500);
    private readonly ConcurrentDictionary<int, DateTimeOffset> _queued = new();
    private readonly Action<SnapshotReady> _ready;
    private readonly Func<int, bool> _inSession;
    private readonly HashSet<string> _seen = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _seenSync = new();
    private readonly CancellationTokenSource _stop = new();
    private Thread? _worker;
    private System.Threading.Timer? _retentionTimer;
    private bool _seenDirty;

    /// <summary>The programs on the Programs list (games and tools the user chose). Starting one is not an install.</summary>
    public Func<IReadOnlyCollection<string>>? ListedPrograms { get; set; }

    private bool IsListed(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return false;
        try
        {
            return ListedPrograms?.Invoke().Any(listed => WinPath.SamePath(listed, path)) == true;
        }
        catch
        {
            return false;
        }
    }

    public InstallSnapshotManager(Action<SnapshotReady> ready, Func<int, bool> inSession)
    {
        _ready = ready;
        _inSession = inSession;
    }

    public sealed record StartedProcess(int Pid, int ParentPid, string? Path, bool Force = false);

    public sealed record SnapshotReady(int Pid, int ParentPid, string Path, string? Publisher, SnapshotDecision Decision, IReadOnlyList<JournalSnapshot> Snapshots, IReadOnlyList<string> Problems);

    public static string SeenFile => Path.Combine(AppPaths.Root, "seen-programs.json");

    public void Start(IEnumerable<string> runningPaths)
    {
        LoadSeen();
        lock (_seenSync)
        {
            foreach (var path in runningPaths.Where(path => !string.IsNullOrWhiteSpace(path)))
                _seenDirty |= _seen.Add(WinPath.Normalize(path));
        }

        SaveSeen();
        _worker = new Thread(Work) { IsBackground = true, Name = "Install snapshots" };
        _worker.Start();
        _retentionTimer = new System.Threading.Timer(_ => RunRetention(), null, TimeSpan.FromMinutes(2), TimeSpan.FromHours(1));
        var settings = SetupIniStore.Load().Snapshots;
        Log.Info("Install snapshots " + (settings.Enabled ? "on" : "off") + ": kept " + settings.RetentionDays + " days or the newest " + settings.MaxCount + ", whichever is fewer.");
    }

    public void Enqueue(int pid, int parentPid, string? path)
    {
        if (_stop.IsCancellationRequested || pid <= 4 || pid == Environment.ProcessId)
            return;
        var now = DateTimeOffset.Now;
        if (!_queued.TryAdd(pid, now))
            return;
        if (_queued.Count > 2000)
        {
            foreach (var old in _queued.Where(item => now - item.Value > TimeSpan.FromMinutes(5)).Select(item => item.Key).ToArray())
                _queued.TryRemove(old, out _);
        }

        _queue.TryAdd(new StartedProcess(pid, parentPid, path));
    }

    /// <summary>Takes or reuses a snapshot for a program that was flagged by another guard (for example after a prompt).</summary>
    public void RequestFor(int pid, int parentPid, string path)
    {
        _queued.TryRemove(pid, out _);
        _queue.TryAdd(new StartedProcess(pid, parentPid, path, Force: true));
    }

    private void Work()
    {
        try
        {
            foreach (var item in _queue.GetConsumingEnumerable(_stop.Token))
            {
                try
                {
                    Handle(item);
                }
                catch (Exception ex)
                {
                    Log.Error("Install snapshot check failed. " + ex);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Shutting down.
        }
    }

    private void Handle(StartedProcess item)
    {
        var settings = SetupIniStore.Load().Snapshots;
        if (!settings.Enabled)
            return;

        var path = string.IsNullOrWhiteSpace(item.Path) ? ProcessInspector.QueryPath(item.Pid) : item.Path!;
        if (string.IsNullOrWhiteSpace(path))
            return;

        var key = WinPath.Normalize(path);
        bool seen;
        lock (_seenSync)
            seen = _seen.Contains(key);
        // The service's own tray, updater and helpers live in its install folder: never an install to snapshot.
        var own = (Environment.ProcessPath is { } self && WinPath.Normalize(self) == key)
            || ProgramTrust.IsSelf(path, AppContext.BaseDirectory)
            || GuardEngine.IsOwnUpdater(path);

        // Cheap facts first; the signature is read only when the name and folder do not decide it.
        var motw = ProcessInspector.ReadMotw(path) is not null;
        var listed = IsListed(path) || (item.ParentPid > 4 && IsListed(ProcessInspector.QueryPath(item.ParentPid)));
        var preliminary = SnapshotPolicy.Decide(new SnapshotCandidate(path, null, null, true, motw, false, true, item.ParentPid == Environment.ProcessId, own, listed));
        SnapshotDecision decision;
        string? publisher = null;
        if (preliminary.Trigger is SnapshotTrigger.WindowsInstaller or SnapshotTrigger.InstallerName or SnapshotTrigger.DownloadedFromInternet
            || preliminary.Reason.StartsWith("Serve and Protect", StringComparison.Ordinal)
            || preliminary.Reason.StartsWith("Microsoft Defender", StringComparison.Ordinal)
            || preliminary.Reason.StartsWith("A Windows component", StringComparison.Ordinal))
        {
            decision = preliminary;
        }
        else
        {
            var signature = ProcessInspector.ReadSignature(path);
            publisher = signature.Publisher;
            decision = SnapshotPolicy.Decide(new SnapshotCandidate(path, null, publisher, signature.Valid, motw, false, seen, item.ParentPid == Environment.ProcessId, own, listed));
        }

        lock (_seenSync)
        {
            if (_seen.Count < MaxSeen && _seen.Add(key))
                _seenDirty = true;
        }

        if (!decision.Snapshot && item.Force && !own && !SnapshotPolicy.IsDefender(key, WinPath.FileName(key)) && item.ParentPid != Environment.ProcessId)
            decision = new SnapshotDecision(SnapshotTrigger.NewProgram, "Another guard flagged this program.");
        if (!decision.Snapshot)
            return;

        // A child of a running install shares that install's snapshot and journal.
        if (_inSession(item.ParentPid))
        {
            _ready(new SnapshotReady(item.Pid, item.ParentPid, path, publisher, decision, Array.Empty<JournalSnapshot>(), Array.Empty<string>()));
            return;
        }

        SaveSeen();
        Log.Info("Install snapshot wanted for " + path + ": " + decision.Reason);
        var volumes = SnapshotPolicy.VolumesFor(path, Environment.SystemDirectory, IsFixed);
        var needed = new List<string>();
        var snapshots = new List<JournalSnapshot>();
        var ours = InstallSnapshotStore.Load();
        foreach (var volume in volumes)
        {
            var reuse = SnapshotPolicy.Reusable(ours, volume, DateTimeOffset.Now);
            if (reuse is not null)
            {
                snapshots.Add(new JournalSnapshot { Volume = volume, ShadowId = reuse.Id, DeviceObject = reuse.DeviceObject, CreatedAt = reuse.CreatedAt, Reused = true });
                Log.Info("Reusing snapshot " + reuse.Id + " of " + volume + " from " + reuse.CreatedAt.ToString("HH:mm:ss") + " for " + path);
            }
            else
            {
                needed.Add(volume);
            }
        }

        var problems = new List<string>();
        if (needed.Count > 0)
        {
            var suspended = !RansomwareDetector.IsProtectedFromTermination(path) && ProcessInspector.Suspend(item.Pid);
            var started = DateTimeOffset.Now;
            try
            {
                var create = Task.Run(() => CreateAll(needed, path, snapshots, problems));
                if (!create.Wait(SnapshotPolicy.SuspendCap))
                {
                    problems.Add("The snapshot took longer than " + (int)SnapshotPolicy.SuspendCap.TotalSeconds + " seconds, so the program was let go before it finished. It is attached to the install when Windows finishes it.");
                    var late = item;
                    var latePath = path;
                    var latePublisher = publisher;
                    var lateDecision = decision;
                    _ = create.ContinueWith(_ =>
                    {
                        List<JournalSnapshot> copy;
                        lock (snapshots)
                            copy = snapshots.ToList();
                        _ready(new SnapshotReady(late.Pid, late.ParentPid, latePath, latePublisher, lateDecision, copy, Array.Empty<string>()));
                    }, TaskScheduler.Default);
                }
            }
            finally
            {
                if (suspended)
                {
                    ProcessInspector.Resume(item.Pid);
                    Log.Info("Held " + path + " for " + (int)(DateTimeOffset.Now - started).TotalMilliseconds + " ms while the snapshot was taken.");
                }
            }
        }

        foreach (var problem in problems)
            Log.Error(problem);
        List<JournalSnapshot> ready;
        lock (snapshots)
            ready = snapshots.ToList();
        _ready(new SnapshotReady(item.Pid, item.ParentPid, path, publisher, decision, ready, problems.ToList()));
        RunRetention();
    }

    private static void CreateAll(List<string> volumes, string program, List<JournalSnapshot> snapshots, List<string> problems)
    {
        foreach (var volume in volumes)
        {
            try
            {
                var info = ShadowCopyService.Create(volume);
                var created = new AppSnapshot { Id = info.Id, Volume = volume, DeviceObject = info.DeviceObject, CreatedAt = DateTimeOffset.Now, Program = program };
                InstallSnapshotStore.Update(list => list.Add(created));
                lock (snapshots)
                    snapshots.Add(new JournalSnapshot { Volume = volume, ShadowId = info.Id, DeviceObject = info.DeviceObject, CreatedAt = created.CreatedAt });
                Log.Info("Snapshot " + info.Id + " of " + volume + " created for " + program + " (" + info.DeviceObject + ")");
                EnsureStorage(volume);
            }
            catch (Exception ex)
            {
                lock (problems)
                    problems.Add("No snapshot of " + volume + " for " + program + ". " + ex.Message);
            }
        }
    }

    /// <summary>Raises shadow storage to 10% of the drive when it is set below 5%.</summary>
    private static void EnsureStorage(string volume)
    {
        try
        {
            var storage = ShadowCopyService.ReadStorage(volume);
            if (storage is null || !ShadowStorageRule.NeedsResize(storage.Value.MaxSpace, storage.Value.Capacity))
                return;
            var result = WindowsCommand.Run("vssadmin.exe", ShadowStorageRule.ResizeArguments(volume));
            Log.Info("Shadow storage on " + volume + " was " + (storage.Value.MaxSpace / (1024 * 1024)) + " MB of " + (storage.Value.Capacity / (1024 * 1024)) + " MB; vssadmin resize to 10% exited " + result.Code + " " + result.StdOut.Trim() + " " + result.StdErr.Trim());
        }
        catch (Exception ex)
        {
            Log.Error("Shadow storage on " + volume + " could not be checked. " + ex.Message);
        }
    }

    /// <summary>Deletes the app's own snapshots past the retention limits and forgets ones Windows already removed.</summary>
    public void RunRetention()
    {
        try
        {
            var settings = SetupIniStore.Load().Snapshots;
            var existing = ShadowCopyService.List().Select(item => item.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
            InstallSnapshotStore.Update(list =>
            {
                foreach (var gone in list.Where(item => !existing.Contains(item.Id)).ToArray())
                {
                    Log.Info("Snapshot " + gone.Id + " of " + gone.Volume + " from " + gone.CreatedAt.ToString("yyyy-MM-dd HH:mm") + " is gone. Windows deletes the oldest snapshots when shadow storage runs out of space.");
                    list.Remove(gone);
                }

                foreach (var old in SnapshotRetention.SelectForDeletion(list, DateTimeOffset.Now, settings.RetentionDays, settings.MaxCount))
                {
                    if (DeleteOwn(old))
                        list.Remove(old);
                }
            });
        }
        catch (Exception ex)
        {
            Log.Error("Snapshot retention failed. " + ex.Message);
        }
    }

    /// <summary>Deletes snapshots made for an install that changed nothing, so the 20 slots hold real installs.</summary>
    public void ReleaseUnused(IEnumerable<JournalSnapshot> snapshots)
    {
        var mine = snapshots.Where(item => !item.Reused).Select(item => item.ShadowId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (mine.Count == 0)
            return;
        InstallSnapshotStore.Update(list =>
        {
            foreach (var item in list.Where(item => mine.Contains(item.Id)).ToArray())
            {
                if (DeleteOwn(item))
                    list.Remove(item);
            }
        });
    }

    private static bool DeleteOwn(AppSnapshot snapshot)
    {
        try
        {
            var deleted = ShadowCopyService.Delete(snapshot.Id);
            Log.Info("Deleted Serve and Protect snapshot " + snapshot.Id + " of " + snapshot.Volume + " from " + snapshot.CreatedAt.ToString("yyyy-MM-dd HH:mm") + (deleted ? "." : " (already gone)."));
            return true;
        }
        catch (Exception ex)
        {
            Log.Error("Snapshot " + snapshot.Id + " could not be deleted. " + ex.Message);
            return false;
        }
    }

    private static bool IsFixed(string root)
    {
        try
        {
            return new DriveInfo(root).DriveType == DriveType.Fixed;
        }
        catch
        {
            return false;
        }
    }

    private void LoadSeen()
    {
        try
        {
            if (!File.Exists(SeenFile))
                return;
            var list = JsonSerializer.Deserialize<List<string>>(File.ReadAllText(SeenFile)) ?? new List<string>();
            lock (_seenSync)
            {
                foreach (var path in list.Take(MaxSeen))
                    _seen.Add(path);
            }
        }
        catch (Exception ex)
        {
            Log.Error("seen-programs.json could not be read. " + ex.Message);
        }
    }

    private void SaveSeen()
    {
        try
        {
            List<string> list;
            lock (_seenSync)
            {
                if (!_seenDirty)
                    return;
                _seenDirty = false;
                list = _seen.ToList();
            }

            AppPaths.Ensure();
            File.WriteAllText(SeenFile, JsonSerializer.Serialize(list));
        }
        catch (Exception ex)
        {
            Log.Error("seen-programs.json could not be saved. " + ex.Message);
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        _retentionTimer?.Dispose();
        _queue.CompleteAdding();
        _worker?.Join(TimeSpan.FromSeconds(1));
        SaveSeen();
    }
}
