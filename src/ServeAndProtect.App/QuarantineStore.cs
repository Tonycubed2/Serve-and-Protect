using System.Text.Json;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// Something a guard took out of action and can put back: a Run value, a Startup-folder file, an IFEO
/// value, a root certificate, a service start type, an administrator membership or a Defender exclusion.
/// </summary>
public sealed class QuarantineRecord
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public GuardKind Kind { get; set; }
    public string Key { get; set; } = "";
    public string Name { get; set; } = "";
    public string? Data { get; set; }
    public string? Extra { get; set; }
    public string? FilePath { get; set; }
    public DateTimeOffset At { get; set; } = DateTimeOffset.Now;
    public bool Restored { get; set; }

    /// <summary>What the person decided in the Quarantine window: "allowed", "allowed-once" or "banned". Null for older records.</summary>
    public string? Decision { get; set; }

    /// <summary>"You" or "AI (name)". Null when nobody decided yet.</summary>
    public string? DecidedBy { get; set; }

    public DateTimeOffset? DecidedAt { get; set; }
}

internal static class QuarantineStore
{
    private static readonly object Gate = new();

    public static List<QuarantineRecord> All()
    {
        lock (Gate)
            return Load();
    }

    public static IReadOnlyList<QuarantineRecord> For(GuardKind kind) =>
        All().Where(record => record.Kind == kind && !record.Restored && record.Decision != "banned").OrderByDescending(record => record.At).ToList();

    public static QuarantineRecord? Find(GuardKind kind, string key) =>
        All().LastOrDefault(record => record.Kind == kind && !record.Restored && record.Decision != "banned" && record.Key.Equals(key, StringComparison.OrdinalIgnoreCase));

    public static void Add(QuarantineRecord record)
    {
        lock (Gate)
        {
            var list = Load();
            list.Add(record);
            Save(list);
        }
    }

    /// <summary>
    /// Writes or updates the open quarantine row for a held change. An allowed or banned row is left as history
    /// and a new row is added. Returns the id that was written.
    /// </summary>
    public static string UpsertHeld(QuarantineRecord record)
    {
        lock (Gate)
        {
            var list = Load();
            var existing = list.LastOrDefault(item =>
                item.Kind == record.Kind
                && item.Key.Equals(record.Key, StringComparison.OrdinalIgnoreCase)
                && !item.Restored
                && item.Decision is not ("banned" or "allowed" or "allowed-once"));
            if (existing is null)
            {
                if (string.IsNullOrWhiteSpace(record.Id))
                    record.Id = Guid.NewGuid().ToString("N");
                list.Add(record);
                Save(list);
                return record.Id;
            }

            if (existing.Kind is GuardKind.ScheduledTasks or GuardKind.BlockedPrograms && !string.IsNullOrWhiteSpace(record.Name))
                existing.Name = record.Name;
            else if (string.IsNullOrWhiteSpace(existing.Name))
                existing.Name = record.Name;
            // Data on a startup entry or certificate is what restore puts back. Do not replace it with the linked program.
            if (!string.IsNullOrWhiteSpace(record.Data) && (string.IsNullOrWhiteSpace(existing.Data) || existing.Kind is GuardKind.ScheduledTasks or GuardKind.BlockedPrograms))
                existing.Data = record.Data;
            // Extra on a service is the start type restore needs. The review file holds the outcome text.
            if (existing.Kind is GuardKind.ScheduledTasks or GuardKind.BlockedPrograms || string.IsNullOrWhiteSpace(existing.Extra))
                existing.Extra = record.Extra;
            if (record.At != default)
                existing.At = record.At;
            existing.Decision = null;
            existing.DecidedBy = null;
            existing.DecidedAt = null;
            existing.Restored = false;
            Save(list);
            return existing.Id;
        }
    }

    public static void MarkRestored(string id)
    {
        lock (Gate)
        {
            var list = Load();
            foreach (var record in list.Where(record => record.Id == id))
                record.Restored = true;
            Save(list);
        }
    }

    /// <summary>Writes down what the person decided about a record.</summary>
    public static void Decide(string id, string decision, string by)
    {
        lock (Gate)
        {
            var list = Load();
            foreach (var record in list.Where(record => record.Id == id))
            {
                record.Decision = decision;
                record.DecidedBy = by;
                record.DecidedAt = DateTimeOffset.Now;
                if (decision is "allowed" or "allowed-once")
                    record.Restored = true;
            }

            Save(list);
        }
    }

    public static string NewFilePath(string originalPath) =>
        Path.Combine(AppPaths.Quarantine, StartupEntryGuard.QuarantineFileName(originalPath, DateTimeOffset.Now));

    private static List<QuarantineRecord> Load()
    {
        try
        {
            AppPaths.Ensure();
            if (!File.Exists(AppPaths.QuarantineIndex))
                return new List<QuarantineRecord>();
            return JsonSerializer.Deserialize<List<QuarantineRecord>>(File.ReadAllText(AppPaths.QuarantineIndex)) ?? new List<QuarantineRecord>();
        }
        catch (Exception ex)
        {
            Log.Error("Quarantine index could not be read. " + ex.Message);
            return new List<QuarantineRecord>();
        }
    }

    private static void Save(List<QuarantineRecord> list)
    {
        AppPaths.Ensure();
        File.WriteAllText(AppPaths.QuarantineIndex, JsonSerializer.Serialize(list, new JsonSerializerOptions { WriteIndented = true }));
    }
}
