using System.Text.Json;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// Writes guard events to a daily journal next to the install journals, so they show in the
/// Install journals window and stay on disk.
/// </summary>
internal static class GuardJournal
{
    private static readonly object Gate = new();

    public static void Write(GuardKind kind, string text)
    {
        var line = DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss") + " [" + GuardText.Title(kind) + "] " + text;
        Log.Info(line);
        try
        {
            lock (Gate)
            {
                AppPaths.Ensure();
                var id = "guards-" + DateTime.Now.ToString("yyyyMMdd");
                var path = Path.Combine(AppPaths.Journals, id + ".json");
                InstallJournalDocument document;
                if (File.Exists(path))
                {
                    document = JsonSerializer.Deserialize<InstallJournalDocument>(File.ReadAllText(path)) ?? new InstallJournalDocument();
                }
                else
                {
                    document = new InstallJournalDocument
                    {
                        Id = id,
                        StartedAt = DateTimeOffset.Now,
                        ProcessPath = ProductText.Name + " system guards",
                    };
                }

                document.Notes.Add(SecretRedactor.Redact(line));
                document.EndedAt = DateTimeOffset.Now;
                File.WriteAllText(path, JsonSerializer.Serialize(document, new JsonSerializerOptions { WriteIndented = true }));
            }
        }
        catch (Exception ex)
        {
            Log.Error("Guard journal could not be written. " + ex.Message);
        }
    }
}
