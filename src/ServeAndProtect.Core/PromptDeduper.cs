namespace ServeAndProtect.Core;

/// <summary>
/// Collapses bursts of questions. When one program (or one item) causes many findings in a row, the user is
/// asked once and the answer is reused for the same subject for a short while. A "remember" answer is
/// reused for the whole burst window; nothing is reused across a restart.
/// </summary>
public sealed class PromptDeduper<TAnswer> where TAnswer : struct
{
    private readonly Dictionary<string, (TAnswer Answer, DateTimeOffset At)> _answers = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _gate = new();

    public PromptDeduper(TimeSpan window) => Window = window;

    public static TimeSpan DefaultWindow { get; } = TimeSpan.FromMinutes(10);

    public TimeSpan Window { get; }

    /// <summary>The subject of a question: the program's hash, else its path, else the item, else the text.</summary>
    public static string SubjectKey(string? sha256, string? path, string? itemKey, string title)
    {
        if (!string.IsNullOrWhiteSpace(sha256))
            return "sha256:" + sha256.Trim().ToUpperInvariant();
        if (!string.IsNullOrWhiteSpace(path))
            return "path:" + WinPath.Normalize(path);
        if (!string.IsNullOrWhiteSpace(itemKey))
            return "item:" + itemKey.Trim();
        return "title:" + title.Trim();
    }

    public bool TryReuse(string key, DateTimeOffset now, out TAnswer answer)
    {
        lock (_gate)
        {
            if (_answers.TryGetValue(key, out var found) && now - found.At <= Window)
            {
                answer = found.Answer;
                return true;
            }

            _answers.Remove(key);
            answer = default;
            return false;
        }
    }

    public void Record(string key, TAnswer answer, DateTimeOffset now)
    {
        lock (_gate)
        {
            _answers[key] = (answer, now);
            if (_answers.Count > 512)
            {
                foreach (var old in _answers.Where(pair => now - pair.Value.At > Window).Select(pair => pair.Key).ToList())
                    _answers.Remove(old);
            }
        }
    }

    public void Forget(string key)
    {
        lock (_gate)
            _answers.Remove(key);
    }
}
