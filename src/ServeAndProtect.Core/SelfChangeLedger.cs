namespace ServeAndProtect.Core;

/// <summary>
/// Records changes this program just made so a guard can ignore them instead of
/// prompting or sending mail about its own work.
/// </summary>
public sealed class SelfChangeLedger
{
    public static readonly TimeSpan DefaultWindow = TimeSpan.FromMinutes(2);

    private readonly object _gate = new();
    private readonly List<Entry> _entries = new();

    public void Note(string kind, string key, string? value = null, TimeSpan? window = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(kind);
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        var until = DateTimeOffset.Now + (window ?? DefaultWindow);
        lock (_gate)
        {
            Prune(DateTimeOffset.Now);
            _entries.Add(new Entry(kind.Trim(), key.Trim(), value?.Trim() ?? "", until));
        }
    }

    public bool IsOwn(string kind, string key, string? value = null, DateTimeOffset? now = null)
    {
        if (string.IsNullOrWhiteSpace(kind) || string.IsNullOrWhiteSpace(key))
            return false;
        var when = now ?? DateTimeOffset.Now;
        lock (_gate)
        {
            Prune(when);
            return _entries.Any(entry =>
                entry.Until >= when
                && entry.Kind.Equals(kind, StringComparison.OrdinalIgnoreCase)
                && entry.Key.Equals(key, StringComparison.OrdinalIgnoreCase)
                && (value is null || value.Length == 0 || entry.Value.Length == 0
                    || entry.Value.Equals(value, StringComparison.OrdinalIgnoreCase)));
        }
    }

    public int Count
    {
        get
        {
            lock (_gate)
            {
                Prune(DateTimeOffset.Now);
                return _entries.Count;
            }
        }
    }

    private void Prune(DateTimeOffset now) =>
        _entries.RemoveAll(entry => entry.Until < now);

    private readonly record struct Entry(string Kind, string Key, string Value, DateTimeOffset Until);
}

/// <summary>
/// Limits how often the same event can send an alert email or open a new prompt.
/// </summary>
public sealed class AlertRateLimit
{
    public static readonly TimeSpan DefaultPeriod = TimeSpan.FromHours(1);

    private readonly object _gate = new();
    private readonly Dictionary<string, DateTimeOffset> _last = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _open = new(StringComparer.OrdinalIgnoreCase);

    public bool TryBeginPrompt(string eventKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(eventKey);
        lock (_gate)
            return _open.Add(eventKey.Trim());
    }

    public void EndPrompt(string eventKey)
    {
        if (string.IsNullOrWhiteSpace(eventKey))
            return;
        lock (_gate)
            _open.Remove(eventKey.Trim());
    }

    public bool IsPromptOpen(string eventKey)
    {
        if (string.IsNullOrWhiteSpace(eventKey))
            return false;
        lock (_gate)
            return _open.Contains(eventKey.Trim());
    }

    public bool AllowNotice(string eventKey, TimeSpan? period = null, DateTimeOffset? now = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(eventKey);
        var when = now ?? DateTimeOffset.Now;
        var window = period ?? DefaultPeriod;
        lock (_gate)
        {
            if (_last.TryGetValue(eventKey, out var previous) && when - previous < window)
                return false;
            _last[eventKey] = when;
            return true;
        }
    }
}

/// <summary>Builds a dictionary that keeps the first value when a key repeats.</summary>
public static class UniqueMap
{
    public static Dictionary<TKey, TValue> ToDictionaryFirst<T, TKey, TValue>(
        this IEnumerable<T> items,
        Func<T, TKey> keySelector,
        Func<T, TValue> valueSelector,
        IEqualityComparer<TKey>? comparer = null)
        where TKey : notnull
    {
        var map = new Dictionary<TKey, TValue>(comparer ?? EqualityComparer<TKey>.Default);
        foreach (var item in items)
            map.TryAdd(keySelector(item), valueSelector(item));
        return map;
    }

    public static Dictionary<TKey, T> ToDictionaryFirst<T, TKey>(
        this IEnumerable<T> items,
        Func<T, TKey> keySelector,
        IEqualityComparer<TKey>? comparer = null)
        where TKey : notnull =>
        items.ToDictionaryFirst(keySelector, item => item, comparer);
}
