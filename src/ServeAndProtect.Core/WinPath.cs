namespace ServeAndProtect.Core;

/// <summary>
/// Windows path helpers that behave the same on the Linux test host and on Windows 11.
/// <see cref="Path.GetFileName(string)"/> treats backslash as an ordinary character on Linux.
/// </summary>
public static class WinPath
{
    public static string Normalize(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return "";

        var value = path.Trim().Trim('"');
        if (value.StartsWith(@"\\?\", StringComparison.Ordinal))
            value = value[4..];

        value = value.Replace('/', '\\').TrimEnd('\\');
        return value.ToLowerInvariant();
    }

    public static string FileName(string? path)
    {
        var normalized = Normalize(path);
        if (normalized.Length == 0)
            return "";

        var index = normalized.LastIndexOf('\\');
        return index >= 0 ? normalized[(index + 1)..] : normalized;
    }

    public static bool SamePath(string? left, string? right) =>
        string.Equals(Normalize(left), Normalize(right), StringComparison.Ordinal);

    public static bool IsUnder(string? path, string? directory)
    {
        var left = Normalize(path);
        var prefix = Normalize(directory);
        if (left.Length == 0 || prefix.Length == 0)
            return false;

        return left.Equals(prefix, StringComparison.Ordinal)
            || left.StartsWith(prefix + "\\", StringComparison.Ordinal);
    }
}
