using System.Globalization;
using System.Text;

namespace ServeAndProtect.Core;

public static class DomainFold
{
    private static readonly Dictionary<char, char> Homoglyphs = new()
    {
        ['\u0430'] = 'a',
        ['\u0435'] = 'e',
        ['\u043E'] = 'o',
        ['\u0440'] = 'p',
        ['\u0441'] = 'c',
        ['\u0445'] = 'x',
        ['\u0443'] = 'y',
        ['\u0456'] = 'i',
        ['\u0458'] = 'j',
        ['\u0455'] = 's',
        ['\u04BB'] = 'h',
        ['\u04CF'] = 'l',
        ['\u0501'] = 'd',
        ['\u051B'] = 'q',
        ['\u051D'] = 'w',
        ['\u043A'] = 'k',
        ['\u043C'] = 'm',
        ['\u043D'] = 'n',
        ['\u0442'] = 't',
        ['\u0454'] = 'e',
        ['\u0432'] = 'b',
        ['\u03BF'] = 'o',
        ['\u03B1'] = 'a',
        ['\u03B5'] = 'e',
        ['0'] = 'o',
        ['1'] = 'l',
        ['\u0131'] = 'i',
    };

    /// <summary>Case, width, and accent folding without lookalike-letter substitution.</summary>
    public static string Canonical(string value) => FoldBase(value);

    public static string Fold(string value) => Map(FoldBase(value));

    public static string FoldRn(string value)
    {
        var folded = Fold(value);
        return folded.Replace("rn", "m", StringComparison.Ordinal);
    }

    public static int Levenshtein(string left, string right)
    {
        if (left.Length == 0)
            return right.Length;
        if (right.Length == 0)
            return left.Length;

        var previous = new int[right.Length + 1];
        var current = new int[right.Length + 1];
        for (var column = 0; column <= right.Length; column++)
            previous[column] = column;

        for (var row = 1; row <= left.Length; row++)
        {
            current[0] = row;
            for (var column = 1; column <= right.Length; column++)
            {
                var cost = left[row - 1] == right[column - 1] ? 0 : 1;
                current[column] = Math.Min(
                    Math.Min(current[column - 1] + 1, previous[column] + 1),
                    previous[column - 1] + cost);
            }

            (previous, current) = (current, previous);
        }

        return previous[right.Length];
    }

    private static string FoldBase(string value)
    {
        var decomposed = value.Normalize(NormalizationForm.FormKD);
        var builder = new StringBuilder(decomposed.Length);
        foreach (var character in decomposed)
        {
            if (CharUnicodeInfo.GetUnicodeCategory(character) == UnicodeCategory.NonSpacingMark)
                continue;
            builder.Append(character);
        }

        return builder.ToString().ToLowerInvariant();
    }

    private static string Map(string value)
    {
        var builder = new StringBuilder(value.Length);
        foreach (var character in value)
            builder.Append(Homoglyphs.TryGetValue(character, out var mapped) ? mapped : character);
        return builder.ToString();
    }
}
