using System.Reflection;
using System.Text;

namespace ServeAndProtect.Core;

/// <summary>
/// Formats Microsoft sign-in failures so the setup screen and the log show the
/// MSAL ErrorCode and any AADSTS code, not a clipped first sentence.
/// </summary>
public static class OutlookSignInError
{
    public static string Format(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);

        var parts = new List<string>();
        for (var ex = exception; ex is not null; ex = ex.InnerException)
        {
            var line = Format(TryErrorCode(ex), ex.Message);
            if (line.Length > 0 && (parts.Count == 0 || !parts.Contains(line, StringComparer.Ordinal)))
                parts.Add(line);
        }

        return parts.Count == 0 ? exception.GetType().Name : string.Join(Environment.NewLine, parts);
    }

    public static string Format(string? errorCode, string? message)
    {
        var code = (errorCode ?? "").Trim();
        var text = (message ?? "").Trim();
        if (code.Length == 0)
            return text;
        if (text.Length == 0)
            return code;
        if (text.Contains(code, StringComparison.OrdinalIgnoreCase))
            return text;
        return code + ": " + text;
    }

    public static string ForLog(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        var builder = new StringBuilder();
        builder.Append("Outlook sign-in failed. ");
        builder.Append(Format(exception));
        builder.AppendLine();
        builder.Append(exception);
        return builder.ToString();
    }

    private static string? TryErrorCode(Exception exception)
    {
        var property = exception.GetType().GetProperty("ErrorCode", BindingFlags.Instance | BindingFlags.Public);
        return property?.GetValue(exception) as string;
    }
}
