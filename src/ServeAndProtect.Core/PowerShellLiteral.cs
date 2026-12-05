namespace ServeAndProtect.Core;

public static class PowerShellLiteral
{
    public static string SingleQuote(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return "'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";
    }
}
