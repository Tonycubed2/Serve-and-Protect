using System.Text.RegularExpressions;

namespace ServeAndProtect.Core;

public static class SecretRedactor
{
    public static string Redact(string? text)
    {
        if (string.IsNullOrEmpty(text))
            return "";

        var redacted = Regex.Replace(text, @"(?i)(authorization\s*:\s*bearer\s+)\S+", "$1[redacted]");
        redacted = Regex.Replace(redacted, @"(?i)\b(refresh_token|access_token|client_secret|app_password|password)\b\s*[=:]\s*\S+", "$1=[redacted]");
        redacted = Regex.Replace(redacted, @"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "[redacted-jwt]");
        redacted = Regex.Replace(redacted, @"\b(?:sk|xai)-[A-Za-z0-9_-]{8,}", "[redacted-key]");
        return redacted;
    }
}
