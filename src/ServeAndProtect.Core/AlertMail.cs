using System.Net.Mail;

namespace ServeAndProtect.Core;

public enum MailProvider
{
    Gmail,
    Outlook,
}

/// <summary>
/// Alert delivery settings that are safe to store in config.json.
/// The Gmail app password and the Outlook refresh token are not properties of this type.
/// Outlook.com basic authentication and app passwords stopped working on 2024-09-16.
/// </summary>
public sealed class AlertSettings
{
    public string Email { get; set; } = "";
    public MailProvider Provider { get; set; }
    public string? OutlookClientId { get; set; }
}

public static class AlertMailDefaults
{
    public const string GmailHost = "smtp.gmail.com";
    public const int GmailPort = 587;
    public const string OutlookHost = "smtp-mail.outlook.com";
    public const int OutlookPort = 587;
    public const string OutlookAuthority = "https://login.microsoftonline.com/common";
    public const string OutlookSmtpScope = "https://outlook.office.com/SMTP.Send";
    public const string OutlookOfflineScope = "offline_access";

    public static string Host(MailProvider provider) =>
        provider == MailProvider.Gmail ? GmailHost : OutlookHost;

    public static int Port(MailProvider provider) =>
        provider == MailProvider.Gmail ? GmailPort : OutlookPort;
}

public static class AlertMailValidator
{
    public static bool IsValidEmail(string? email)
    {
        if (string.IsNullOrWhiteSpace(email))
            return false;
        try
        {
            var parsed = new MailAddress(email);
            return parsed.Address.Equals(email.Trim(), StringComparison.OrdinalIgnoreCase);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public static bool IsGuidClientId(string? clientId) =>
        Guid.TryParse(clientId, out _);
}
