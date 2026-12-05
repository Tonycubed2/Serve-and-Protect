using System.Net.Mail;
using System.Text.Json.Serialization;

namespace ServeAndProtect.Core;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum MailProvider
{
    Gmail,
    Outlook,
}

/// <summary>
/// Which Outlook SMTP server to use. Both use port 587 and STARTTLS, and both use Microsoft sign-in.
/// Personal is Outlook.com, Hotmail, and Live. Microsoft 365 is a work or school mailbox on the customer's domain.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum OutlookSmtp
{
    Personal,
    Microsoft365,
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
    public OutlookSmtp OutlookSmtp { get; set; } = OutlookSmtp.Personal;
    public string? OutlookClientId { get; set; }
}

public static class AlertMailDefaults
{
    public const string GmailHost = "smtp.gmail.com";
    public const int GmailPort = 587;
    public const string OutlookPersonalHost = "smtp-mail.outlook.com";
    public const string OutlookMicrosoft365Host = "smtp.office365.com";

    /// <summary>Personal Outlook.com host. Kept so older call sites still mean the personal server.</summary>
    public const string OutlookHost = OutlookPersonalHost;

    public const int OutlookPort = 587;
    public const string OutlookAuthority = "https://login.microsoftonline.com/common";
    public const string OutlookSmtpScope = "https://outlook.office.com/SMTP.Send";
    public const string OutlookOfflineScope = "offline_access";

    /// <summary>
    /// Loopback redirect required for system-browser interactive MSAL sign-in.
    /// WithDefaultRedirectUri uses urn:ietf:wg:oauth:2.0:oob, which MSAL rejects.
    /// Register the same URI on a "Mobile and desktop applications" platform.
    /// </summary>
    public const string OutlookRedirectUri = "http://localhost";

    public const string OutlookAppRegistrationHelp =
        "Entra app: supported account types must include work accounts for a business mailbox (or both work and personal). "
        + "Add a \"Mobile and desktop applications\" platform with redirect URI http://localhost, and set Allow public client flows to Yes. "
        + "Add delegated SMTP.Send, and paste the application id. No client secret. "
        + "Microsoft 365 will not send if Authenticated SMTP is off for the mailbox. "
        + "Sign-in uses https://login.microsoftonline.com/common.";

    public static string Host(MailProvider provider, OutlookSmtp outlook = OutlookSmtp.Personal)
    {
        if (provider == MailProvider.Gmail)
            return GmailHost;
        return outlook == OutlookSmtp.Microsoft365 ? OutlookMicrosoft365Host : OutlookPersonalHost;
    }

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
