namespace ServeAndProtect.Core;

public sealed record RootCertificateInfo(string Store, string Thumbprint, string Subject, string Issuer, DateTime NotAfter);

/// <summary>Store is "LocalMachine" or "CurrentUser". Only the trusted Root store is watched.</summary>
public static class RootCertificateGuard
{
    public static string Key(RootCertificateInfo cert) => cert.Store + "|" + cert.Thumbprint.ToUpperInvariant();

    public static GuardItem ToItem(RootCertificateInfo cert) =>
        new(GuardKind.RootCertificates, Key(cert), cert.Subject,
            "Issuer: " + cert.Issuer + "  Expires: " + cert.NotAfter.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture) + "  Thumbprint: " + cert.Thumbprint,
            "1")
        { Note = cert.Store };

    public static (string Store, string Thumbprint) ParseKey(string key)
    {
        var parts = key.Split('|', 2);
        return parts.Length == 2 ? (parts[0], parts[1]) : ("", "");
    }

    public static bool IsSafeThumbprint(string thumbprint) =>
        thumbprint.Length is 40 or 64 && thumbprint.All(Uri.IsHexDigit);

    /// <summary>
    /// A new root lets its owner impersonate any website. Interception tools, some antivirus web shields and
    /// developer tools add one on purpose, so the user decides, but the certificate is out of the store until then.
    /// </summary>
    public static string Explain(RootCertificateInfo cert) =>
        "A new trusted root certificate appeared in the " + cert.Store + " store. Whoever holds its private key can make fake HTTPS sites look real in your browser.\r\n"
        + "Subject: " + cert.Subject + "\r\nIssuer: " + cert.Issuer + "\r\nThumbprint: " + cert.Thumbprint;

    public static string QuarantineFileName(RootCertificateInfo cert) =>
        cert.Store + "-" + cert.Thumbprint.ToUpperInvariant() + ".cer";
}
