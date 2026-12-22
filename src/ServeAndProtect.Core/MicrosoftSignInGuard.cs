namespace ServeAndProtect.Core;

public enum SignInWindowKind
{
    NotASignInPrompt,
    GenuineMicrosoftBroker,
    BrowserWindow,
    FakePrompt,
}

public sealed record WindowOwner(
    string ProcessPath,
    string? Publisher,
    bool SignatureValid,
    string? WindowTitle,
    string? ParentProcessPath,
    string? ParentPublisher,
    string? WindowText = null);

public sealed record SignInWindowDecision(
    SignInWindowKind Kind,
    string Reason,
    bool BlockPasswordEntry,
    bool ShowOpener);

/// <summary>
/// Fake Microsoft sign-in and two-factor windows are blocked when the window is not owned
/// by a Microsoft-signed sign-in broker. A real Microsoft page inside a browser is left to
/// the domain check. The parent process is still reported, because a genuine Microsoft
/// sign-in opened from a phishing flow can ask for a harmful approval.
/// Generic password titles such as "Enter password" are not treated as Microsoft sign-in
/// unless the title or window text also names Microsoft. Archive password dialogs are never
/// classified as Microsoft sign-in.
/// </summary>
public static class MicrosoftSignInGuard
{
    private static readonly string[] MicrosoftNeedles =
    [
        "sign in to your microsoft account",
        "microsoft account",
        "work or school account",
        "approve sign-in",
        "approve sign in",
        "microsoft sign in",
        "sign in to microsoft",
        "use your microsoft account",
        "two-step verification",
        "two factor",
        "two-factor",
    ];

    private static readonly string[] GenericCredentialNeedles =
    [
        "enter your password",
        "enter password",
        "security code",
        "authenticator",
        "enter code",
    ];

    private static readonly string[] MicrosoftContextNeedles =
    [
        "microsoft",
        "outlook",
        "office 365",
        "office365",
        "onedrive",
        "hotmail",
        "live.com",
        "xbox",
        "skype",
        "azure",
        "work or school",
        "windows hello",
    ];

    private static readonly string[] BrokerFileNames =
    [
        "credentialuibroker.exe",
        "consent.exe",
        "logonui.exe",
        "accountscontrolhost.exe",
        "lockapp.exe",
        "credentialenrollmentmanager.exe",
        "bioenrollmenthost.exe",
    ];

    private static readonly string[] BrokerPathFragments =
    [
        "\\windows\\systemapps\\microsoft.windows.cloudexperiencehost",
        "\\windows\\systemapps\\microsoft.accountscontrol",
        "\\windows\\systemapps\\microsoft.windows.pinconsentdialog",
        "\\microsoft.aad.brokerplugin",
        "\\windows\\systemapps\\microsoft.credialog",
    ];

    private static readonly string[] BrowserFileNames =
    [
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "brave.exe",
        "opera.exe",
        "iexplore.exe",
        "vivaldi.exe",
        "waterfox.exe",
        "librewolf.exe",
    ];

    public static SignInWindowDecision Evaluate(WindowOwner owner)
    {
        var title = Normalize(owner.WindowTitle);
        var text = Normalize(owner.WindowText);
        var combined = (title + " " + text).Trim();

        if (ArchivePasswordBaitGuard.LooksLikeArchivePasswordPrompt(owner.ProcessPath, owner.WindowTitle, owner.WindowText)
            || ArchivePasswordBaitGuard.MentionsEncryptedArchive(owner.WindowTitle, owner.WindowText))
        {
            return new SignInWindowDecision(
                SignInWindowKind.NotASignInPrompt,
                "The window is an archive password prompt, not a Microsoft sign-in.",
                false,
                false);
        }

        var microsoftPrompt = ContainsAny(combined, MicrosoftNeedles)
            || (ContainsAny(title, GenericCredentialNeedles) && ContainsAny(combined, MicrosoftContextNeedles));
        var genericBrokerPrompt = ContainsAny(title, GenericCredentialNeedles);

        var file = WinPath.FileName(owner.ProcessPath);
        var path = WinPath.Normalize(owner.ProcessPath);
        var genuineBroker = IsGenuineBroker(file, path, owner);

        if (!microsoftPrompt && !(genericBrokerPrompt && genuineBroker))
        {
            return new SignInWindowDecision(
                SignInWindowKind.NotASignInPrompt,
                "The window title is not a Microsoft sign-in or code prompt.",
                false,
                false);
        }

        if (BrowserFileNames.Contains(file))
        {
            return new SignInWindowDecision(
                SignInWindowKind.BrowserWindow,
                "This is a browser window. The address is checked separately. A real Microsoft sign-in can still be a harmful approval if a phishing page opened it.",
                false,
                true);
        }

        if (genuineBroker)
        {
            return new SignInWindowDecision(
                SignInWindowKind.GenuineMicrosoftBroker,
                "The window is owned by a Microsoft-signed sign-in broker. Password entry is not blocked. The program that opened it is still shown.",
                false,
                true);
        }

        return new SignInWindowDecision(
            SignInWindowKind.FakePrompt,
            "This window asks for a Microsoft password or code, but the process that owns it is not a Microsoft sign-in broker.",
            true,
            true);
    }

    public static bool IsGenuineBroker(string fileName, string normalizedPath, WindowOwner owner)
    {
        if (!owner.SignatureValid)
            return false;
        if (owner.Publisher is null || !owner.Publisher.Contains("Microsoft", StringComparison.OrdinalIgnoreCase))
            return false;
        if (!normalizedPath.Contains("\\windows\\", StringComparison.Ordinal))
            return false;

        if (BrokerFileNames.Contains(fileName))
            return true;

        return BrokerPathFragments.Any(fragment => normalizedPath.Contains(fragment, StringComparison.Ordinal));
    }

    private static string Normalize(string? value) => (value ?? "").Trim().ToLowerInvariant();

    private static bool ContainsAny(string haystack, string[] needles) =>
        haystack.Length > 0 && needles.Any(needle => haystack.Contains(needle, StringComparison.Ordinal));
}
