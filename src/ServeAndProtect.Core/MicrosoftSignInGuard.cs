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
    string? ParentPublisher);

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
/// </summary>
public static class MicrosoftSignInGuard
{
    private static readonly string[] TitleNeedles =
    [
        "sign in to your microsoft account",
        "microsoft account",
        "work or school account",
        "enter your password",
        "enter password",
        "approve sign-in",
        "approve sign in",
        "two-step verification",
        "two factor",
        "two-factor",
        "security code",
        "authenticator",
        "enter code",
        "microsoft sign in",
        "sign in to microsoft",
        "use your microsoft account",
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
        var title = (owner.WindowTitle ?? "").Trim().ToLowerInvariant();
        if (title.Length == 0 || !TitleNeedles.Any(needle => title.Contains(needle, StringComparison.Ordinal)))
        {
            return new SignInWindowDecision(
                SignInWindowKind.NotASignInPrompt,
                "The window title is not a Microsoft sign-in or code prompt.",
                false,
                false);
        }

        var file = WinPath.FileName(owner.ProcessPath);
        var path = WinPath.Normalize(owner.ProcessPath);
        if (BrowserFileNames.Contains(file))
        {
            return new SignInWindowDecision(
                SignInWindowKind.BrowserWindow,
                "This is a browser window. The address is checked separately. A real Microsoft sign-in can still be a harmful approval if a phishing page opened it.",
                false,
                true);
        }

        if (IsGenuineBroker(file, path, owner))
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
}
