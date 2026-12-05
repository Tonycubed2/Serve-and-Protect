using MailKit;
using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.Identity.Client;
using MimeKit;
using ServeAndProtect.Core;

namespace ServeAndProtect;

internal static class AlertSender
{
    public static async Task SendAsync(UserConfig config, string subject, string body, CancellationToken cancellationToken = default)
    {
        if (!AlertMailValidator.IsValidEmail(config.AlertEmail))
            throw new InvalidOperationException("Alert email is not set.");

        var message = new MimeMessage();
        message.From.Add(new MailboxAddress(ProductText.Name, config.AlertEmail));
        message.To.Add(MailboxAddress.Parse(config.AlertEmail));
        message.Subject = subject;
        message.Body = new TextPart("plain")
        {
            Text = body + Environment.NewLine + Environment.NewLine
                + "This message does not include passwords, keystrokes, or file contents.",
        };

        using var client = new SmtpClient();
        if (config.Provider == MailProvider.Gmail)
        {
            var password = SecretStore.LoadGmailAppPassword();
            if (string.IsNullOrEmpty(password))
                throw new InvalidOperationException("No Gmail app password is stored on this PC.");

            await client.ConnectAsync(AlertMailDefaults.GmailHost, AlertMailDefaults.GmailPort, SecureSocketOptions.StartTls, cancellationToken);
            try
            {
                await client.AuthenticateAsync(new SaslMechanismLogin(config.AlertEmail, password), cancellationToken);
                await client.SendAsync(new SendRequest(message), cancellationToken);
            }
            finally
            {
                CryptographicOperationsZero(password);
                await client.DisconnectAsync(true, cancellationToken);
            }

            return;
        }

        var token = await OutlookAuth.GetAccessTokenAsync(config, null, cancellationToken);
        var host = AlertMailDefaults.Host(MailProvider.Outlook, config.OutlookSmtp);
        await client.ConnectAsync(host, AlertMailDefaults.OutlookPort, SecureSocketOptions.StartTls, cancellationToken);
        try
        {
            await client.AuthenticateAsync(new SaslMechanismOAuth2(config.AlertEmail, token), cancellationToken);
            await client.SendAsync(new SendRequest(message), cancellationToken);
        }
        finally
        {
            await client.DisconnectAsync(true, cancellationToken);
        }
    }

    public static void SendInBackground(UserConfig config, string subject, string body)
    {
        _ = Task.Run(async () =>
        {
            try
            {
                await SendAsync(config, subject, body);
                Log.Info("Alert email sent: " + subject);
            }
            catch (Exception ex)
            {
                Log.Error("Alert email failed: " + ex.Message);
            }
        });
    }

    private static void CryptographicOperationsZero(string password)
    {
        // The string itself cannot be wiped. Do not log it.
        _ = password.Length;
    }
}

internal static class OutlookAuth
{
    public static IPublicClientApplication Create(string clientId)
    {
        var app = PublicClientApplicationBuilder.Create(clientId)
            .WithAuthority(AlertMailDefaults.OutlookAuthority)
            .WithRedirectUri(AlertMailDefaults.OutlookRedirectUri)
            .Build();

        app.UserTokenCache.SetBeforeAccess(args =>
        {
            if (!File.Exists(AppPaths.MsalCache))
                return;
            try
            {
                args.TokenCache.DeserializeMsalV3(SecretStore.Unprotect(File.ReadAllBytes(AppPaths.MsalCache)));
            }
            catch (Exception ex)
            {
                Log.Error("Outlook token cache could not be unlocked. " + ex.Message);
            }
        });
        app.UserTokenCache.SetAfterAccess(args =>
        {
            if (!args.HasStateChanged)
                return;
            AppPaths.Ensure();
            File.WriteAllBytes(AppPaths.MsalCache, SecretStore.Protect(args.TokenCache.SerializeMsalV3()));
        });
        return app;
    }

    public static async Task<string> GetAccessTokenAsync(UserConfig config, Action<string>? deviceCode, CancellationToken cancellationToken)
    {
        if (!AlertMailValidator.IsGuidClientId(config.OutlookClientId))
            throw new InvalidOperationException("Outlook needs an Azure public client id. An app password is not accepted.");

        var app = Create(config.OutlookClientId!);
        var scopes = new[] { AlertMailDefaults.OutlookSmtpScope, AlertMailDefaults.OutlookOfflineScope };
        try
        {
            var accounts = await app.GetAccountsAsync();
            var silent = await app.AcquireTokenSilent(scopes, accounts.FirstOrDefault()).ExecuteAsync(cancellationToken);
            return silent.AccessToken;
        }
        catch (MsalUiRequiredException)
        {
            if (deviceCode is null)
                throw new InvalidOperationException("Outlook needs you to sign in again from the setup screen.");
        }

        var result = await app.AcquireTokenWithDeviceCode(scopes, callback =>
        {
            deviceCode?.Invoke(callback.Message);
            return Task.CompletedTask;
        }).ExecuteAsync(cancellationToken);
        return result.AccessToken;
    }

    public static async Task<string> SignInInteractiveAsync(UserConfig config, IntPtr window, CancellationToken cancellationToken)
    {
        if (!AlertMailValidator.IsGuidClientId(config.OutlookClientId))
            throw new InvalidOperationException("Outlook needs an Azure public client id.");

        var app = Create(config.OutlookClientId!);
        var scopes = new[] { AlertMailDefaults.OutlookSmtpScope, AlertMailDefaults.OutlookOfflineScope };
        var result = await app.AcquireTokenInteractive(scopes)
            .WithParentActivityOrWindow(window)
            .ExecuteAsync(cancellationToken);
        return result.AccessToken;
    }
}
