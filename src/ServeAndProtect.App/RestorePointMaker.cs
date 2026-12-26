using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>Creates a System Restore point on this machine. Call from the service or an elevated process.</summary>
internal static class RestorePointMaker
{
    public static RestorePointReply Create()
    {
        try
        {
            var protectionOn = ReadProtectionEnabled();
            if (!protectionOn)
                TryEnableProtection();

            protectionOn = ReadProtectionEnabled();
            var before = SystemQueries.ReadLastRestorePoint();
            CommandResult result;
            try
            {
                result = WindowsCommand.PowerShell(BackupReminder.CreateRestorePointScript, RestorePointCreation.CreateTimeout);
            }
            catch (TimeoutException)
            {
                return RestorePointCreation.TimedOut();
            }

            var after = SystemQueries.ReadLastRestorePoint();
            var reply = RestorePointCreation.Interpret(
                protectionOn || ReadProtectionEnabled(),
                result.Code,
                result.StdOut,
                result.StdErr,
                before,
                after,
                DateTimeOffset.Now);

            if (reply.Outcome == RestorePointOutcome.ProtectionDisabled)
            {
                TryEnableProtection();
                if (ReadProtectionEnabled())
                    return CreateAfterEnable(before);
            }

            Log.Info("Restore point request: " + reply.Outcome + ". " + reply.Message);
            return reply;
        }
        catch (Exception ex)
        {
            Log.Error("Restore point request failed. " + ex.Message);
            return RestorePointCreation.Failed(ex.Message);
        }
    }

    private static RestorePointReply CreateAfterEnable(DateTimeOffset? before)
    {
        CommandResult result;
        try
        {
            result = WindowsCommand.PowerShell(BackupReminder.CreateRestorePointScript, RestorePointCreation.CreateTimeout);
        }
        catch (TimeoutException)
        {
            return RestorePointCreation.TimedOut();
        }

        var after = SystemQueries.ReadLastRestorePoint();
        var reply = RestorePointCreation.Interpret(true, result.Code, result.StdOut, result.StdErr, before, after, DateTimeOffset.Now);
        Log.Info("Restore point request after turning System Protection on: " + reply.Outcome + ". " + reply.Message);
        return reply;
    }

    private static bool ReadProtectionEnabled()
    {
        try
        {
            var text = WindowsCommand.PowerShell(BackupReminder.ProtectionStatusScript, TimeSpan.FromSeconds(30)).StdOut.Trim();
            return !text.Equals("disabled", StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex)
        {
            Log.Info("System Protection status could not be read. " + ex.Message);
            return true;
        }
    }

    private static void TryEnableProtection()
    {
        try
        {
            var result = WindowsCommand.PowerShell(BackupReminder.EnableProtectionScript, TimeSpan.FromSeconds(60));
            Log.Info("Tried to turn System Protection on. Exit " + result.Code + (string.IsNullOrWhiteSpace(result.StdErr) ? "." : ". " + result.StdErr.Trim()));
        }
        catch (Exception ex)
        {
            Log.Info("System Protection could not be turned on. " + ex.Message);
        }
    }
}
