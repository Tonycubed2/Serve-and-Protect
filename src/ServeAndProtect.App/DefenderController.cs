using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed class DefenderController
{
    private static readonly SemaphoreSlim Gate = new(1, 1);

    public async Task<bool?> ReadRealtimeAsync()
    {
        for (var attempt = 0; attempt < 3; attempt++)
        {
            var result = await WindowsCommand.PowerShellAsync(DefenderCommands.ReadRealtime);
            var parsed = DefenderGuard.ParseBool(result.StdOut);
            if (parsed is not null)
                return parsed;
            await Task.Delay(400);
        }

        return null;
    }

    public async Task<string> EnableRealtimeAsync(bool? tamperProtected = null)
    {
        await Gate.WaitAsync().ConfigureAwait(false);
        try
        {
            var already = await ReadRealtimeAsync();
            if (already == true)
                return "Microsoft Defender real-time protection is on.";

            if (tamperProtected != false)
            {
                var detail = already == false
                    ? "Defender real-time protection is off. Tamper Protection is on or could not be confirmed, so Serve and Protect did not try to change it."
                    : "Defender status could not be read, so real-time protection was left unchanged.";
                Log.Info(detail);
                return detail;
            }

            var result = await WindowsCommand.PowerShellAsync(DefenderCommands.EnableRealtime);
            var state = await ReadRealtimeAsync();
            var detailSet = state switch
            {
                true => "Microsoft Defender real-time protection is on.",
                false => "Defender real-time protection stayed off after the request. " + result.StdErr.Trim(),
                _ => "Defender status could not be read. " + result.StdErr.Trim(),
            };
            Log.Info(detailSet);
            return detailSet;
        }
        finally
        {
            Gate.Release();
        }
    }

    public async Task<string> DisableRealtimeAsync()
    {
        await Gate.WaitAsync().ConfigureAwait(false);
        try
        {
            var result = await WindowsCommand.PowerShellAsync(DefenderCommands.DisableRealtime);
            var state = await ReadRealtimeAsync();
            var detail = state switch
            {
                false => "Defender real-time protection is paused while a checked program is running.",
                true => "Defender refused to pause real-time protection. Tamper Protection often blocks this, and Defender may turn itself back on. " + result.StdErr.Trim(),
                _ => "Defender status could not be read after the pause request. " + result.StdErr.Trim(),
            };
            Log.Info(detail);
            return detail;
        }
        finally
        {
            Gate.Release();
        }
    }

    public async Task<int?> ReadControlledFolderAccessAsync()
    {
        var result = await WindowsCommand.PowerShellAsync(DefenderCommands.ReadControlledFolderAccess);
        var text = (result.StdOut ?? "").Trim();
        if (int.TryParse(text, out var number))
            return number;
        if (text.Equals("Enabled", StringComparison.OrdinalIgnoreCase))
            return 1;
        if (text.Equals("Disabled", StringComparison.OrdinalIgnoreCase))
            return 0;
        if (text.Equals("AuditMode", StringComparison.OrdinalIgnoreCase))
            return 2;
        return null;
    }

    public async Task EnableControlledFolderAccessAsync() =>
        await WindowsCommand.PowerShellAsync(DefenderCommands.EnableControlledFolderAccess);

    public async Task SetControlledFolderAccessAsync(int value) =>
        await WindowsCommand.PowerShellAsync(DefenderCommands.SetControlledFolderAccess(value));

    public async Task AllowApplicationAsync(string path) =>
        await WindowsCommand.PowerShellAsync(DefenderCommands.AllowControlledFolderApplication(path));

    public async Task RemoveAllowedApplicationAsync(string path) =>
        await WindowsCommand.PowerShellAsync(DefenderCommands.RemoveControlledFolderApplication(path));
}
