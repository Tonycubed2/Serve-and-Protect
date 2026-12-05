using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed class DefenderController
{
    public async Task<bool?> ReadRealtimeAsync()
    {
        var result = await WindowsCommand.PowerShellAsync(DefenderCommands.ReadRealtime);
        var text = (result.StdOut ?? "").Trim();
        if (text.Equals("True", StringComparison.OrdinalIgnoreCase))
            return true;
        if (text.Equals("False", StringComparison.OrdinalIgnoreCase))
            return false;
        return null;
    }

    public async Task<string> EnableRealtimeAsync()
    {
        var already = await ReadRealtimeAsync();
        if (already == true)
            return "Microsoft Defender real-time protection is on.";

        var result = await WindowsCommand.PowerShellAsync(DefenderCommands.EnableRealtime);
        var state = await ReadRealtimeAsync();
        var detail = state switch
        {
            true => "Microsoft Defender real-time protection is on.",
            false => "Defender did not stay on. Tamper Protection may have refused the change, or Defender turned it back off. " + result.StdErr.Trim(),
            _ => "Defender status could not be read. " + result.StdErr.Trim(),
        };
        Log.Info(detail);
        return detail;
    }

    public async Task<string> DisableRealtimeAsync()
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
