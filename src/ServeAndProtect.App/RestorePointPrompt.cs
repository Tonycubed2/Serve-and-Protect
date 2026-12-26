using System.Diagnostics;
using System.Text.Json;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// Asks for a restore point from a tray window: the elevated service when it is connected, otherwise this
/// process if it is already administrator, otherwise one UAC prompt. The UI thread is never blocked.
/// </summary>
internal static class RestorePointPrompt
{
    public static async Task<RestorePointReply> CreateAsync(IGuardControl? guard)
    {
        try
        {
            if (guard is not null)
                return await Task.Run(() => guard.CreateRestorePoint()).ConfigureAwait(true);
        }
        catch (Exception ex)
        {
            Log.Info("The service did not create a restore point. " + ex.Message);
        }

        if (Elevation.IsAdministrator())
            return await Task.Run(RestorePointMaker.Create).ConfigureAwait(true);

        return await Task.Run(CreateElevated).ConfigureAwait(true);
    }

    public static void ShowResult(IWin32Window? owner, RestorePointReply reply)
    {
        if (reply.OpenProtectionSettings)
        {
            var open = MessageBox.Show(owner,
                reply.Message + "\r\n\r\nOpen System Protection settings now?",
                ProductText.Name,
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning);
            if (open == DialogResult.Yes)
                OpenProtectionSettings(owner);
            return;
        }

        MessageBox.Show(owner, reply.Message, ProductText.Name, MessageBoxButtons.OK,
            reply.Ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
    }

    public static void OpenProtectionSettings(IWin32Window? owner)
    {
        try
        {
            Process.Start(new ProcessStartInfo("SystemPropertiesProtection.exe") { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            Log.Error(ex);
            try
            {
                Process.Start(new ProcessStartInfo("control.exe", "sysdm.cpl,,4") { UseShellExecute = true });
            }
            catch (Exception inner)
            {
                MessageBox.Show(owner, "System Protection settings could not be opened. " + inner.Message, ProductText.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }
    }

    private static RestorePointReply CreateElevated()
    {
        var path = Path.Combine(Path.GetTempPath(), "serve-and-protect-restore-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var code = Elevation.RunSelfElevated(TimeSpan.FromMinutes(4), "--elevated-ui", "restore-point", path);
            if (code is null)
                return RestorePointCreation.Cancelled();
            if (File.Exists(path))
            {
                var reply = JsonSerializer.Deserialize<RestorePointReply>(File.ReadAllText(path), IpcCodec.Options);
                if (reply is not null)
                    return reply;
            }

            return code == 0
                ? RestorePointCreation.Created()
                : RestorePointCreation.Failed("The administrator helper finished with code " + code + ".");
        }
        catch (Exception ex)
        {
            return RestorePointCreation.Failed(ex.Message);
        }
        finally
        {
            try { if (File.Exists(path)) File.Delete(path); } catch { }
        }
    }
}
