using System.Management;

namespace ServeAndProtect;

/// <summary>
/// Windows reports every new process through WMI (Win32_ProcessStartTrace, administrator only). That
/// catches one-second tools such as bcdedit that the once-a-second process poll can miss. If WMI is
/// unavailable the poll in GuardEngine still runs.
/// </summary>
internal sealed class ProcessStartWatcher : IDisposable
{
    private readonly Action<int, int, string> _started;
    private ManagementEventWatcher? _watcher;

    public ProcessStartWatcher(Action<int, int, string> started)
    {
        _started = started;
    }

    public bool Start()
    {
        try
        {
            _watcher = new ManagementEventWatcher(new WqlEventQuery("SELECT ProcessID, ParentProcessID, ProcessName FROM Win32_ProcessStartTrace"));
            _watcher.EventArrived += OnEvent;
            _watcher.Start();
            return true;
        }
        catch (Exception ex)
        {
            Log.Error("Process start events are not available, so the one-second poll is used. " + ex.Message);
            _watcher?.Dispose();
            _watcher = null;
            return false;
        }
    }

    private void OnEvent(object sender, EventArrivedEventArgs e)
    {
        try
        {
            var data = e.NewEvent;
            var pid = Convert.ToInt32(data["ProcessID"], System.Globalization.CultureInfo.InvariantCulture);
            var parent = Convert.ToInt32(data["ParentProcessID"], System.Globalization.CultureInfo.InvariantCulture);
            var name = data["ProcessName"]?.ToString() ?? "";
            _started(pid, parent, name);
        }
        catch (Exception ex)
        {
            Log.Error(ex);
        }
    }

    public void Dispose()
    {
        try
        {
            _watcher?.Stop();
        }
        catch
        {
            // Stopping can fail during shutdown.
        }

        _watcher?.Dispose();
    }
}
