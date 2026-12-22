using System.Diagnostics;
using System.Net.Http;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// Check for updates from the tray. When the service is running it does the GitHub check and, if
/// auto-update is on, the silent install. Portable mode still downloads, verifies SHA-256 and runs
/// the installer (already elevated).
/// </summary>
internal static class UpdateChecker
{
    private static readonly HttpClient Http = CreateClient();
    private static System.Threading.Timer? _daily;

    private static HttpClient CreateClient()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("ServeAndProtect/" + ProductVersion.Display.Replace('+', '.'));
        client.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        return client;
    }

    public static List<ReleaseInfo> ParseReleases(string json) => ReleaseParser.Parse(json);

    public static async Task<UpdateOffer?> CheckAsync(CancellationToken cancellationToken)
    {
        var json = await Http.GetStringAsync(UpdatePolicy.ReleasesApi, cancellationToken).ConfigureAwait(false);
        var releases = ParseReleases(json);
        var offer = UpdatePolicy.Newest(ProductVersion.Current, releases, SetupIniStore.Load().IncludePrereleaseUpdates);
        SaveState(DateTimeOffset.Now, offer?.Version.ToString());
        return offer;
    }

    /// <summary>Downloads the installer and checks its SHA-256 against the published checksum file.</summary>
    public static Task<string> DownloadVerifiedAsync(UpdateOffer offer, IProgress<string> progress, CancellationToken cancellationToken)
    {
        progress.Report("Downloading and verifying " + offer.Installer.Name + "…");
        return BackgroundUpdater.DownloadVerifiedAsync(offer, cancellationToken);
    }

    public static void RunInstaller(string path)
    {
        if (Elevation.IsAdministrator())
        {
            BackgroundUpdater.LaunchSilent(path);
            return;
        }

        Process.Start(new ProcessStartInfo(path) { UseShellExecute = true, Verb = "runas", Arguments = "/SP- /CLOSEAPPLICATIONS" });
    }

    /// <summary>Portable mode: the elevated tray process runs the same hourly updater as the service.</summary>
    public static void StartPortable()
    {
        BackgroundUpdater.Start(CancellationToken.None);
    }

    /// <summary>Notify-only fallback when the service is not installed and auto-update cannot run elevated.</summary>
    public static void StartDailyCheck(Control ui, Action<UpdateOffer> notify)
    {
        _daily = new System.Threading.Timer(async _ =>
        {
            try
            {
                if (!SetupIniStore.Load().CheckForUpdatesDaily || !UpdatePolicy.DueForDailyCheck(LoadState().LastCheck, DateTimeOffset.Now))
                    return;
                var notified = LoadState().Notified;
                var offer = await CheckAsync(CancellationToken.None).ConfigureAwait(false);
                if (offer is not null && offer.Version.ToString() != notified && !ui.IsDisposed)
                {
                    SaveState(DateTimeOffset.Now, offer.Version.ToString(), offer.Version.ToString());
                    ui.BeginInvoke(() => notify(offer));
                }
            }
            catch (Exception ex)
            {
                Log.Info("Daily update check failed. " + ex.Message);
            }
        }, null, TimeSpan.FromMinutes(2), TimeSpan.FromHours(1));
    }

    private sealed class State
    {
        public DateTimeOffset? LastCheck { get; set; }
        public string? Newest { get; set; }
        public string? Notified { get; set; }
    }

    private static State LoadState()
    {
        try
        {
            return File.Exists(AppPaths.UpdateState) ? System.Text.Json.JsonSerializer.Deserialize<State>(File.ReadAllText(AppPaths.UpdateState)) ?? new State() : new State();
        }
        catch
        {
            return new State();
        }
    }

    private static void SaveState(DateTimeOffset when, string? newest, string? notified = null)
    {
        try
        {
            var state = LoadState();
            state.LastCheck = when;
            state.Newest = newest;
            if (notified is not null)
                state.Notified = notified;
            Directory.CreateDirectory(Path.GetDirectoryName(AppPaths.UpdateState)!);
            File.WriteAllText(AppPaths.UpdateState, System.Text.Json.JsonSerializer.Serialize(state));
        }
        catch
        {
            // Only affects how soon the next daily check runs.
        }
    }
}
