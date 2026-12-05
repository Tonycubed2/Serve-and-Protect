using System.Diagnostics;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// Check for updates: reads GitHub Releases for Tonycubed2/Serve-and-Protect, offers a newer version, downloads its
/// installer only with the user's consent, verifies its SHA-256 and runs it as administrator. The daily check only notifies.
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

    public static async Task<UpdateOffer?> CheckAsync(CancellationToken cancellationToken)
    {
        var json = await Http.GetStringAsync(UpdatePolicy.ReleasesApi, cancellationToken).ConfigureAwait(false);
        var releases = ParseReleases(json);
        var offer = UpdatePolicy.Newest(ProductVersion.Current, releases, SetupIniStore.Load().IncludePrereleaseUpdates);
        SaveState(DateTimeOffset.Now, offer?.Version.ToString());
        return offer;
    }

    public static List<ReleaseInfo> ParseReleases(string json)
    {
        using var document = JsonDocument.Parse(json);
        var list = new List<ReleaseInfo>();
        foreach (var item in document.RootElement.EnumerateArray())
        {
            var assets = new List<ReleaseAsset>();
            if (item.TryGetProperty("assets", out var assetArray) && assetArray.ValueKind == JsonValueKind.Array)
            {
                foreach (var asset in assetArray.EnumerateArray())
                {
                    assets.Add(new ReleaseAsset(
                        Text(asset, "name"),
                        Text(asset, "browser_download_url"),
                        asset.TryGetProperty("size", out var size) && size.TryGetInt64(out var bytes) ? bytes : 0,
                        asset.TryGetProperty("digest", out var digest) && digest.ValueKind == JsonValueKind.String ? digest.GetString() : null));
                }
            }

            list.Add(new ReleaseInfo(
                Text(item, "tag_name"),
                Text(item, "name"),
                Text(item, "body"),
                item.TryGetProperty("prerelease", out var pre) && pre.ValueKind == JsonValueKind.True,
                item.TryGetProperty("draft", out var draft) && draft.ValueKind == JsonValueKind.True,
                item.TryGetProperty("published_at", out var published) && published.ValueKind == JsonValueKind.String && DateTimeOffset.TryParse(published.GetString(), out var when) ? when : null,
                assets,
                Text(item, "html_url")));
        }

        return list;
    }

    private static string Text(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() ?? "" : "";

    /// <summary>Downloads the installer and checks its SHA-256 against the release's digest or checksum file. Throws when it does not match.</summary>
    public static async Task<string> DownloadVerifiedAsync(UpdateOffer offer, IProgress<string> progress, CancellationToken cancellationToken)
    {
        var expected = UpdatePolicy.FromDigest(offer.Installer.Digest);
        if (expected is null && offer.ChecksumFile is not null)
        {
            progress.Report("Reading the published checksum…");
            var text = await Http.GetStringAsync(offer.ChecksumFile.DownloadUrl, cancellationToken).ConfigureAwait(false);
            expected = UpdatePolicy.FromChecksumFile(text, offer.Installer.Name);
        }

        if (expected is null)
            throw new InvalidOperationException("This release has no SHA-256 checksum, so the installer was not downloaded.");

        Directory.CreateDirectory(AppPaths.Downloads);
        var path = Path.Combine(AppPaths.Downloads, Path.GetFileName(offer.Installer.Name));
        progress.Report("Downloading " + offer.Installer.Name + "…");
        using (var response = await Http.GetAsync(offer.Installer.DownloadUrl, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false))
        {
            response.EnsureSuccessStatusCode();
            await using var source = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            await using var target = File.Create(path);
            await source.CopyToAsync(target, cancellationToken).ConfigureAwait(false);
        }

        progress.Report("Checking SHA-256…");
        byte[] hash;
        await using (var stream = File.OpenRead(path))
            hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
        if (!UpdatePolicy.HashMatches(expected, hash))
        {
            File.Delete(path);
            throw new InvalidOperationException("The downloaded installer's SHA-256 did not match the published one. It was deleted and not run.");
        }

        progress.Report("Verified.");
        return path;
    }

    public static void RunInstaller(string path)
    {
        Process.Start(new ProcessStartInfo(path) { UseShellExecute = true, Verb = "runas", Arguments = "/SP- /CLOSEAPPLICATIONS" });
    }

    /// <summary>Notify-only daily check ([updates] check_daily=true). Never downloads or installs by itself.</summary>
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
            return File.Exists(AppPaths.UpdateState) ? JsonSerializer.Deserialize<State>(File.ReadAllText(AppPaths.UpdateState)) ?? new State() : new State();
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
            File.WriteAllText(AppPaths.UpdateState, JsonSerializer.Serialize(state));
        }
        catch
        {
            // Only affects how soon the next daily check runs.
        }
    }
}
