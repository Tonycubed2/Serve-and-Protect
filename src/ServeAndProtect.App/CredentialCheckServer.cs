using System.Net;
using System.Text;
using System.Text.Json;
using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed class CredentialCheckServer : IDisposable
{
    private readonly HttpListener _listener = new();
    private readonly PhishingGuard _guard;
    private readonly Action<string> _onOverride;
    private readonly CancellationTokenSource _cancel = new();

    public CredentialCheckServer(PhishingGuard guard, Action<string> onOverride)
    {
        _guard = guard;
        _onOverride = onOverride;
        _listener.Prefixes.Add(LocalApi.Prefix);
    }

    public void Start()
    {
        _listener.Start();
        _ = Task.Run(Loop);
        Log.Info("Credential check listening on " + LocalApi.Prefix);
    }

    private async Task Loop()
    {
        while (!_cancel.IsCancellationRequested)
        {
            HttpListenerContext context;
            try
            {
                context = await _listener.GetContextAsync();
            }
            catch
            {
                break;
            }

            _ = Task.Run(() => Handle(context));
        }
    }

    private void Handle(HttpListenerContext context)
    {
        try
        {
            var remote = context.Request.RemoteEndPoint?.Address;
            if (remote is null || !IPAddress.IsLoopback(remote))
            {
                context.Response.StatusCode = 403;
                context.Response.Close();
                return;
            }

            var path = context.Request.Url?.AbsolutePath ?? "";
            if (path.Equals(LocalApi.HealthPath, StringComparison.OrdinalIgnoreCase))
            {
                Write(context, 200, """{"ok":true}""");
                return;
            }

            if (!path.Equals(LocalApi.CredentialCheckPath, StringComparison.OrdinalIgnoreCase)
                && !path.Equals(LocalApi.OverridePath, StringComparison.OrdinalIgnoreCase))
            {
                context.Response.StatusCode = 404;
                context.Response.Close();
                return;
            }

            using var reader = new StreamReader(context.Request.InputStream, Encoding.UTF8);
            var body = reader.ReadToEnd();
            if (body.Length > 4096)
            {
                context.Response.StatusCode = 413;
                context.Response.Close();
                return;
            }

            var request = JsonSerializer.Deserialize<UrlRequest>(body, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            var url = request?.Url ?? "";
            if (path.Equals(LocalApi.OverridePath, StringComparison.OrdinalIgnoreCase))
            {
                _onOverride(url);
                Write(context, 200, """{"ok":true}""");
                return;
            }

            var verdict = _guard.Evaluate(url);
            var json = JsonSerializer.Serialize(new
            {
                block = verdict.Block,
                reason = verdict.Reason,
                host = verdict.Host,
                matchedBrand = verdict.MatchedBrand,
            });
            Write(context, 200, json);
        }
        catch (Exception ex)
        {
            Log.Error("Credential check failed. " + ex.Message);
            try
            {
                context.Response.StatusCode = 500;
                context.Response.Close();
            }
            catch
            {
                // The browser already went away.
            }
        }
    }

    private static void Write(HttpListenerContext context, int status, string json)
    {
        var bytes = Encoding.UTF8.GetBytes(json);
        context.Response.StatusCode = status;
        context.Response.ContentType = "application/json";
        context.Response.ContentLength64 = bytes.Length;
        context.Response.OutputStream.Write(bytes, 0, bytes.Length);
        context.Response.Close();
    }

    public void Dispose()
    {
        _cancel.Cancel();
        _listener.Close();
    }

    private sealed class UrlRequest
    {
        public string Url { get; set; } = "";
    }
}
