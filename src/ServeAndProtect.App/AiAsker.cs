using System.Net.Http;
using System.Text;
using ServeAndProtect.Core;

namespace ServeAndProtect;

internal static class AiAsker
{
    public static async Task<string> AskAsync(AiProvider provider, string question, CancellationToken cancellationToken = default)
    {
        var key = SecretStore.LoadAiKey(provider);
        if (string.IsNullOrEmpty(key))
            throw new InvalidOperationException("No " + AiProviderCatalog.DisplayName(provider) + " API key is saved on this PC.");

        var call = AiAskRequest.Create(provider, question);
        using var request = new HttpRequestMessage(HttpMethod.Post, call.Url);
        request.Content = new StringContent(call.Body, Encoding.UTF8, "application/json");
        foreach (var header in call.PublicHeaders)
            request.Headers.TryAddWithoutValidation(header.Key, header.Value);

        request.Headers.TryAddWithoutValidation(call.SecretHeaderName, call.SecretHeaderPrefix + key);
        using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(90) };
        using var response = await client.SendAsync(request, cancellationToken);
        var text = await response.Content.ReadAsStringAsync(cancellationToken);
        var safe = SecretRedactor.Redact(text);
        if (!response.IsSuccessStatusCode)
        {
            var excerpt = safe.Length <= 600 ? safe : safe[..600];
            return AiProviderCatalog.DisplayName(provider) + " returned HTTP " + (int)response.StatusCode + ". " + excerpt;
        }

        return SecretRedactor.Redact(AiAskRequest.ReadAnswer(text));
    }
}
