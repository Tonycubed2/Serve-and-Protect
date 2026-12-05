using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace ServeAndProtect.Core;

public sealed record PhishingVerdict(bool Block, string Reason, string Host, string? MatchedBrand);

public sealed class PhishingRuleFile
{
    public int MaxDistanceShort { get; set; } = 1;
    public int MaxDistanceLong { get; set; } = 2;
    public int LongDomainLength { get; set; } = 12;
    public int MinDistanceLabelLength { get; set; } = 6;
    public int TokenSubstringMinLength { get; set; } = 6;
    public int TokenSubstringExtra { get; set; } = 6;
    public List<string> HostingSuffixes { get; set; } = new();
    public List<BrandRule> Brands { get; set; } = new();
}

public sealed class BrandRule
{
    public string Name { get; set; } = "";
    public string Token { get; set; } = "";
    public List<string> Domains { get; set; } = new();
}

/// <summary>
/// Decides whether a credential form's host imitates a protected brand.
/// Called only for credential submission, not for ordinary browsing.
/// </summary>
public sealed class PhishingGuard
{
    private static readonly string[] MultiPartSuffixes =
    [
        "co.uk", "org.uk", "ac.uk", "gov.uk",
        "com.au", "net.au", "org.au",
        "co.nz", "org.nz",
        "co.jp", "or.jp", "ne.jp",
        "com.br", "com.mx", "co.za", "com.tr", "com.ar",
        "co.in", "com.cn", "com.tw", "com.sg", "com.hk", "co.kr",
        "com.pl", "com.ua",
    ];

    private readonly PhishingRuleFile _rules;
    private readonly HashSet<string> _officialDomains;
    private readonly Dictionary<string, BrandRule> _domainOwners;
    private readonly List<(BrandRule Brand, string[] Labels, string FoldedDomain)> _brandDomains;

    public PhishingGuard(PhishingRuleFile rules)
    {
        _rules = rules;
        _officialDomains = new HashSet<string>(StringComparer.Ordinal);
        _domainOwners = new Dictionary<string, BrandRule>(StringComparer.Ordinal);
        _brandDomains = new List<(BrandRule, string[], string)>();

        foreach (var brand in rules.Brands)
        {
            brand.Token = DomainFold.Fold(brand.Token);
            for (var i = 0; i < brand.Domains.Count; i++)
            {
                var folded = DomainFold.Fold(brand.Domains[i].Trim().Trim('.'));
                brand.Domains[i] = folded;
                _officialDomains.Add(folded);
                _domainOwners[folded] = brand;
                _brandDomains.Add((brand, folded.Split('.', StringSplitOptions.RemoveEmptyEntries), folded));
            }
        }
    }

    public static PhishingGuard LoadEmbedded()
    {
        var stream = typeof(PhishingGuard).Assembly.GetManifestResourceStream("ServeAndProtect.Core.phishing-rules.json")
            ?? throw new InvalidOperationException("Embedded phishing rules are missing.");
        using (stream)
            return Load(stream);
    }

    public static PhishingGuard Load(Stream stream)
    {
        var rules = JsonSerializer.Deserialize<PhishingRuleFile>(stream, new JsonSerializerOptions
        {
            PropertyNameCaseInsensitive = true,
        }) ?? throw new InvalidOperationException("Phishing rules file was empty.");
        return new PhishingGuard(rules);
    }

    public PhishingVerdict Evaluate(string url)
    {
        if (string.IsNullOrWhiteSpace(url) || !Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri))
            return new PhishingVerdict(false, "The address could not be parsed, so it was not blocked.", "", null);

        if (!uri.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
            && !uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return new PhishingVerdict(false, "Only web addresses are checked.", uri.Host, null);
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            return new PhishingVerdict(
                true,
                "This address hides the real site behind text before an @ sign.",
                uri.Host,
                null);
        }

        var host = uri.IdnHost.Trim().TrimEnd('.');
        if (host.Length == 0)
            return new PhishingVerdict(false, "The address has no host.", "", null);

        if (host.All(char.IsAsciiDigit))
        {
            return new PhishingVerdict(true, "This sign-in page uses a numeric address instead of a company domain.", host, null);
        }

        if (IPAddress.TryParse(host, out var ip))
        {
            if (IsLocalOrPrivate(ip))
                return new PhishingVerdict(false, "Private or local address.", host, null);

            return new PhishingVerdict(
                true,
                "This sign-in page is hosted on a public IP address, not a company domain.",
                host,
                null);
        }

        string unicode;
        try
        {
            unicode = new IdnMapping().GetUnicode(host);
        }
        catch (ArgumentException)
        {
            unicode = host;
        }

        var canonicalLabels = DomainFold.Canonical(unicode).Split('.', StringSplitOptions.RemoveEmptyEntries);
        var foldedLabels = DomainFold.Fold(unicode).Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (canonicalLabels.Length == 0)
            return new PhishingVerdict(false, "The address has no host.", host, null);

        var canonicalRegistrable = RegistrableDomain(canonicalLabels);
        var foldedRegistrable = RegistrableDomain(foldedLabels);
        if (_officialDomains.Contains(canonicalRegistrable))
        {
            var owner = _domainOwners[canonicalRegistrable];
            var registrableLength = canonicalRegistrable.Split('.', StringSplitOptions.RemoveEmptyEntries).Length;
            var leftCount = Math.Max(0, foldedLabels.Length - registrableLength);
            var left = foldedLabels.Take(leftCount).ToArray();
            var other = MatchingBrand(left, owner);
            if (other is null)
            {
                return new PhishingVerdict(
                    false,
                    $"Allowed. {canonicalRegistrable} is an official {owner.Name} domain.",
                    host,
                    owner.Name);
            }

            return Block(host, other, $"{host} puts {other.Name} in front of an unrelated domain.");
        }

        if (_officialDomains.Contains(foldedRegistrable)
            && !foldedRegistrable.Equals(canonicalRegistrable, StringComparison.Ordinal))
        {
            var brand = _domainOwners[foldedRegistrable];
            return Block(host, brand, $"{host} imitates {brand.Name} ({foldedRegistrable}) after lookalike characters are folded.");
        }

        foreach (var (brand, brandLabels, foldedDomain) in _brandDomains)
        {
            if (foldedRegistrable.Equals(foldedDomain, StringComparison.Ordinal))
                return Block(host, brand, $"{host} imitates {brand.Name} ({foldedDomain}) after lookalike characters are folded.");

            var rnRegistrable = DomainFold.FoldRn(foldedRegistrable);
            if (rnRegistrable.Equals(foldedDomain, StringComparison.Ordinal))
                return Block(host, brand, $"{host} imitates {brand.Name} ({foldedDomain}) using lookalike letters.");

            if (ContainsSequence(foldedLabels, brandLabels))
                return Block(host, brand, $"{host} contains {foldedDomain} but is not that site.");
        }

        foreach (var (brand, _, foldedDomain) in _brandDomains)
        {
            var firstLabelLength = foldedDomain.IndexOf('.') is var dot and > 0 ? dot : foldedDomain.Length;
            if (firstLabelLength < _rules.MinDistanceLabelLength)
                continue;

            var distance = DomainFold.Levenshtein(foldedRegistrable, foldedDomain);
            if (distance <= 0)
                continue;

            var limit = foldedDomain.Length >= _rules.LongDomainLength
                ? _rules.MaxDistanceLong
                : _rules.MaxDistanceShort;
            if (distance <= limit)
                return Block(host, brand, $"{host} is {distance} character edit(s) from {brand.Name} ({foldedDomain}).");
        }

        var tokenBrand = MatchingBrand(foldedLabels, owningBrand: null);
        if (tokenBrand is not null)
            return Block(host, tokenBrand, $"{host} uses the {tokenBrand.Name} name but is not an official {tokenBrand.Name} domain.");

        return new PhishingVerdict(false, "This domain is not a lookalike of a protected brand.", host, null);
    }

    public static string RegistrableDomain(IReadOnlyList<string> labels)
    {
        if (labels.Count <= 2)
            return string.Join('.', labels);

        var lastTwo = labels[^2] + "." + labels[^1];
        if (MultiPartSuffixes.Contains(lastTwo) && labels.Count >= 3)
            return labels[^3] + "." + lastTwo;

        return lastTwo;
    }

    private BrandRule? MatchingBrand(IReadOnlyList<string> labels, BrandRule? owningBrand)
    {
        for (var index = 0; index < labels.Count; index++)
        {
            if (IsHostingLabel(labels, index))
                continue;

            foreach (var part in SplitTokenParts(labels[index]))
            {
                foreach (var brand in _rules.Brands)
                {
                    if (owningBrand is not null && ReferenceEquals(brand, owningBrand))
                        continue;
                    if (part.Equals(brand.Token, StringComparison.Ordinal))
                        return brand;
                }
            }

            var label = labels[index];
            foreach (var brand in _rules.Brands)
            {
                if (owningBrand is not null && ReferenceEquals(brand, owningBrand))
                    continue;

                var token = brand.Token;
                if (token.Length >= _rules.TokenSubstringMinLength
                    && label.Contains(token, StringComparison.Ordinal)
                    && !label.Equals(token, StringComparison.Ordinal)
                    && label.Length <= token.Length + _rules.TokenSubstringExtra)
                {
                    return brand;
                }

                if (token.Length >= 5
                    && label.Length >= 5
                    && Math.Abs(label.Length - token.Length) <= 2
                    && DomainFold.Levenshtein(label, token) == 1)
                {
                    return brand;
                }
            }
        }

        return null;
    }

    private bool IsHostingLabel(IReadOnlyList<string> labels, int index)
    {
        var suffix = string.Join('.', labels.Skip(index));
        foreach (var hosting in _rules.HostingSuffixes)
        {
            var folded = DomainFold.Fold(hosting);
            if (suffix.Equals(folded, StringComparison.Ordinal))
                return true;
        }

        return false;
    }

    private static IEnumerable<string> SplitTokenParts(string label)
    {
        yield return label;
        foreach (var part in label.Split('-', '_', StringSplitOptions.RemoveEmptyEntries))
        {
            if (!part.Equals(label, StringComparison.Ordinal))
                yield return part;
        }
    }

    private static bool ContainsSequence(IReadOnlyList<string> hostLabels, IReadOnlyList<string> brandLabels)
    {
        if (brandLabels.Count == 0 || brandLabels.Count > hostLabels.Count)
            return false;

        for (var start = 0; start <= hostLabels.Count - brandLabels.Count; start++)
        {
            var match = true;
            for (var offset = 0; offset < brandLabels.Count; offset++)
            {
                if (!hostLabels[start + offset].Equals(brandLabels[offset], StringComparison.Ordinal))
                {
                    match = false;
                    break;
                }
            }

            if (match)
                return true;
        }

        return false;
    }

    private static PhishingVerdict Block(string host, BrandRule brand, string reason) =>
        new(true, reason, host, brand.Name);

    private static bool IsLocalOrPrivate(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip))
            return true;

        if (ip.IsIPv4MappedToIPv6)
            ip = ip.MapToIPv4();

        var bytes = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork && bytes.Length == 4)
        {
            if (bytes[0] == 10 || bytes[0] == 127)
                return true;
            if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31)
                return true;
            if (bytes[0] == 192 && bytes[1] == 168)
                return true;
            if (bytes[0] == 169 && bytes[1] == 254)
                return true;
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal)
                return true;
            if ((bytes[0] & 0xFE) == 0xFC)
                return true;
        }

        return false;
    }
}
