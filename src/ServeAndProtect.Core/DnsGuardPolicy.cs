namespace ServeAndProtect.Core;

/// <summary>One adapter's configured DNS. Addresses are the static servers; empty with Dhcp=true means automatic.</summary>
public sealed record DnsAdapterState(string InterfaceName, bool Dhcp, IReadOnlyList<string> Addresses);

/// <summary>
/// Which adapters the DNS guard watches and when a difference is a real change.
/// Virtual adapters (VPNs, Hyper-V, WSL, VMware) rewrite their own DNS on every boot
/// and are not watched. Only the static DNS configuration is compared, so a DHCP
/// network that hands out a different server (a notebook on another Wi-Fi) is not a change.
/// </summary>
public static class DnsGuardPolicy
{
    /// <summary>Bumped when the baseline format changes. Older baselines are rebuilt silently.</summary>
    public const int BaselineVersion = 2;

    public static readonly TimeSpan RevertCooldown = TimeSpan.FromMinutes(10);

    private static readonly string[] VirtualMarkers =
    {
        "tailscale", "vethernet", "hyper-v", "wsl", "vmware", "virtualbox", "vbox", "virtual",
        "tap-", "tap adapter", "wintun", "wireguard", "zerotier", "openvpn", "nordlynx", "proton",
        "npcap", "loopback", "bluetooth", "docker", "vpn", "teredo", "isatap", "pseudo-interface",
    };

    public static bool IsVirtualAdapter(string? name, string? description)
    {
        foreach (var text in new[] { name, description })
        {
            if (string.IsNullOrWhiteSpace(text))
                continue;
            foreach (var marker in VirtualMarkers)
            {
                if (text.Contains(marker, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
        }

        return false;
    }

    /// <summary>Parses a Tcpip NameServer registry value ("1.1.1.1,8.8.8.8" or space separated).</summary>
    public static IReadOnlyList<string> ParseNameServer(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return Array.Empty<string>();
        return value
            .Split(new[] { ',', ' ', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(item => System.Net.IPAddress.TryParse(item, out _))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>
    /// Adapters whose configured DNS differs from the baseline. Adapters that appeared or
    /// disappeared (unplugged, Wi-Fi off, a VPN started) are not changes.
    /// </summary>
    public static IReadOnlyList<DnsAdapterState> ChangedAdapters(
        IReadOnlyList<DnsAdapterState> baseline,
        IReadOnlyList<DnsAdapterState> current)
    {
        var changed = new List<DnsAdapterState>();
        foreach (var now in current)
        {
            var before = baseline.FirstOrDefault(item => item.InterfaceName.Equals(now.InterfaceName, StringComparison.OrdinalIgnoreCase));
            if (before is null)
                continue;
            if (!SameConfiguration(before, now))
                changed.Add(before);
        }

        return changed;
    }

    /// <summary>The baseline after adding adapters that are new, keeping existing entries as they were.</summary>
    public static IReadOnlyList<DnsAdapterState> MergeNewAdapters(
        IReadOnlyList<DnsAdapterState> baseline,
        IReadOnlyList<DnsAdapterState> current)
    {
        var merged = baseline.ToList();
        foreach (var now in current)
        {
            if (!merged.Any(item => item.InterfaceName.Equals(now.InterfaceName, StringComparison.OrdinalIgnoreCase)))
                merged.Add(now);
        }

        return merged;
    }

    public static bool SameConfiguration(DnsAdapterState left, DnsAdapterState right)
    {
        var leftDhcp = left.Dhcp || left.Addresses.Count == 0;
        var rightDhcp = right.Dhcp || right.Addresses.Count == 0;
        if (leftDhcp != rightDhcp)
            return false;
        if (leftDhcp)
            return true;
        return left.Addresses.SequenceEqual(right.Addresses, StringComparer.OrdinalIgnoreCase);
    }
}
