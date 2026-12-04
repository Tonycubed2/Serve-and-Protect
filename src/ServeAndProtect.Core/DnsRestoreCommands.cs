using System.Net;

namespace ServeAndProtect.Core;

public static class DnsRestoreCommands
{
    public static IReadOnlyList<string[]> BuildNetsh(string interfaceName, bool dhcp, IReadOnlyList<string> addresses)
    {
        if (!IsSafeInterfaceName(interfaceName))
            throw new ArgumentException("Interface name has characters netsh must not receive.", nameof(interfaceName));

        if (dhcp || addresses.Count == 0)
        {
            return new[]
            {
                new[] { "interface", "ip", "set", "dns", "name=" + interfaceName, "source=dhcp" },
            };
        }

        var commands = new List<string[]>();
        for (var index = 0; index < addresses.Count; index++)
        {
            if (!IPAddress.TryParse(addresses[index], out _))
                throw new ArgumentException("DNS address is not an IP address.", nameof(addresses));

            if (index == 0)
            {
                commands.Add(new[]
                {
                    "interface", "ip", "set", "dns", "name=" + interfaceName, "static", addresses[index],
                });
            }
            else
            {
                commands.Add(new[]
                {
                    "interface", "ip", "add", "dns", "name=" + interfaceName, addresses[index], "index=" + (index + 1).ToString(System.Globalization.CultureInfo.InvariantCulture),
                });
            }
        }

        return commands;
    }

    public static bool IsSafeInterfaceName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 128)
            return false;

        foreach (var character in name)
        {
            if (character is '"' or '\'' or '\r' or '\n' or '&' or '|' or '>' or '<' or '^')
                return false;
        }

        return true;
    }
}
