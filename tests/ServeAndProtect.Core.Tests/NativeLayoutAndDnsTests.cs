using System.Runtime.InteropServices;
using ServeAndProtect.Core;
using Xunit;

namespace ServeAndProtect.Core.Tests;

public class NativeLayoutAndDnsTests
{
    [Fact]
    public void Rm_process_info_matches_the_native_668_byte_layout()
    {
        // A 664-byte struct (missing RM_APP_TYPE) let RmGetList write past the buffer: heap crash 0xc0000374.
        Assert.Equal(12, Marshal.SizeOf<RestartManagerInterop.RmUniqueProcess>());
        Assert.Equal(RestartManagerInterop.NativeProcessInfoSize, Marshal.SizeOf<RestartManagerInterop.RmProcessInfo>());
        Assert.Equal(652, (int)Marshal.OffsetOf<RestartManagerInterop.RmProcessInfo>(nameof(RestartManagerInterop.RmProcessInfo.ApplicationType)));
        Assert.Equal(664, (int)Marshal.OffsetOf<RestartManagerInterop.RmProcessInfo>(nameof(RestartManagerInterop.RmProcessInfo.Restartable)));
    }

    [Fact]
    public void Session_key_buffer_holds_32_characters_and_terminator()
    {
        Assert.Equal(33, RestartManagerInterop.SessionKeyChars);
    }

    [Theory]
    [InlineData("Tailscale", "Tailscale Tunnel")]
    [InlineData("vEthernet (Default Switch)", "Hyper-V Virtual Ethernet Adapter")]
    [InlineData("vEthernet (WSL (Hyper-V firewall))", "Hyper-V Virtual Ethernet Adapter #2")]
    [InlineData("VMware Network Adapter VMnet8", "VMware Virtual Ethernet Adapter for VMnet8")]
    [InlineData("Bluetooth Network Connection", "Bluetooth Device (Personal Area Network)")]
    [InlineData("OpenVPN Wintun", "Wintun Userspace Tunnel")]
    public void Virtual_adapters_are_not_watched(string name, string description)
    {
        Assert.True(DnsGuardPolicy.IsVirtualAdapter(name, description));
    }

    [Theory]
    [InlineData("Ethernet 2", "Intel(R) Ethernet Controller I226-V #2")]
    [InlineData("Wi-Fi", "Intel(R) Wi-Fi 6E AX411 160MHz")]
    [InlineData("Ethernet 3", "Marvell AQtion 10Gbit Network Adapter")]
    public void Physical_adapters_are_watched(string name, string description)
    {
        Assert.False(DnsGuardPolicy.IsVirtualAdapter(name, description));
    }

    [Fact]
    public void Name_server_registry_value_is_parsed()
    {
        Assert.Equal(new[] { "1.1.1.1", "8.8.8.8" }, DnsGuardPolicy.ParseNameServer("1.1.1.1,8.8.8.8"));
        Assert.Equal(new[] { "1.1.1.1", "8.8.8.8" }, DnsGuardPolicy.ParseNameServer(" 1.1.1.1 8.8.8.8 "));
        Assert.Empty(DnsGuardPolicy.ParseNameServer(""));
        Assert.Empty(DnsGuardPolicy.ParseNameServer(null));
        Assert.Equal(new[] { "9.9.9.9" }, DnsGuardPolicy.ParseNameServer("9.9.9.9,bogus"));
    }

    [Fact]
    public void New_or_missing_adapters_are_not_a_change()
    {
        var baseline = new[] { new DnsAdapterState("Ethernet 2", true, Array.Empty<string>()) };
        var current = new[]
        {
            new DnsAdapterState("Ethernet 2", true, Array.Empty<string>()),
            new DnsAdapterState("Wi-Fi", true, Array.Empty<string>()),
        };
        Assert.Empty(DnsGuardPolicy.ChangedAdapters(baseline, current));
        Assert.Empty(DnsGuardPolicy.ChangedAdapters(current, baseline));
        Assert.Equal(2, DnsGuardPolicy.MergeNewAdapters(baseline, current).Count);
    }

    [Fact]
    public void Automatic_dns_on_a_different_network_is_not_a_change()
    {
        var baseline = new[] { new DnsAdapterState("Wi-Fi", true, Array.Empty<string>()) };
        var current = new[] { new DnsAdapterState("Wi-Fi", true, Array.Empty<string>()) };
        Assert.Empty(DnsGuardPolicy.ChangedAdapters(baseline, current));
    }

    [Fact]
    public void A_program_setting_static_dns_is_a_change_and_restores_only_that_adapter()
    {
        var baseline = new[]
        {
            new DnsAdapterState("Ethernet 2", true, Array.Empty<string>()),
            new DnsAdapterState("Wi-Fi", false, new[] { "1.1.1.1" }),
        };
        var current = new[]
        {
            new DnsAdapterState("Ethernet 2", false, new[] { "6.6.6.6" }),
            new DnsAdapterState("Wi-Fi", false, new[] { "1.1.1.1" }),
        };
        var changed = DnsGuardPolicy.ChangedAdapters(baseline, current);
        var only = Assert.Single(changed);
        Assert.Equal("Ethernet 2", only.InterfaceName);
        Assert.True(only.Dhcp);
        var commands = DnsRestoreCommands.BuildNetsh(only.InterfaceName, only.Dhcp, only.Addresses);
        Assert.Single(commands);
        Assert.Contains("source=dhcp", commands[0]);
    }
}
