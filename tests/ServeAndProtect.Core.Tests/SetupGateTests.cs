using ServeAndProtect.Core;
using Xunit;

namespace ServeAndProtect.Core.Tests;

public class SetupGateTests
{
    [Theory]
    [InlineData(false, false, false, false)]
    [InlineData(false, true, false, false)]
    [InlineData(false, true, true, false)]
    [InlineData(true, true, false, false)]
    [InlineData(true, true, true, true)]
    [InlineData(true, false, false, false)]
    public void Protection_starts_only_after_setup_finish(bool configComplete, bool iniPresent, bool iniComplete, bool expected)
    {
        Assert.Equal(expected, SetupGate.ProtectionMayStart(configComplete, iniPresent, iniComplete));
    }
}
