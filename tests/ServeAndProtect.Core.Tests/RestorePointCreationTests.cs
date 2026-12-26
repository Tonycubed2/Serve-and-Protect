using ServeAndProtect.Core;
using Xunit;

namespace ServeAndProtect.Core.Tests;

public class RestorePointCreationTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 26, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void ANewerRestorePointMeansWindowsCreatedOne()
    {
        var reply = RestorePointCreation.Interpret(true, 0, "", "", Now.AddDays(-3), Now, Now);
        Assert.True(reply.Ok);
        Assert.Equal(RestorePointOutcome.Created, reply.Outcome);
        Assert.Contains("created", reply.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(reply.OpenProtectionSettings);
    }

    [Fact]
    public void TheFirstRestorePointCountsAsCreated()
    {
        var reply = RestorePointCreation.Interpret(true, 0, "", "", null, Now, Now);
        Assert.Equal(RestorePointOutcome.Created, reply.Outcome);
    }

    [Fact]
    public void AnUnchangedRecentRestorePointIsTheTwentyFourHourSkip()
    {
        var existing = Now.AddHours(-2);
        var reply = RestorePointCreation.Interpret(true, 0, "", "", existing, existing, Now);
        Assert.True(reply.Ok);
        Assert.Equal(RestorePointOutcome.SkippedFrequency, reply.Outcome);
        Assert.Contains("24 hours", reply.Message, StringComparison.Ordinal);
        Assert.Contains("skips", reply.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void FrequencyWordingFromWindowsIsReportedAsASkip()
    {
        var reply = RestorePointCreation.Interpret(true, 1, "", "A restore point was already created in the frequency window.", Now.AddDays(-2), Now.AddDays(-2), Now);
        Assert.Equal(RestorePointOutcome.SkippedFrequency, reply.Outcome);
        Assert.True(reply.Ok);
    }

    [Fact]
    public void SystemProtectionOffAsksToOpenSettings()
    {
        var disabled = RestorePointCreation.Interpret(false, 1, "", "failed", null, null, Now);
        Assert.False(disabled.Ok);
        Assert.Equal(RestorePointOutcome.ProtectionDisabled, disabled.Outcome);
        Assert.True(disabled.OpenProtectionSettings);
        Assert.Contains("System Protection is off", disabled.Message, StringComparison.Ordinal);

        var fromText = RestorePointCreation.Interpret(true, 1, "", "System Restore is turned off.", null, null, Now);
        Assert.Equal(RestorePointOutcome.ProtectionDisabled, fromText.Outcome);
        Assert.True(RestorePointCreation.LooksDisabled("protection is turned off"));
    }

    [Fact]
    public void OtherFailuresKeepTheWindowsDetail()
    {
        var reply = RestorePointCreation.Interpret(true, 1, "", "Access denied.", Now.AddDays(-3), Now.AddDays(-3), Now);
        Assert.False(reply.Ok);
        Assert.Equal(RestorePointOutcome.Failed, reply.Outcome);
        Assert.Contains("Access denied.", reply.Message, StringComparison.Ordinal);
        Assert.False(reply.OpenProtectionSettings);
    }

    [Fact]
    public void TimeoutAndDeclinedUacAreActionable()
    {
        var timeout = RestorePointCreation.Interpret(true, 0, "", "", null, null, Now, timedOut: true);
        Assert.Equal(RestorePointOutcome.TimedOut, timeout.Outcome);
        Assert.True(timeout.OpenProtectionSettings);
        Assert.Contains("in time", RestorePointCreation.TimedOut().Message, StringComparison.Ordinal);

        var cancelled = RestorePointCreation.Cancelled();
        Assert.Equal(RestorePointOutcome.Cancelled, cancelled.Outcome);
        Assert.Contains("declined", cancelled.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("minute", RestorePointCreation.InProgressText, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void RestorePointReplyRoundTripsOnTheServicePipe()
    {
        var original = RestorePointCreation.SkippedFrequency(Now.AddHours(-1));
        var message = IpcMessage.Create(IpcTypes.RestorePointCreate, original, id: 4);
        using var stream = new MemoryStream();
        IpcCodec.WriteAsync(stream, message, CancellationToken.None).GetAwaiter().GetResult();
        stream.Position = 0;
        var back = IpcCodec.ReadAsync(stream, CancellationToken.None).GetAwaiter().GetResult();
        Assert.Equal(IpcTypes.RestorePointCreate, back!.Type);
        var body = back.Read<RestorePointReply>();
        Assert.NotNull(body);
        Assert.True(body!.Ok);
        Assert.Equal(RestorePointOutcome.SkippedFrequency, body.Outcome);
        Assert.Equal(original.Message, body.Message);
    }

    [Fact]
    public void EnableAndStatusScriptsStayOnTheSystemDrive()
    {
        Assert.Contains("Enable-ComputerRestore", BackupReminder.EnableProtectionScript, StringComparison.Ordinal);
        Assert.Contains("SystemDrive", BackupReminder.EnableProtectionScript, StringComparison.Ordinal);
        Assert.Contains("DisableSR", BackupReminder.ProtectionStatusScript, StringComparison.Ordinal);
        Assert.Contains("Checkpoint-Computer", BackupReminder.CreateRestorePointScript, StringComparison.Ordinal);
        Assert.Equal(TimeSpan.FromHours(24), RestorePointCreation.DefaultFrequency);
        Assert.Equal("Create restore point", RestorePointCreation.ButtonText);
    }
}
