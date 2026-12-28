using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ServeAndProtect.Core;

/// <summary>
/// One frame on the service pipe. <see cref="Id"/> is unique per sender; a reply sets
/// <see cref="ReplyTo"/> to the request's Id. <see cref="Body"/> is the JSON payload for <see cref="Type"/>.
/// </summary>
public sealed class IpcMessage
{
    public int Id { get; set; }
    public int ReplyTo { get; set; }
    public string Type { get; set; } = "";
    public JsonElement? Body { get; set; }
    public string? Error { get; set; }

    public bool IsReply => ReplyTo != 0;

    public static IpcMessage Create<T>(string type, T body, int id = 0, int replyTo = 0) => new()
    {
        Id = id,
        ReplyTo = replyTo,
        Type = type,
        Body = JsonSerializer.SerializeToElement(body, IpcCodec.Options),
    };

    public static IpcMessage Empty(string type, int id = 0, int replyTo = 0) => new() { Id = id, ReplyTo = replyTo, Type = type };

    public T? Read<T>() =>
        Body is { ValueKind: not JsonValueKind.Undefined and not JsonValueKind.Null } body
            ? body.Deserialize<T>(IpcCodec.Options)
            : default;
}

/// <summary>Message types. Requests expect a reply with the same Type; notices do not.</summary>
public static class IpcTypes
{
    // Tray to service
    public const string Hello = "hello";                       // request: HelloBody -> HelloReply
    public const string Windows = "windows";                   // notice: WindowReport
    public const string Status = "status";                     // request -> StatusBody
    public const string ConfigPatch = "config.patch";          // request: UserSettingsPatch -> Ack
    public const string SettingsChanged = "settings.changed";  // request -> Ack (re-reads settings.ini, starts protection once setup is done)
    public const string GuardRead = "guard.read";              // request: GuardKindBody -> GuardItemsBody
    public const string GuardStatusOf = "guard.statusOf";      // request: GuardItem -> TextBody
    public const string GuardEvents = "guard.events";          // request: GuardKindBody -> GuardEventsBody
    public const string GuardRestore = "guard.restore";        // request: RestoreBody -> Ack
    public const string GuardOwnBegin = "guard.ownBegin";      // request: GuardKindBody -> Ack
    public const string GuardOwnEnd = "guard.ownEnd";          // request: GuardKindBody -> Ack
    public const string GuardRecovery = "guard.recovery";      // notice
    public const string AiOverride = "ai.override";            // request: AiOverrideBody -> TextBody
    public const string PauseState = "pause.state";            // request -> PauseStateBody; also a notice when it changes
    public const string QuarantineList = "quarantine.list";    // request -> QuarantineListBody
    public const string QuarantineAct = "quarantine.act";      // request: QuarantineActBody -> QuarantineActReply
    public const string UndoWaiting = "undo.waiting";          // request -> UndoWaitingBody (questions still waiting for an answer)
    public const string UndoAnswer = "undo.answer";          // request: UndoAnswerBody -> QuarantineActReply
    public const string ReviewsWaiting = "review.waiting";    // request -> ReviewsWaitingBody (missed blocks still needing the person)
    public const string Inspect = "inspect.read";             // request: InspectRequest -> InspectionReport
    public const string InspectDelete = "inspect.delete";     // request: InspectDeleteBody -> QuarantineActReply
    public const string RestorePointCreate = "restore.create"; // request -> RestorePointReply
    public const string UpdateStatus = "update.status";        // request -> UpdateStatus
    public const string UpdateCheck = "update.check";          // request: UpdateCheckBody -> UpdateStatus
    public const string UpdateSetAuto = "update.auto";         // request: UpdateAutoBody -> UpdateStatus
    public const string UpdateSetSchedule = "update.schedule"; // request: UpdateScheduleBody -> UpdateStatus
    public const string UpdateGame = "update.game";            // notice: GameActivityReport

    // Service to tray
    public const string Prompt = "prompt";                     // request: PromptBody -> PromptReply
    public const string YesNo = "yesno";                       // request: YesNoBody -> YesNoReply
    public const string Notify = "notify";                     // notice: NoticeBody (alert window)
    public const string Balloon = "balloon";                   // notice: NoticeBody (tray balloon)
    public const string UndoOffer = "undo.offer";              // notice: UndoOfferBody
    public const string ReviewChanged = "review.changed";      // notice: a missed block was recorded or answered
    public const string CloseWindow = "window.close";          // notice: WindowHandleBody
    public const string BlockedPids = "blocked";               // notice: BlockedPidsBody
    public const string ReadAddressBar = "addressbar.read";    // request: WindowHandleBody -> TextBody
    public const string RecycleFiles = "files.recycle";        // request: RecycleFilesBody -> RecycleFilesReply
}

public sealed record HelloBody(string Version, int ProcessId, int SessionId, string User);
public sealed record HelloReply(string Version, bool ProtectionRunning, bool SetupComplete);
public sealed record Ack(bool Ok, string? Message = null);
public sealed record TextBody(string? Text);
public sealed record GuardKindBody(GuardKind Kind);
public sealed record GuardItemsBody(List<GuardItem>? Items);
public sealed record GuardEventsBody(List<GuardEventRecord> Events);
public sealed record RestoreBody(string RecordId);
public sealed record AiOverrideBody(string DecisionId, string Action);
public sealed record PromptBody(
    string Title,
    string Details,
    bool OfferTrust,
    string? TrustLabel,
    string? BlockLabel = null,
    string? AllowLabel = null,
    string? Hint = null,
    string? FailureChoice = null);
public sealed record PromptReply(string Choice, bool? Answered = null, string? Reason = null);

/// <summary>Missed blocks that still need the person. The tray shows these when it connects, when the window opens, and after unlock.</summary>
public sealed record ReviewsWaitingBody(List<BlockedReview> Reviews);
public sealed record YesNoBody(string Title, string Details);
public sealed record YesNoReply(bool Yes, bool? Answered = null, string? Reason = null);
public sealed record NoticeBody(string Title, string Body);
public sealed record UndoOfferBody(string JournalId, string Title);
public sealed record UndoWaitingBody(List<PendingUndoOffer> Offers);
public sealed record UndoAnswerBody(string JournalId, string Action);
public sealed record QuarantineListBody(List<QuarantineEntry> Entries, string? Note);
public sealed record QuarantineActBody(List<string> Ids, string Action, List<string>? ConfirmedThreats = null);
public sealed record QuarantineResult(string Id, bool Ok, string Message);
public sealed record QuarantineActReply(List<QuarantineResult> Results);
public sealed record WindowHandleBody(long Hwnd);
public sealed record BlockedPidsBody(int[] Pids);
public sealed record DesktopWindow(long Hwnd, int Pid, string Title, string? Text = null);
public sealed record RecycleFilesBody(List<string> Paths);
public sealed record RecycleFailure(string Path, string Error);
public sealed record RecycleFilesReply(List<string> Recycled, List<RecycleFailure> Failed);
public sealed record WindowReport(List<DesktopWindow> Windows, long ForegroundHwnd, int ForegroundPid);
public sealed record UpdateCheckBody(bool Force, bool InstallIfNewer, bool Manual = false);
public sealed record UpdateAutoBody(bool Enabled);
public sealed record UpdateScheduleBody(
    bool AutoUpdate,
    string Mode,
    int IntervalMinutes,
    string DailyTime,
    string WeeklyDays,
    string WeeklyTime);

public sealed record StatusBody(
    string Defender,
    string Pause,
    string Hosts,
    string Dns,
    string Restore,
    string Ransomware,
    string Mail,
    bool? TamperProtected,
    bool ProtectionRunning,
    string ServiceVersion,
    bool DefenderPaused = false,
    List<string>? PausePrograms = null);

/// <summary>The settings a tray window may change. Everything else in config.json belongs to the service.</summary>
public sealed class UserSettingsPatch
{
    public bool FirstRunComplete { get; set; }
    public string AlertEmail { get; set; } = "";
    public string Provider { get; set; } = "Gmail";
    public string OutlookSmtp { get; set; } = "Personal";
    public string? OutlookClientId { get; set; }
    public List<string> CheckedExecutables { get; set; } = new();
    public List<string> ControlledFolderAllowedByUser { get; set; } = new();
    public bool ControlledFolderAccessWanted { get; set; } = true;
    public bool RecommendedAsrWanted { get; set; } = true;
    public bool RecommendedAsrApplied { get; set; }
    public Dictionary<string, int>? PreviousAsr { get; set; }
}

/// <summary>Length-prefixed UTF-8 JSON frames: a 4-byte little-endian length, then the JSON.</summary>
public static class IpcCodec
{
    public const int MaxFrameBytes = 4 * 1024 * 1024;

    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() },
    };

    public static byte[] Encode(IpcMessage message)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(message, Options);
        if (json.Length > MaxFrameBytes)
            throw new InvalidOperationException("IPC message is too large (" + json.Length + " bytes).");
        var frame = new byte[json.Length + 4];
        BinaryPrimitives.WriteInt32LittleEndian(frame, json.Length);
        json.CopyTo(frame, 4);
        return frame;
    }

    public static IpcMessage Decode(ReadOnlySpan<byte> json)
    {
        var message = JsonSerializer.Deserialize<IpcMessage>(json, Options)
            ?? throw new InvalidDataException("Empty IPC message.");
        if (string.IsNullOrWhiteSpace(message.Type) || message.Type.Length > 64)
            throw new InvalidDataException("IPC message has no valid type.");
        return message;
    }

    public static async Task WriteAsync(Stream stream, IpcMessage message, CancellationToken cancellationToken)
    {
        var frame = Encode(message);
        await stream.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Returns null at end of stream. Throws on a frame that is too large or not valid JSON.</summary>
    public static async Task<IpcMessage?> ReadAsync(Stream stream, CancellationToken cancellationToken)
    {
        var header = new byte[4];
        if (!await FillAsync(stream, header, cancellationToken).ConfigureAwait(false))
            return null;
        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0 || length > MaxFrameBytes)
            throw new InvalidDataException("IPC frame length " + length + " is out of range.");
        var body = new byte[length];
        if (!await FillAsync(stream, body, cancellationToken).ConfigureAwait(false))
            throw new EndOfStreamException("The IPC frame ended early.");
        return Decode(body);
    }

    private static async Task<bool> FillAsync(Stream stream, byte[] buffer, CancellationToken cancellationToken)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            var count = await stream.ReadAsync(buffer.AsMemory(read), cancellationToken).ConfigureAwait(false);
            if (count == 0)
            {
                if (read == 0)
                    return false;
                throw new EndOfStreamException("The IPC frame ended early.");
            }

            read += count;
        }

        return true;
    }

    public static string Describe(IpcMessage message) =>
        message.Type + " #" + message.Id + (message.IsReply ? " reply to #" + message.ReplyTo : "");
}

/// <summary>Who may talk to the service, and what happens to questions nobody answers.</summary>
public static class IpcPolicy
{
    public const string PipeName = "ServeAndProtect.Service.v1";

    /// <summary>A question waits this long for a tray icon to connect when none is connected.</summary>
    public static readonly TimeSpan NoTrayWait = TimeSpan.FromMinutes(5);

    /// <summary>A question shown in the tray waits this long for an answer.</summary>
    public static readonly TimeSpan AnswerWait = TimeSpan.FromMinutes(15);

    /// <summary>A tray request waits this long for the service.</summary>
    public static readonly TimeSpan RequestWait = TimeSpan.FromSeconds(30);

    /// <summary>Undoing an install and Defender restores can take a while.</summary>
    public static readonly TimeSpan LongRequestWait = TimeSpan.FromMinutes(10);

    /// <summary>Nobody answered: keep the change neutralized and the program blocked.</summary>
    public const string SafePromptDefault = "Block";

    /// <summary>"Was this you?" with no answer means no, so the change is undone.</summary>
    public const bool SafeYesNoDefault = false;

    /// <summary>
    /// Accept a pipe client only when its executable is the tray program installed next to the service.
    /// When the service itself is signed, the client must carry a valid signature from the same publisher.
    /// </summary>
    public static bool AcceptClient(string expectedTrayPath, string? clientPath, string? servicePublisher, bool serviceSigned, string? clientPublisher, bool clientSigned)
    {
        if (string.IsNullOrWhiteSpace(clientPath) || string.IsNullOrWhiteSpace(expectedTrayPath))
            return false;
        if (!string.Equals(WinPath.Normalize(clientPath), WinPath.Normalize(expectedTrayPath), StringComparison.OrdinalIgnoreCase))
            return false;
        if (!serviceSigned)
            return true;
        return clientSigned && string.Equals(servicePublisher, clientPublisher, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>The SDDL for the pipe: SYSTEM and Administrators full control, interactive users read/write. Nobody else.</summary>
    public const string PipeSddl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";
}
