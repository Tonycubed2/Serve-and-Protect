using System.Collections.Concurrent;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// One end of the service pipe. Frames go out under a write lock; replies complete the matching
/// request; incoming requests and notices go to the handler, which returns a reply for requests.
/// </summary>
internal sealed class IpcConnection : IDisposable
{
    private readonly Stream _stream;
    private readonly Func<IpcMessage, Task<IpcMessage?>> _handler;
    private readonly SemaphoreSlim _write = new(1, 1);
    private readonly ConcurrentDictionary<int, TaskCompletionSource<IpcMessage>> _pending = new();
    private readonly CancellationTokenSource _cancel = new();
    private int _nextId;
    private int _closed;

    public IpcConnection(Stream stream, Func<IpcMessage, Task<IpcMessage?>> handler, string name)
    {
        _stream = stream;
        _handler = handler;
        Name = name;
    }

    public string Name { get; }

    public bool IsOpen => Volatile.Read(ref _closed) == 0;

    public event Action<IpcConnection>? Closed;

    public void Start() => _ = Task.Run(ReadLoopAsync);

    public async Task SendAsync(IpcMessage message)
    {
        if (!IsOpen)
            throw new IOException("The pipe to " + Name + " is closed.");
        if (message.Id == 0)
            message.Id = Interlocked.Increment(ref _nextId);
        await _write.WaitAsync(_cancel.Token).ConfigureAwait(false);
        try
        {
            await IpcCodec.WriteAsync(_stream, message, _cancel.Token).ConfigureAwait(false);
        }
        catch (Exception) when (!_cancel.IsCancellationRequested)
        {
            Close();
            throw;
        }
        finally
        {
            _write.Release();
        }
    }

    /// <summary>Best-effort notice; failures are logged, not thrown.</summary>
    public void Notify(IpcMessage message)
    {
        _ = Task.Run(async () =>
        {
            try
            {
                await SendAsync(message).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                Log.Info("Could not send " + message.Type + " to " + Name + ". " + ex.Message);
            }
        });
    }

    public async Task<IpcMessage> RequestAsync(IpcMessage message, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        message.Id = Interlocked.Increment(ref _nextId);
        var completion = new TaskCompletionSource<IpcMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[message.Id] = completion;
        try
        {
            await SendAsync(message).ConfigureAwait(false);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _cancel.Token);
            linked.CancelAfter(timeout);
            using (linked.Token.Register(() => completion.TrySetCanceled()))
            {
                var reply = await completion.Task.ConfigureAwait(false);
                if (reply.Error is not null)
                    throw new InvalidOperationException(reply.Error);
                return reply;
            }
        }
        finally
        {
            _pending.TryRemove(message.Id, out _);
        }
    }

    private async Task ReadLoopAsync()
    {
        try
        {
            while (!_cancel.IsCancellationRequested)
            {
                var message = await IpcCodec.ReadAsync(_stream, _cancel.Token).ConfigureAwait(false);
                if (message is null)
                    break;
                if (message.IsReply)
                {
                    if (_pending.TryRemove(message.ReplyTo, out var waiting))
                        waiting.TrySetResult(message);
                    continue;
                }

                _ = Task.Run(() => DispatchAsync(message));
            }
        }
        catch (OperationCanceledException)
        {
            // Closing.
        }
        catch (Exception ex)
        {
            if (IsOpen)
                Log.Info("The pipe to " + Name + " closed. " + ex.Message);
        }
        finally
        {
            Close();
        }
    }

    private async Task DispatchAsync(IpcMessage message)
    {
        IpcMessage? reply;
        try
        {
            reply = await _handler(message).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Log.Error("Handling " + IpcCodec.Describe(message) + " from " + Name + " failed. " + ex.Message);
            reply = new IpcMessage { Type = message.Type, Error = ex.Message };
        }

        if (reply is null)
            return;
        reply.ReplyTo = message.Id;
        reply.Id = 0;
        try
        {
            await SendAsync(reply).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Log.Info("Could not answer " + message.Type + " from " + Name + ". " + ex.Message);
        }
    }

    public void Close()
    {
        if (Interlocked.Exchange(ref _closed, 1) == 1)
            return;
        try { _cancel.Cancel(); } catch { }
        foreach (var pending in _pending.Values)
            pending.TrySetCanceled();
        try { _stream.Dispose(); } catch { }
        try { Closed?.Invoke(this); } catch (Exception ex) { Log.Error(ex); }
    }

    public void Dispose() => Close();
}
