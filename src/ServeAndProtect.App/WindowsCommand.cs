namespace ServeAndProtect;

internal readonly record struct CommandResult(int Code, string StdOut, string StdErr);

internal static class WindowsCommand
{
    public static async Task<CommandResult> RunAsync(string file, IReadOnlyList<string> args, CancellationToken cancellationToken = default)
    {
        var start = new ProcessStartInfo(file)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (var arg in args)
            start.ArgumentList.Add(arg);

        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start " + file);
        try
        {
            var stdoutTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
            var stderrTask = process.StandardError.ReadToEndAsync(cancellationToken);
            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            return new CommandResult(process.ExitCode, await stdoutTask.ConfigureAwait(false), await stderrTask.ConfigureAwait(false));
        }
        finally
        {
            if (!process.HasExited)
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch
                {
                    // Best effort if the process was already leaving.
                }
            }
        }
    }

    public static async Task<CommandResult> RunAsync(string file, IReadOnlyList<string> args, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        linked.CancelAfter(timeout);
        try
        {
            return await RunAsync(file, args, linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException(file + " did not finish within " + (int)timeout.TotalSeconds + " seconds.");
        }
    }

    public static Task<CommandResult> PowerShellAsync(string command, CancellationToken cancellationToken = default) =>
        RunAsync("powershell.exe", new[] { "-NoProfile", "-NonInteractive", "-Command", command }, cancellationToken);

    public static Task<CommandResult> PowerShellAsync(string command, TimeSpan timeout, CancellationToken cancellationToken = default) =>
        RunAsync("powershell.exe", new[] { "-NoProfile", "-NonInteractive", "-Command", command }, timeout, cancellationToken);

    public static CommandResult Run(string file, IReadOnlyList<string> args) =>
        RunAsync(file, args, TimeSpan.FromSeconds(60), CancellationToken.None).ConfigureAwait(false).GetAwaiter().GetResult();

    public static CommandResult PowerShell(string command) =>
        PowerShellAsync(command).ConfigureAwait(false).GetAwaiter().GetResult();

    public static CommandResult PowerShell(string command, TimeSpan timeout) =>
        PowerShellAsync(command, timeout).ConfigureAwait(false).GetAwaiter().GetResult();
}
