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
        var stdoutTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var stderrTask = process.StandardError.ReadToEndAsync(cancellationToken);
        await process.WaitForExitAsync(cancellationToken);
        return new CommandResult(process.ExitCode, await stdoutTask, await stderrTask);
    }

    public static Task<CommandResult> PowerShellAsync(string command, CancellationToken cancellationToken = default) =>
        RunAsync("powershell.exe", new[] { "-NoProfile", "-NonInteractive", "-Command", command }, cancellationToken);

    public static CommandResult Run(string file, IReadOnlyList<string> args) =>
        RunAsync(file, args).GetAwaiter().GetResult();

    public static CommandResult PowerShell(string command) =>
        PowerShellAsync(command).GetAwaiter().GetResult();
}
