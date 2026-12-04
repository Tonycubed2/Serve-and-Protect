using System.Collections.Concurrent;
using ServeAndProtect.Core;

namespace ServeAndProtect;

internal static class Log
{
    private static readonly object Gate = new();
    public static ConcurrentQueue<string> Lines { get; } = new();

    public static void Info(string message) => Write("info", message);

    public static void Error(string message) => Write("error", message);

    public static void Error(Exception exception) => Write("error", exception.ToString());

    private static void Write(string level, string message)
    {
        var line = DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss") + " " + level + " " + SecretRedactor.Redact(message);
        Lines.Enqueue(line);
        while (Lines.Count > 400 && Lines.TryDequeue(out _))
        {
        }

        try
        {
            AppPaths.Ensure();
            lock (Gate)
            {
                var info = new FileInfo(AppPaths.LogFile);
                if (info.Exists && info.Length > 2_000_000)
                {
                    var previous = AppPaths.LogFile + ".1";
                    File.Copy(AppPaths.LogFile, previous, true);
                    File.WriteAllText(AppPaths.LogFile, "");
                }

                File.AppendAllText(AppPaths.LogFile, line + Environment.NewLine);
            }
        }
        catch
        {
            // Logging must not take down the guard.
        }
    }
}
