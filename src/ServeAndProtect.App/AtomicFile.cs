namespace ServeAndProtect;

/// <summary>
/// Saves a file through a temp file. Replacing the target fails with "Access is denied" while another
/// process (a tray window, a scanner, a backup tool) has it open, so a remembered answer was lost. Retry a
/// few times, then copy over the target instead of renaming.
/// </summary>
internal static class AtomicFile
{
    public static void WriteAllText(string path, string text)
    {
        var temp = path + ".tmp";
        File.WriteAllText(temp, text);
        Exception? last = null;
        for (var attempt = 0; attempt < 5; attempt++)
        {
            try
            {
                File.Move(temp, path, overwrite: true);
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                last = ex;
                Thread.Sleep(100 * (attempt + 1));
            }
        }

        try
        {
            File.Copy(temp, path, overwrite: true);
            File.Delete(temp);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new IOException("Could not save " + Path.GetFileName(path) + ". " + (last?.Message ?? ex.Message), ex);
        }
    }
}
