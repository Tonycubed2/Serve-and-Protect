namespace ServeAndProtect.Core;

/// <summary>A program the user trusted ("Allow and remember"). Saved in config.json, which the service owns.</summary>
public sealed class TrustedProgramRecord
{
    public string Sha256 { get; set; } = "";
    public string Path { get; set; } = "";
    public string? Publisher { get; set; }
    public string DisplayName { get; set; } = "";
    public DateTimeOffset TrustedAt { get; set; }

    /// <summary>
    /// The program's install folder ("C:\Program Files\Vendor"), so the trust covers the whole program and
    /// survives its updates. Null for files outside Program Files. See <see cref="ProgramTrust"/>.
    /// </summary>
    public string? Folder { get; set; }
}

/// <summary>Lookups on the trusted-program list.</summary>
public static class TrustList
{
    /// <summary>Trusted by hash, or covered by a trusted program's folder and publisher.</summary>
    public static bool IsTrusted(IEnumerable<TrustedProgramRecord> trusted, string? sha256, string? path, string? publisher)
    {
        foreach (var item in trusted)
        {
            if (!string.IsNullOrWhiteSpace(sha256) && item.Sha256.Equals(sha256.Trim(), StringComparison.OrdinalIgnoreCase))
                return true;
            if (ProgramTrust.Covers(item.Folder, item.Publisher, path, publisher))
                return true;
        }

        return false;
    }

    /// <summary>Gives each trust under Program Files its program folder. Returns true when something changed.</summary>
    public static bool FillProgramFolders(IEnumerable<TrustedProgramRecord> trusted, string? programFiles, string? programFilesX86)
    {
        var changed = false;
        foreach (var item in trusted)
        {
            if (!string.IsNullOrWhiteSpace(item.Folder))
                continue;
            var folder = ProgramTrust.ProgramFolder(item.Path, programFiles, programFilesX86);
            if (folder is null)
                continue;
            var original = item.Path.Trim().Trim('"');
            item.Folder = original.Length >= folder.Length ? original[..folder.Length] : folder;
            changed = true;
        }

        return changed;
    }

    /// <summary>Adds or refreshes a trust (one record per hash) and fills its program folder.</summary>
    public static void Add(List<TrustedProgramRecord> trusted, TrustedProgramRecord record, string? programFiles = null, string? programFilesX86 = null)
    {
        trusted.RemoveAll(item => item.Sha256.Equals(record.Sha256, StringComparison.OrdinalIgnoreCase));
        trusted.Add(record);
        FillProgramFolders(new[] { record }, programFiles, programFilesX86);
    }
}
