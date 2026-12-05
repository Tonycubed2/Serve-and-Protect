namespace ServeAndProtect.Core;

public static class ShadowPath
{
    public static string? Map(string? shadowDevice, string? fullPath)
    {
        if (string.IsNullOrWhiteSpace(shadowDevice) || string.IsNullOrWhiteSpace(fullPath))
            return null;

        var normalized = fullPath.Replace('/', '\\');
        if (normalized.Length < 3 || normalized[1] != ':' || normalized[2] != '\\')
            return null;

        return shadowDevice.TrimEnd('\\') + "\\" + normalized[3..];
    }
}
