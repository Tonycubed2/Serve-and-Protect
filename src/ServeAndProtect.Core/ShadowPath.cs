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

    public static string CreateScript(char drive)
    {
        if (!char.IsLetter(drive))
            throw new ArgumentException("Drive letter is required.", nameof(drive));

        var root = char.ToUpperInvariant(drive) + @":\";
        return "$r = (Get-WmiObject -List Win32_ShadowCopy).Create(" + PowerShellLiteral.SingleQuote(root) + ", 'ClientAccessible'); if ($r.ReturnValue -ne 0) { Write-Output ('ERR ' + $r.ReturnValue); exit 1 }; $id = $r.ShadowID; $dev = (Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq $id }).DeviceObject; Write-Output $id; Write-Output $dev";
    }
}
