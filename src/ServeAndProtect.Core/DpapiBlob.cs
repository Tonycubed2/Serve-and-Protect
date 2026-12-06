namespace ServeAndProtect.Core;

/// <summary>
/// Reads the header of a Windows DPAPI blob. Unprotecting a blob does not tell its scope: a blob made for
/// the signed-in user still unprotects in that user's process when LocalMachine scope is asked for, but
/// the service (LocalSystem) cannot read it. The scope is in the blob's flags field instead.
/// </summary>
public static class DpapiBlob
{
    /// <summary>CRYPTPROTECT_LOCAL_MACHINE.</summary>
    public const uint LocalMachineFlag = 0x4;

    // dwVersion (4) + guidProvider (16) + dwMasterKeyVersion (4) + guidMasterKey (16).
    private const int FlagsOffset = 40;

    /// <summary>True when the blob was protected for the whole computer, so the service can read it.</summary>
    public static bool IsMachineScope(byte[]? blob)
    {
        if (blob is null || blob.Length < FlagsOffset + 4)
            return false;
        var flags = BitConverter.ToUInt32(blob, FlagsOffset);
        return (flags & LocalMachineFlag) != 0;
    }

    /// <summary>True when the bytes look like a DPAPI blob at all (version 1 and the DPAPI provider GUID).</summary>
    public static bool LooksLikeBlob(byte[]? blob)
    {
        if (blob is null || blob.Length < FlagsOffset + 4)
            return false;
        if (BitConverter.ToUInt32(blob, 0) != 1)
            return false;
        var provider = new Guid(blob.AsSpan(4, 16));
        return provider == ProviderGuid;
    }

    /// <summary>The DPAPI provider GUID {df9d8cd0-1501-11d1-8c7a-00c04fc297eb}.</summary>
    public static readonly Guid ProviderGuid = new("df9d8cd0-1501-11d1-8c7a-00c04fc297eb");
}
