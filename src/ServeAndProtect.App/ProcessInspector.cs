using ServeAndProtect.Core;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace ServeAndProtect;

internal sealed class TrackedProcess
{
    public int Pid { get; init; }
    public int ParentPid { get; init; }
    public string Path { get; set; } = "";
    public string Name { get; init; } = "";
    public string? CommandLine { get; set; }
    public bool CommandLineRead { get; set; }
    public string? Publisher { get; set; }
    public bool SignatureValid { get; set; }
    public bool SignatureRead { get; set; }
    public string? Sha256 { get; set; }
    public string? MotwUrl { get; set; }
    public bool IdentityRead { get; set; }
    public DateTimeOffset FirstSeen { get; init; } = DateTimeOffset.Now;
}

internal static class ProcessInspector
{
    private static readonly Guid VerifyAction = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    private static readonly object TrustLock = new();

    public static List<TrackedProcess> Snapshot()
    {
        var list = new List<TrackedProcess>();
        var snap = NativeMethods.CreateToolhelp32Snapshot(0x00000002, 0);
        if (snap == IntPtr.Zero || snap == new IntPtr(-1))
            return list;

        try
        {
            var entry = new NativeMethods.ProcessEntry32 { Size = (uint)Marshal.SizeOf<NativeMethods.ProcessEntry32>() };
            if (!NativeMethods.Process32FirstW(snap, ref entry))
                return list;

            do
            {
                var pid = (int)entry.ProcessId;
                list.Add(new TrackedProcess
                {
                    Pid = pid,
                    ParentPid = (int)entry.ParentProcessId,
                    Name = entry.ExeFile ?? "",
                    Path = QueryPath(pid),
                });
                entry.Size = (uint)Marshal.SizeOf<NativeMethods.ProcessEntry32>();
            }
            while (NativeMethods.Process32NextW(snap, ref entry));
        }
        finally
        {
            NativeMethods.CloseHandle(snap);
        }

        return list;
    }

    public static string QueryPath(int pid)
    {
        var handle = NativeMethods.OpenProcess(NativeMethods.ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero)
            return "";

        try
        {
            var buffer = new StringBuilder(1024);
            var size = buffer.Capacity;
            return NativeMethods.QueryFullProcessImageName(handle, 0, buffer, ref size) ? buffer.ToString() : "";
        }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }
    }

    public static string? QueryCommandLine(int pid)
    {
        var handle = NativeMethods.OpenProcess(NativeMethods.ProcessQueryLimitedInformation | NativeMethods.ProcessVmRead, false, pid);
        if (handle == IntPtr.Zero)
            return null;

        try
        {
            var needed = 0;
            NativeMethods.NtQueryInformationProcess(handle, NativeMethods.ProcessCommandLineInformation, IntPtr.Zero, 0, ref needed);
            if (needed <= 0)
                needed = 8192;

            var buffer = Marshal.AllocHGlobal(needed);
            try
            {
                var status = NativeMethods.NtQueryInformationProcess(handle, NativeMethods.ProcessCommandLineInformation, buffer, needed, ref needed);
                if (status != 0)
                    return null;

                var text = Marshal.PtrToStructure<NativeMethods.UnicodeString>(buffer);
                if (text.Buffer == IntPtr.Zero || text.Length == 0)
                    return null;

                return Marshal.PtrToStringUni(text.Buffer, text.Length / 2);
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        catch
        {
            return null;
        }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }
    }

    public static bool Suspend(int pid)
    {
        var handle = NativeMethods.OpenProcess(NativeMethods.ProcessSuspendResume, false, pid);
        if (handle == IntPtr.Zero)
            return false;
        try
        {
            return NativeMethods.NtSuspendProcess(handle) == 0;
        }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }
    }

    public static bool Resume(int pid)
    {
        var handle = NativeMethods.OpenProcess(NativeMethods.ProcessSuspendResume, false, pid);
        if (handle == IntPtr.Zero)
            return false;
        try
        {
            return NativeMethods.NtResumeProcess(handle) == 0;
        }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }
    }

    public static void KillTree(int pid)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            process.Kill(entireProcessTree: true);
        }
        catch (Exception ex)
        {
            Log.Error("Could not stop process " + pid + ". " + ex.Message);
        }
    }

    public static void EnsureIdentity(TrackedProcess process)
    {
        if (process.IdentityRead || string.IsNullOrWhiteSpace(process.Path))
            return;

        process.IdentityRead = true;
        process.Sha256 = HashFile(process.Path);
        process.MotwUrl = ReadMotw(process.Path);
        var signature = ReadSignature(process.Path);
        process.SignatureValid = signature.Valid;
        process.Publisher = signature.Publisher;
    }

    public static void EnsureCommandLine(TrackedProcess process)
    {
        if (process.CommandLineRead)
            return;
        process.CommandLineRead = true;
        process.CommandLine = QueryCommandLine(process.Pid);
    }

    public static string? HashFile(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            return Convert.ToHexString(SHA256.HashData(stream));
        }
        catch
        {
            return null;
        }
    }

    public static string? ReadMotw(string path)
    {
        try
        {
            foreach (var line in File.ReadAllLines(path + ":Zone.Identifier"))
            {
                if (line.StartsWith("HostUrl=", StringComparison.OrdinalIgnoreCase))
                    return line["HostUrl=".Length..].Trim();
            }
        }
        catch
        {
            return null;
        }

        return null;
    }

    public static (bool Valid, string? Publisher) ReadSignature(string path)
    {
        if (!WinVerify(path))
            return CatalogSignature(path);

        try
        {
            using var certificate = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
            return (true, certificate.GetNameInfo(X509NameType.SimpleName, false));
        }
        catch
        {
            return (true, null);
        }
    }

    public static IReadOnlyList<int> ProcessesLocking(string path)
    {
        // RmStartSession writes a 32-character key plus terminator into this buffer.
        var key = new StringBuilder(RestartManagerInterop.SessionKeyChars);
        if (NativeMethods.RmStartSession(out var session, 0, key) != 0)
            return Array.Empty<int>();

        try
        {
            if (NativeMethods.RmRegisterResources(session, 1, new[] { path }, 0, IntPtr.Zero, 0, IntPtr.Zero) != 0)
                return Array.Empty<int>();

            uint reasons = 0;
            uint count = 0;
            var error = NativeMethods.RmGetList(session, out var needed, ref count, null, ref reasons);
            for (var attempt = 0; attempt < 3; attempt++)
            {
                if (error == 0 && needed == 0)
                    return Array.Empty<int>();
                if (error != 0 && error != RestartManagerInterop.ErrorMoreData)
                    return Array.Empty<int>();
                if (needed == 0 || needed > 4096)
                    return Array.Empty<int>();

                var info = new RestartManagerInterop.RmProcessInfo[needed];
                count = (uint)info.Length;
                error = NativeMethods.RmGetList(session, out needed, ref count, info, ref reasons);
                if (error == 0)
                {
                    return info
                        .Take((int)Math.Min(count, (uint)info.Length))
                        .Select(item => item.Process.ProcessId)
                        .Where(pid => pid > 0)
                        .Distinct()
                        .ToArray();
                }

                // ERROR_MORE_DATA: the list grew between calls. Nothing was written; try again with the new size.
            }

            return Array.Empty<int>();
        }
        finally
        {
            NativeMethods.RmEndSession(session);
        }
    }

    private static bool WinVerify(string path)
    {
        lock (TrustLock)
        {
            var pathPointer = Marshal.StringToHGlobalUni(path);
            var infoPointer = Marshal.AllocHGlobal(Marshal.SizeOf<NativeMethods.WinTrustFileInfo>());
            var data = new NativeMethods.WinTrustData();
            var opened = false;
            try
            {
                var info = new NativeMethods.WinTrustFileInfo
                {
                    StructSize = (uint)Marshal.SizeOf<NativeMethods.WinTrustFileInfo>(),
                    FilePath = pathPointer,
                };
                Marshal.StructureToPtr(info, infoPointer, false);
                data = new NativeMethods.WinTrustData
                {
                    StructSize = (uint)Marshal.SizeOf<NativeMethods.WinTrustData>(),
                    UiChoice = 2,
                    RevocationChecks = 0,
                    UnionChoice = 1,
                    FileInfo = infoPointer,
                    StateAction = 1,
                };
                var action = VerifyAction;
                var result = NativeMethods.WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                opened = true;
                return result == 0;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (opened)
                {
                    try
                    {
                        data.StateAction = 2;
                        var action = VerifyAction;
                        NativeMethods.WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                    }
                    catch
                    {
                        // Closing the WinVerifyTrust state must not hide the result.
                    }
                }

                Marshal.FreeHGlobal(infoPointer);
                Marshal.FreeHGlobal(pathPointer);
            }
        }
    }

    /// <summary>
    /// Windows' own programs (LogonUI, conhost, WmiPrvSE, schtasks...) carry no signature in the file; they are
    /// signed in a system catalog. Without this check they looked unsigned, so a sign-in looked like LogonUI
    /// writing everyone's startup entries.
    /// </summary>
    public static (bool Valid, string? Publisher) CatalogSignature(string path)
    {
        lock (TrustLock)
        {
            var catAdmin = IntPtr.Zero;
            var catInfo = IntPtr.Zero;
            try
            {
                if (!NativeMethods.CryptCATAdminAcquireContext2(out catAdmin, IntPtr.Zero, "SHA256", IntPtr.Zero, 0))
                    return (false, null);

                byte[] hash;
                using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    var handle = stream.SafeFileHandle.DangerousGetHandle();
                    uint size = 0;
                    NativeMethods.CryptCATAdminCalcHashFromFileHandle2(catAdmin, handle, ref size, null, 0);
                    if (size == 0 || size > 256)
                        return (false, null);
                    hash = new byte[size];
                    if (!NativeMethods.CryptCATAdminCalcHashFromFileHandle2(catAdmin, handle, ref size, hash, 0))
                        return (false, null);
                }

                catInfo = NativeMethods.CryptCATAdminEnumCatalogFromHash(catAdmin, hash, (uint)hash.Length, 0, IntPtr.Zero);
                if (catInfo == IntPtr.Zero)
                    return (false, null);

                var info = new NativeMethods.CatalogInfo { StructSize = (uint)Marshal.SizeOf<NativeMethods.CatalogInfo>(), CatalogFile = "" };
                if (!NativeMethods.CryptCATCatalogInfoFromContext(catInfo, ref info, 0) || string.IsNullOrEmpty(info.CatalogFile))
                    return (false, null);

                if (!WinVerifyCatalog(path, info.CatalogFile, Convert.ToHexString(hash), hash, catAdmin))
                    return (false, null);

                try
                {
                    using var certificate = new X509Certificate2(X509Certificate.CreateFromSignedFile(info.CatalogFile));
                    return (true, certificate.GetNameInfo(X509NameType.SimpleName, false));
                }
                catch
                {
                    return (true, null);
                }
            }
            catch
            {
                return (false, null);
            }
            finally
            {
                if (catInfo != IntPtr.Zero)
                    NativeMethods.CryptCATAdminReleaseCatalogContext(catAdmin, catInfo, 0);
                if (catAdmin != IntPtr.Zero)
                    NativeMethods.CryptCATAdminReleaseContext(catAdmin, 0);
            }
        }
    }

    private static bool WinVerifyCatalog(string path, string catalogFile, string memberTag, byte[] hash, IntPtr catAdmin)
    {
        var catalogPointer = Marshal.StringToHGlobalUni(catalogFile);
        var tagPointer = Marshal.StringToHGlobalUni(memberTag);
        var pathPointer = Marshal.StringToHGlobalUni(path);
        var hashPointer = Marshal.AllocHGlobal(hash.Length);
        var infoPointer = Marshal.AllocHGlobal(Marshal.SizeOf<NativeMethods.WinTrustCatalogInfo>());
        var data = new NativeMethods.WinTrustData();
        var opened = false;
        try
        {
            Marshal.Copy(hash, 0, hashPointer, hash.Length);
            var info = new NativeMethods.WinTrustCatalogInfo
            {
                StructSize = (uint)Marshal.SizeOf<NativeMethods.WinTrustCatalogInfo>(),
                CatalogFilePath = catalogPointer,
                MemberTag = tagPointer,
                MemberFilePath = pathPointer,
                CalculatedFileHash = hashPointer,
                CalculatedFileHashSize = (uint)hash.Length,
                CatAdmin = catAdmin,
            };
            Marshal.StructureToPtr(info, infoPointer, false);
            data = new NativeMethods.WinTrustData
            {
                StructSize = (uint)Marshal.SizeOf<NativeMethods.WinTrustData>(),
                UiChoice = 2,
                RevocationChecks = 0,
                UnionChoice = 2,
                FileInfo = infoPointer,
                StateAction = 1,
            };
            var action = VerifyAction;
            var result = NativeMethods.WinVerifyTrust(IntPtr.Zero, ref action, ref data);
            opened = true;
            return result == 0;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (opened)
            {
                try
                {
                    data.StateAction = 2;
                    var action = VerifyAction;
                    NativeMethods.WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                }
                catch
                {
                    // Closing the WinVerifyTrust state must not hide the result.
                }
            }

            Marshal.FreeHGlobal(infoPointer);
            Marshal.FreeHGlobal(hashPointer);
            Marshal.FreeHGlobal(pathPointer);
            Marshal.FreeHGlobal(tagPointer);
            Marshal.FreeHGlobal(catalogPointer);
        }
    }
}
