using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using VortuVPN.Core.Models;

namespace VortuVPN.Core.Services;

/// <summary>
/// Stores VPN profiles and private keys encrypted at rest via Windows DPAPI (crypt32.dll CryptProtectData).
/// </summary>
public sealed class ProfileStore
{
    private static readonly byte[] Entropy = "VortuVPN-DPAPI-v1"u8.ToArray();
    private readonly string _storePath;

    [StructLayout(LayoutKind.Sequential)]
    private struct DATA_BLOB
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptProtectData(
        ref DATA_BLOB pDataIn,
        string? szDataDescr,
        ref DATA_BLOB pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        int dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptUnprotectData(
        ref DATA_BLOB pDataIn,
        IntPtr ppszDataDescr,
        ref DATA_BLOB pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        int dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);

    public ProfileStore(string? customDirectory = null)
    {
        string dir = customDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "VortuVPN");
        Directory.CreateDirectory(dir);
        _storePath = Path.Combine(dir, "profiles.dat");
    }

    public List<VpnProfile> LoadAll()
    {
        if (!File.Exists(_storePath)) return [];

        try
        {
            byte[] encrypted = File.ReadAllBytes(_storePath);
            byte[] plain = Unprotect(encrypted);
            string json = Encoding.UTF8.GetString(plain);
            return JsonSerializer.Deserialize<List<VpnProfile>>(json) ?? [];
        }
        catch
        {
            try
            {
                string backupPath = _storePath + ".corrupt-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss") + ".bak";
                File.Copy(_storePath, backupPath, overwrite: true);
            }
            catch
            {
                // Best-effort preservation
            }
            return [];
        }
    }

    public void SaveAll(IEnumerable<VpnProfile> profiles)
    {
        string json = JsonSerializer.Serialize(profiles, new JsonSerializerOptions { WriteIndented = true });
        byte[] plain = Encoding.UTF8.GetBytes(json);
        byte[] encrypted = Protect(plain);
        string tmpPath = _storePath + ".tmp";
        File.WriteAllBytes(tmpPath, encrypted);
        File.Move(tmpPath, _storePath, overwrite: true);
    }

    private static byte[] Protect(byte[] data)
    {
        var inBlob = AllocBlob(data);
        var entBlob = AllocBlob(Entropy);
        try
        {
            if (!CryptProtectData(ref inBlob, "VortuVPN Profile Store", ref entBlob, IntPtr.Zero, IntPtr.Zero, 0, out var outBlob))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                byte[] res = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, res, 0, outBlob.cbData);
                return res;
            }
            finally
            {
                if (outBlob.pbData != IntPtr.Zero) LocalFree(outBlob.pbData);
            }
        }
        finally
        {
            FreeBlob(inBlob);
            FreeBlob(entBlob);
        }
    }

    private static byte[] Unprotect(byte[] data)
    {
        var inBlob = AllocBlob(data);
        var entBlob = AllocBlob(Entropy);
        try
        {
            if (!CryptUnprotectData(ref inBlob, IntPtr.Zero, ref entBlob, IntPtr.Zero, IntPtr.Zero, 0, out var outBlob))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                byte[] res = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, res, 0, outBlob.cbData);
                return res;
            }
            finally
            {
                if (outBlob.pbData != IntPtr.Zero) LocalFree(outBlob.pbData);
            }
        }
        finally
        {
            FreeBlob(inBlob);
            FreeBlob(entBlob);
        }
    }

    private static DATA_BLOB AllocBlob(byte[] bytes)
    {
        IntPtr ptr = Marshal.AllocHGlobal(bytes.Length);
        Marshal.Copy(bytes, 0, ptr, bytes.Length);
        return new DATA_BLOB { cbData = bytes.Length, pbData = ptr };
    }

    private static void FreeBlob(DATA_BLOB blob)
    {
        if (blob.pbData != IntPtr.Zero) Marshal.FreeHGlobal(blob.pbData);
    }
}
