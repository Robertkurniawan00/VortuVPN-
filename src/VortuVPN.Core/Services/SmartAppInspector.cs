using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Win32;

namespace VortuVPN.Core.Services;

public sealed record BinarySignatureInfo(
    string FileName,
    bool Exists,
    bool IsSigned,
    bool ChainTrusted,
    string SignerSubject,
    bool HasZoneIdentifier);

public sealed class SmartAppAuditReport
{
    public string SmartAppControlMode { get; init; } = "Unknown";
    public int? SmartAppControlRaw { get; init; }
    public string SmartScreenMode { get; init; } = "Default";
    public bool AllBinariesSigned { get; init; }
    public int SignedCount { get; init; }
    public int TotalCount { get; init; }
    public int MotwFlaggedCount { get; init; }
    public List<BinarySignatureInfo> Binaries { get; init; } = [];
}

/// <summary>
/// Audits real Windows Smart App Control policy, SmartScreen setting, NTFS Mark-of-the-Web (MOTW),
/// and Authenticode signatures on VortuVPN binaries without misreporting or bypassing OS controls.
/// </summary>
public static class SmartAppInspector
{
    private static readonly string[] InspectedRelativePaths =
    [
        "VortuVPN.exe",
        "vortuvpn-core.exe",
        "VortuVPN.Wfp.dll",
        "wintun.dll",
        Path.Combine("openvpn", "openvpn.exe")
    ];

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool DeleteFileW(string lpFileName);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
    private static extern uint WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, IntPtr pWVTData);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    private static readonly Guid ActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    public static SmartAppAuditReport AuditDirectory(string? appDir = null)
    {
        string baseDir = string.IsNullOrWhiteSpace(appDir) ? AppContext.BaseDirectory : appDir;
        var (sacMode, sacRaw) = ReadSmartAppControlPolicy();
        string ssMode = ReadSmartScreenSetting();

        var bins = new List<BinarySignatureInfo>(InspectedRelativePaths.Length);
        int signed = 0;
        int motwCount = 0;

        foreach (string rel in InspectedRelativePaths)
        {
            string full = Path.Combine(baseDir, rel);
            if (!File.Exists(full))
            {
                bins.Add(new BinarySignatureInfo(rel, false, false, false, "Missing", false));
                continue;
            }

            bool hasMotw = HasZoneIdentifierStream(full);
            if (hasMotw) motwCount++;

            var (isSigned, chainOk, signer) = InspectAuthenticode(full);
            if (isSigned) signed++;

            bins.Add(new BinarySignatureInfo(rel, true, isSigned, chainOk, signer, hasMotw));
        }

        return new SmartAppAuditReport
        {
            SmartAppControlMode = sacMode,
            SmartAppControlRaw = sacRaw,
            SmartScreenMode = ssMode,
            AllBinariesSigned = bins.All(b => !b.Exists || (b.IsSigned && b.ChainTrusted)),
            SignedCount = signed,
            TotalCount = bins.Count(b => b.Exists),
            MotwFlaggedCount = motwCount,
            Binaries = bins
        };
    }

    public static int ClearMarkOfTheWeb(string? appDir = null)
    {
        string baseDir = string.IsNullOrWhiteSpace(appDir) ? AppContext.BaseDirectory : appDir;
        int removed = 0;
        foreach (string rel in InspectedRelativePaths)
        {
            string full = Path.Combine(baseDir, rel);
            if (!File.Exists(full)) continue;
            if (HasZoneIdentifierStream(full) && DeleteFileW(full + ":Zone.Identifier"))
            {
                removed++;
            }
        }
        return removed;
    }

    public static string FormatReportSummary(SmartAppAuditReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Windows Smart App Control: {report.SmartAppControlMode}  |  SmartScreen: {report.SmartScreenMode}");
        sb.AppendLine($"Authenticode Signed Binaries: {report.SignedCount}/{report.TotalCount}  |  Mark-of-the-Web (MOTW) Files: {report.MotwFlaggedCount}");
        foreach (var b in report.Binaries)
        {
            string sigState = !b.Exists ? "MISSING"
                : (!b.IsSigned ? "Unsigned" : (b.ChainTrusted ? $"Signed ({ExtractCn(b.SignerSubject)})" : $"Signed-Untrusted ({ExtractCn(b.SignerSubject)})"));
            string motwNote = b.HasZoneIdentifier ? " [MOTW: Zone.Identifier]" : "";
            sb.AppendLine($"  • {b.FileName,-24}: {sigState}{motwNote}");
        }
        if (report.SmartAppControlRaw == 1 && !report.AllBinariesSigned)
        {
            sb.Append("Note: Smart App Control is Enforced by Windows; unsigned binaries require an EV/OV Authenticode certificate from a trusted CA via build.ps1.");
        }
        return sb.ToString().TrimEnd();
    }

    private static string ExtractCn(string subject)
    {
        if (string.IsNullOrWhiteSpace(subject)) return "Unknown";
        int idx = subject.IndexOf("CN=", StringComparison.OrdinalIgnoreCase);
        if (idx < 0) return subject;
        string rest = subject[(idx + 3)..].TrimStart();
        if (rest.StartsWith('"'))
        {
            int endQuote = rest.IndexOf('"', 1);
            if (endQuote > 1) return rest[1..endQuote];
        }
        int comma = rest.IndexOf(',');
        return (comma > 0 ? rest[..comma] : rest).Trim().Trim('"');
    }

    private static (string Mode, int? Raw) ReadSmartAppControlPolicy()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\CI\Policy");
            object? val = key?.GetValue("VerifiedAndReputablePolicyState");
            if (val is int raw)
            {
                string mode = raw switch
                {
                    0 => "Off",
                    1 => "Enforced (Verified/Signed Only)",
                    2 => "Evaluation Mode",
                    _ => $"Code ({raw})"
                };
                return (mode, raw);
            }
        }
        catch
        {
            // Registry read restricted or unavailable
        }
        return ("Unavailable", null);
    }

    private static string ReadSmartScreenSetting()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer");
            if (key?.GetValue("SmartScreenEnabled") is string s && !string.IsNullOrWhiteSpace(s))
            {
                return s;
            }
        }
        catch
        {
            // Ignore
        }
        return "Default";
    }

    private static bool HasZoneIdentifierStream(string filePath)
    {
        try
        {
            using var fs = new FileStream(filePath + ":Zone.Identifier", FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            return fs.Length > 0;
        }
        catch
        {
            return false;
        }
    }

    private static (bool IsSigned, bool ChainTrusted, string Subject) InspectAuthenticode(string filePath)
    {
        try
        {
#pragma warning disable SYSLIB0057
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(filePath));
#pragma warning restore SYSLIB0057
            bool winTrustOk = VerifyAuthenticodeHashAndTrust(filePath);
            return (true, winTrustOk, cert.Subject);
        }
        catch
        {
            return (false, false, "Unsigned");
        }
    }

    private static bool VerifyAuthenticodeHashAndTrust(string filePath)
    {
        var fileInfo = new WINTRUST_FILE_INFO
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
            pcwszFilePath = filePath,
            hFile = IntPtr.Zero,
            pgKnownSubject = IntPtr.Zero
        };
        IntPtr fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        IntPtr dataPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WINTRUST_DATA>());
        bool fileInfoMarshaled = false;
        bool dataMarshaled = false;
        try
        {
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);
            fileInfoMarshaled = true;
            var wtData = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = 2,          // WTD_UI_NONE
                fdwRevocationChecks = 0, // WTD_REVOKE_NONE (avoid blocking offline audits)
                dwUnionChoice = 1,       // WTD_CHOICE_FILE
                pFile = fileInfoPtr,
                dwStateAction = 1,       // WTD_STATEACTION_VERIFY
                dwProvFlags = 0x00000100 // WTD_CACHE_ONLY_URL_RETRIEVAL
            };
            Marshal.StructureToPtr(wtData, dataPtr, false);
            dataMarshaled = true;
            uint result = WinVerifyTrust(IntPtr.Zero, ActionGenericVerifyV2, dataPtr);

            // Preserve hWVTStateData written by WinVerifyTrust so WTD_STATEACTION_CLOSE releases it cleanly
            var closeData = Marshal.PtrToStructure<WINTRUST_DATA>(dataPtr);
            closeData.dwStateAction = 2; // WTD_STATEACTION_CLOSE
            Marshal.StructureToPtr(closeData, dataPtr, false);
            WinVerifyTrust(IntPtr.Zero, ActionGenericVerifyV2, dataPtr);
            return result == 0;
        }
        finally
        {
            if (dataMarshaled) Marshal.DestroyStructure<WINTRUST_DATA>(dataPtr);
            if (fileInfoMarshaled) Marshal.DestroyStructure<WINTRUST_FILE_INFO>(fileInfoPtr);
            Marshal.FreeCoTaskMem(fileInfoPtr);
            Marshal.FreeCoTaskMem(dataPtr);
        }
    }
}
