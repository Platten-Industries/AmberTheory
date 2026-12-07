using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace AmberTheory.Infrastructure.Data.Audit;

/// <summary>
/// H2 &amp; H1.7: Default host-sealed HMAC-SHA256 ledger key and per-database keyed-since marker.
///
/// When an operator does not supply an explicit <c>--ledger-key</c> or
/// <c>AMBERTHEORY_LEDGER_KEY_FILE</c>, every AmberTheory host seals a 32-byte cryptographic random
/// HMAC key under Windows DPAPI (<c>CryptProtectData</c> current-user scope with fixed application
/// entropy) inside <c>Vault\ledger.key.dpapi</c> with inheritance-severed owner-only NTFS permissions.
/// Alongside it, a keyed-since marker under <c>Vault\</c> records once a ledger database has entered
/// keyed mode, so swapping a keyed database file for a forged unkeyed one is refused rather than
/// silently re-keyed.
/// </summary>
public static class HostLedgerKeyStore
{
    public const string DefaultKeyFileName = "ledger.key.dpapi";
    private const int KeyBytes = 32;
    private const uint CryptProtectUiForbidden = 0x1;

    private static readonly byte[] Entropy =
        Encoding.UTF8.GetBytes("AmberTheory.HostLedgerKey.DPAPI.v1");

    private static readonly byte[] FingerprintDomain =
        Encoding.UTF8.GetBytes("ambertheory-ledger-key-fingerprint/1\0");

    public static string DefaultKeyPath(string dataRoot)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataRoot);
        return Path.Combine(dataRoot, "Vault", DefaultKeyFileName);
    }

    public static string MarkerPathFor(string dataRoot, string databasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataRoot);
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        string normalized = Path.GetFullPath(databasePath).ToUpperInvariant();
        string pathHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalized))).ToLowerInvariant()[..16];
        return Path.Combine(dataRoot, "Vault", $"ledger-keyed-{pathHash}.json");
    }

    public static string KeyFingerprint(ReadOnlySpan<byte> key)
    {
        byte[] buffer = new byte[FingerprintDomain.Length + key.Length];
        FingerprintDomain.CopyTo(buffer, 0);
        key.CopyTo(buffer.AsSpan(FingerprintDomain.Length));
        try
        {
            return "sha256:" + Convert.ToHexString(SHA256.HashData(buffer)).ToLowerInvariant();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    /// <summary>
    /// Reads the default DPAPI-sealed ledger key if it already exists; creates nothing when absent.
    /// Used by <c>doctor</c>, which inspects the host without mutating it.
    /// </summary>
    public static byte[]? TryReadDefaultKey(string dataRoot)
    {
        string path = DefaultKeyPath(dataRoot);
        if (!File.Exists(path))
        {
            return null;
        }

        return UnsealKey(path);
    }

    /// <summary>
    /// Loads the default DPAPI-sealed 32-byte ledger key from <c>Vault\ledger.key.dpapi</c>, or
    /// generates and seals one atomically on first host start.
    /// </summary>
    public static byte[] EnsureDefaultKey(string dataRoot)
    {
        string path = DefaultKeyPath(dataRoot);
        if (File.Exists(path))
        {
            return UnsealKey(path);
        }

        string vaultDir = Path.GetDirectoryName(path)!;
        Directory.CreateDirectory(vaultDir);

        byte[] rawKey = RandomNumberGenerator.GetBytes(KeyBytes);
        byte[] encrypted = SealBytes(rawKey);

        string tempPath = Path.Combine(vaultDir, $"{DefaultKeyFileName}.tmp-{Guid.NewGuid():N}");
        try
        {
            WriteProtectedFile(tempPath, encrypted);

            try
            {
                File.Move(tempPath, path, overwrite: false);
                return rawKey;
            }
            catch (IOException) when (File.Exists(path))
            {
                CryptographicOperations.ZeroMemory(rawKey);
                return UnsealKey(path);
            }
        }
        finally
        {
            try
            {
                if (File.Exists(tempPath)) File.Delete(tempPath);
            }
            catch (IOException)
            {
            }
        }
    }

    private static void WriteProtectedFile(string tempPath, byte[] encrypted)
    {
        if (OperatingSystem.IsWindows())
        {
            var self = WindowsIdentity.GetCurrent().User;
            if (self is not null)
            {
                var security = new FileSecurity();
                security.SetOwner(self);
                security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                security.AddAccessRule(new FileSystemAccessRule(self, FileSystemRights.FullControl, AccessControlType.Allow));
                using var stream = new FileInfo(tempPath).Create(
                    FileMode.CreateNew,
                    FileSystemRights.WriteData,
                    FileShare.None,
                    bufferSize: 4096,
                    FileOptions.WriteThrough,
                    security);
                stream.Write(encrypted, 0, encrypted.Length);
                stream.Flush(flushToDisk: true);
                return;
            }
        }

        File.WriteAllBytes(tempPath, encrypted);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(tempPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    private static byte[] UnsealKey(string path)
    {
        try
        {
            byte[] encrypted = File.ReadAllBytes(path);
            byte[] raw = UnsealBytes(encrypted);
            if (raw.Length < LedgerKeyFile.MinimumBytes || raw.Length > LedgerKeyFile.MaximumBytes)
            {
                CryptographicOperations.ZeroMemory(raw);
                throw new InvalidOperationException(
                    $"Default DPAPI ledger key at '{path}' unsealed to {raw.Length} bytes (expected {KeyBytes}).");
            }

            return raw;
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException or Win32Exception)
        {
            throw new InvalidOperationException(
                $"Default DPAPI ledger key at '{path}' could not be unsealed under the current Windows account: {ex.Message}",
                ex);
        }
    }

    private static unsafe byte[] SealBytes(byte[] plaintext)
    {
        if (!OperatingSystem.IsWindows())
        {
            return (byte[])plaintext.Clone();
        }

        fixed (byte* pPlain = plaintext)
        fixed (byte* pEntropy = Entropy)
        {
            var inBlob = new DataBlob { cbData = plaintext.Length, pbData = (IntPtr)pPlain };
            var entropyBlob = new DataBlob { cbData = Entropy.Length, pbData = (IntPtr)pEntropy };
            if (!CryptProtectData(ref inBlob, "AmberTheoryLedgerKey", ref entropyBlob, IntPtr.Zero, IntPtr.Zero, CryptProtectUiForbidden, out DataBlob outBlob))
            {
                throw new CryptographicException("CryptProtectData failed.", new Win32Exception(Marshal.GetLastWin32Error()));
            }

            try
            {
                byte[] result = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, result, 0, outBlob.cbData);
                return result;
            }
            finally
            {
                if (outBlob.pbData != IntPtr.Zero)
                {
                    LocalFree(outBlob.pbData);
                }
            }
        }
    }

    private static unsafe byte[] UnsealBytes(byte[] ciphertext)
    {
        if (!OperatingSystem.IsWindows())
        {
            return (byte[])ciphertext.Clone();
        }

        if (ciphertext.Length == 0)
        {
            throw new CryptographicException("DPAPI ciphertext is empty.");
        }

        fixed (byte* pCipher = ciphertext)
        fixed (byte* pEntropy = Entropy)
        {
            var inBlob = new DataBlob { cbData = ciphertext.Length, pbData = (IntPtr)pCipher };
            var entropyBlob = new DataBlob { cbData = Entropy.Length, pbData = (IntPtr)pEntropy };
            if (!CryptUnprotectData(ref inBlob, IntPtr.Zero, ref entropyBlob, IntPtr.Zero, IntPtr.Zero, CryptProtectUiForbidden, out DataBlob outBlob))
            {
                throw new CryptographicException("CryptUnprotectData failed.", new Win32Exception(Marshal.GetLastWin32Error()));
            }

            try
            {
                byte[] result = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, result, 0, outBlob.cbData);
                return result;
            }
            finally
            {
                if (outBlob.pbData != IntPtr.Zero)
                {
                    CryptographicOperations.ZeroMemory(new Span<byte>((void*)outBlob.pbData, outBlob.cbData));
                    LocalFree(outBlob.pbData);
                }
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(
        ref DataBlob pDataIn,
        string? szDataDescr,
        ref DataBlob pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DataBlob pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(
        ref DataBlob pDataIn,
        IntPtr ppszDataDescr,
        ref DataBlob pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DataBlob pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);
}
