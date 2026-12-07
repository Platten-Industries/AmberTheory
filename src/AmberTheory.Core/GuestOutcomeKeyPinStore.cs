using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AmberTheory.Core;

/// <summary>
/// H1.9: Cryptographically verifies the Linux guest daemon's RSA PKCS#1 v1.5 signature over its
/// canonical lease outcome text and pins the guest's outcome public key fingerprint under the host's
/// data root (<c>Vault\guest-outcome-key.pin.json</c>).
/// </summary>
public static class GuestOutcomeKeyPinStore
{
    public const string FileName = "guest-outcome-key.pin.json";

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public sealed record PinRecord(
        string KeyId,
        string PublicKeyBase64,
        DateTimeOffset PinnedAtUtc,
        string Source);

    public static string KeyIdOf(ReadOnlySpan<byte> publicKeyDer) =>
        Convert.ToHexString(SHA256.HashData(publicKeyDer)).ToLowerInvariant();

    public static string PinPath(string dataRoot)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataRoot);
        return Path.Combine(dataRoot, "Vault", FileName);
    }

    public static bool VerifySignature(
        string canonicalOutcome,
        string signatureBase64,
        string publicKeyBase64,
        string? declaredKeyId,
        out string computedKeyId,
        out string? failureReason)
    {
        computedKeyId = string.Empty;
        failureReason = null;

        if (string.IsNullOrEmpty(canonicalOutcome) || string.IsNullOrEmpty(signatureBase64) || string.IsNullOrEmpty(publicKeyBase64))
        {
            failureReason = "Guest outcome signature fields are incomplete.";
            return false;
        }

        byte[] keyBytes;
        byte[] sigBytes;
        try
        {
            keyBytes = Convert.FromBase64String(publicKeyBase64);
            sigBytes = Convert.FromBase64String(signatureBase64);
        }
        catch (FormatException ex)
        {
            failureReason = $"Guest outcome key or signature is not valid base64: {ex.Message}";
            return false;
        }

        if (keyBytes.Length is < 64 or > 4096)
        {
            failureReason = $"Guest outcome public key length ({keyBytes.Length} bytes) is outside bounds.";
            return false;
        }

        computedKeyId = Convert.ToHexString(SHA256.HashData(keyBytes)).ToLowerInvariant();
        if (!string.IsNullOrEmpty(declaredKeyId) &&
            !string.Equals(declaredKeyId, computedKeyId, StringComparison.OrdinalIgnoreCase))
        {
            failureReason = $"Guest outcome key digest mismatch: frame declared {declaredKeyId}, public key hashes to {computedKeyId}.";
            return false;
        }

        try
        {
            using var rsa = RSA.Create();
            rsa.ImportRSAPublicKey(keyBytes, out int consumed);
            if (consumed != keyBytes.Length || rsa.KeySize is < 2048 or > 8192)
            {
                failureReason = "Guest outcome public key is malformed or shorter than 2048 bits.";
                return false;
            }

            bool ok = rsa.VerifyData(
                Encoding.UTF8.GetBytes(canonicalOutcome),
                sigBytes,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1);
            if (!ok)
            {
                failureReason = "Guest outcome RSA signature does not verify over the canonical outcome text.";
                return false;
            }

            return true;
        }
        catch (CryptographicException ex)
        {
            failureReason = $"Guest outcome RSA verification failed: {ex.Message}";
            return false;
        }
    }

    public static PinRecord? TryRead(string dataRoot)
    {
        string path = PinPath(dataRoot);
        if (!File.Exists(path))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<PinRecord>(File.ReadAllText(path), JsonOptions);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            throw new InvalidOperationException($"Pinned guest outcome key at '{path}' could not be read: {ex.Message}", ex);
        }
    }

    public static PinRecord Pin(string dataRoot, string keyId, string publicKeyBase64, string source)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataRoot);
        ArgumentException.ThrowIfNullOrWhiteSpace(keyId);
        ArgumentException.ThrowIfNullOrWhiteSpace(publicKeyBase64);

        byte[] keyBytes = Convert.FromBase64String(publicKeyBase64);
        string actualId = Convert.ToHexString(SHA256.HashData(keyBytes)).ToLowerInvariant();
        if (!string.Equals(actualId, keyId, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"Cannot pin guest outcome key: keyId {keyId} does not match public key hash {actualId}.");
        }

        string path = PinPath(dataRoot);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var record = new PinRecord(actualId, publicKeyBase64, DateTimeOffset.UtcNow, source);
        string tmp = path + ".tmp-" + Guid.NewGuid().ToString("N");
        File.WriteAllText(tmp, JsonSerializer.Serialize(record, JsonOptions));
        File.Move(tmp, path, overwrite: true);
        return record;
    }

    public static PinRecord VerifyAndEnforcePin(
        string dataRoot,
        string canonicalOutcome,
        string signatureBase64,
        string publicKeyBase64,
        string? declaredKeyId,
        string source)
    {
        if (!VerifySignature(canonicalOutcome, signatureBase64, publicKeyBase64, declaredKeyId, out string keyId, out string? reason))
        {
            throw new InvalidOperationException(reason ?? "Guest outcome signature failed verification.");
        }

        PinRecord? existing = TryRead(dataRoot);
        if (existing is null)
        {
            return Pin(dataRoot, keyId, publicKeyBase64, source);
        }

        if (!string.Equals(existing.KeyId, keyId, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"Guest outcome key mismatch: host pinned {existing.KeyId[..Math.Min(16, existing.KeyId.Length)]} " +
                $"({existing.Source}), but the guest signed with {keyId[..Math.Min(16, keyId.Length)]}. " +
                $"Re-provision or remove '{PinPath(dataRoot)}' only after confirming the guest key rotation was intentional.");
        }

        return existing;
    }
}
