using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;

namespace Aipc.Crypto.Pqc;

public sealed record PqcSignatureEntry(string Alg, string KeyId, string Signature);

public sealed record PqcTrustedKey(string KeyId, string IssuerId, string Alg, string PublicKey);

public sealed record PqcTrustStore(IReadOnlyList<PqcTrustedKey> Keys, IReadOnlyList<string> RequiredAlgs);

public sealed record PqcKeyMaterial(string KeyId, string IssuerId, string Alg, string SecretHex, string PublicKeyHex);

public sealed record PqcKeyBundle(
    string SchemaVersion,
    string IssuerId,
    string KeyId,
    IReadOnlyList<PqcKeyMaterial> Keys);

public static class PqcJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static readonly JsonSerializerOptions CompactOptions = new()
    {
        WriteIndented = false,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };
}

public static class CanonicalJson
{
    public static byte[] SerializeUtf8Bytes(object? value)
    {
        var element = value is JsonElement existing
            ? existing
            : JsonSerializer.SerializeToElement(value, PqcJson.CompactOptions);
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions
        {
            Indented = false,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        }))
        {
            WriteCanonicalElement(writer, element);
        }
        return buffer.WrittenSpan.ToArray();
    }

    public static string Sha256Prefixed(object? value)
        => "sha256:" + Convert.ToHexStringLower(SHA256.HashData(SerializeUtf8Bytes(value)));

    public static string Sha256PrefixedBytes(ReadOnlySpan<byte> bytes)
        => "sha256:" + Convert.ToHexStringLower(SHA256.HashData(bytes));

    private static void WriteCanonicalElement(Utf8JsonWriter writer, JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var property in element.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    writer.WritePropertyName(property.Name);
                    WriteCanonicalElement(writer, property.Value);
                }
                writer.WriteEndObject();
                break;

            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in element.EnumerateArray())
                {
                    WriteCanonicalElement(writer, item);
                }
                writer.WriteEndArray();
                break;

            default:
                element.WriteTo(writer);
                break;
        }
    }
}

public static class PqcCrypto
{
    public const string AlgMlDsa65 = "ml-dsa-65";
    public const string AlgSlhDsaSha2128s = "slh-dsa-sha2-128s";
    public const string AlgEcdsaP384Sha384 = "ecdsa-p384-sha384";
    public const string KeyBundleSchemaVersion = "aipc.pqc-key-bundle.v1";

    private static readonly ECDomainParameters P384Domain = CreateP384Domain();

    private static ECDomainParameters CreateP384Domain()
    {
        var x9 = SecNamedCurves.GetByName("secp384r1")
            ?? throw new InvalidOperationException("secp384r1 curve parameters unavailable.");
        return new ECDomainParameters(x9.Curve, x9.G, x9.N, x9.H);
    }

    public static PqcKeyBundle GenerateKeyBundle(string issuerId, string keyId, IReadOnlyList<string> algorithms)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(issuerId);
        ArgumentException.ThrowIfNullOrWhiteSpace(keyId);
        if (algorithms is null || algorithms.Count == 0)
        {
            throw new ArgumentException("At least one signature algorithm is required.", nameof(algorithms));
        }

        var keys = new List<PqcKeyMaterial>(algorithms.Count);
        foreach (var alg in algorithms.Distinct(StringComparer.Ordinal))
        {
            byte[]? secretBytes = null;
            try
            {
                secretBytes = GenerateSecretBytes(alg);
                var publicBytes = DerivePublicKey(alg, secretBytes);
                keys.Add(new PqcKeyMaterial(
                    keyId,
                    issuerId,
                    alg,
                    Convert.ToHexStringLower(secretBytes),
                    Convert.ToHexStringLower(publicBytes)));
            }
            finally
            {
                if (secretBytes is not null)
                {
                    CryptographicOperations.ZeroMemory(secretBytes);
                }
            }
        }
        return new PqcKeyBundle(KeyBundleSchemaVersion, issuerId, keyId, keys);
    }

    public static PqcTrustStore ToTrustStore(PqcKeyBundle bundle, IReadOnlyList<string>? requiredAlgs = null)
    {
        var trusted = bundle.Keys
            .Select(k => new PqcTrustedKey(k.KeyId, k.IssuerId, k.Alg, k.PublicKeyHex))
            .ToArray();
        var required = (requiredAlgs is { Count: > 0 }
            ? requiredAlgs
            : bundle.Keys.Select(k => k.Alg))
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        return new PqcTrustStore(trusted, required);
    }

    public static PqcTrustStore CombineTrustStores(params PqcTrustStore[] stores)
    {
        var keys = stores.SelectMany(s => s.Keys).Distinct().ToArray();
        var required = stores.SelectMany(s => s.RequiredAlgs).Distinct(StringComparer.Ordinal).ToArray();
        return new PqcTrustStore(keys, required);
    }

    /// <summary>
    /// Bytes a .NET envelope signature covers. This layout signs <c>payloadSha256=</c> and no
    /// <c>issuerId=</c> line, unlike the Rust authority layout (<c>issuerId=</c>,
    /// <c>contentSha256=</c>); the two cover different artifacts and are not interchangeable.
    /// The issuer is bound at verification: <see cref="VerifyEnvelope"/> accepts only keys of
    /// the expected issuer. No field may contain a line break, otherwise two different inputs
    /// could frame to the same bytes.
    /// </summary>
    public static byte[] BuildSigningMessage(
        string domain,
        string schemaVersion,
        string payloadSha256,
        string alg,
        string keyId)
    {
        foreach (var field in new[] { domain, schemaVersion, payloadSha256, alg, keyId })
        {
            if (field is null || field.IndexOfAny(['\n', '\r']) >= 0)
            {
                throw new ArgumentException("Signed fields must not be null or contain line breaks.");
            }
        }
        var text = $"{domain}\nschemaVersion={schemaVersion}\npayloadSha256={payloadSha256}\nalg={alg}\nkeyId={keyId}\n";
        return Encoding.UTF8.GetBytes(text);
    }

    public static IReadOnlyList<PqcSignatureEntry> SignEnvelope(
        string domain,
        string schemaVersion,
        string payloadSha256,
        PqcKeyBundle bundle,
        IReadOnlyList<string> requiredAlgs)
    {
        if (requiredAlgs is null || requiredAlgs.Count == 0)
        {
            throw new InvalidOperationException("At least one required algorithm must be specified.");
        }

        var signatures = new List<PqcSignatureEntry>(requiredAlgs.Count);
        foreach (var alg in requiredAlgs.Distinct(StringComparer.Ordinal))
        {
            var material = bundle.Keys.FirstOrDefault(k => string.Equals(k.Alg, alg, StringComparison.Ordinal))
                ?? throw new InvalidOperationException($"Key bundle '{bundle.KeyId}' is missing required algorithm '{alg}'.");
            byte[]? secretBytes = null;
            try
            {
                secretBytes = Convert.FromHexString(material.SecretHex);
                var message = BuildSigningMessage(domain, schemaVersion, payloadSha256, alg, material.KeyId);
                var signature = SignRaw(alg, secretBytes, message);
                signatures.Add(new PqcSignatureEntry(alg, material.KeyId, Convert.ToHexStringLower(signature)));
            }
            finally
            {
                if (secretBytes is not null)
                {
                    CryptographicOperations.ZeroMemory(secretBytes);
                }
            }
        }
        return signatures;
    }

    public static bool VerifyEnvelope(
        string domain,
        string schemaVersion,
        string payloadSha256,
        IReadOnlyList<PqcSignatureEntry>? signatures,
        PqcTrustStore? pinnedTrustStore,
        string expectedIssuerId)
    {
        // The issuer is mandatory: the message does not carry it, so without this filter a
        // combined trust store would let one issuer's ML-DSA key and another's SLH-DSA key
        // satisfy the AND together.
        if (string.IsNullOrEmpty(expectedIssuerId)
            || signatures is null
            || signatures.Count == 0
            || pinnedTrustStore is null
            || pinnedTrustStore.Keys.Count == 0
            || pinnedTrustStore.RequiredAlgs.Count == 0)
        {
            return false;
        }

        foreach (var alg in pinnedTrustStore.RequiredAlgs.Distinct(StringComparer.Ordinal))
        {
            if (!IsSupportedAlg(alg))
            {
                return false;
            }

            var verifiedForAlg = false;
            foreach (var sig in signatures.Where(s => string.Equals(s.Alg, alg, StringComparison.Ordinal)))
            {
                byte[] sigBytes;
                try
                {
                    sigBytes = Convert.FromHexString(sig.Signature);
                }
                catch (FormatException)
                {
                    continue;
                }

                byte[] message;
                try
                {
                    message = BuildSigningMessage(domain, schemaVersion, payloadSha256, sig.Alg, sig.KeyId);
                }
                catch (ArgumentException)
                {
                    return false;
                }
                foreach (var trustedKey in pinnedTrustStore.Keys.Where(k =>
                    string.Equals(k.Alg, alg, StringComparison.Ordinal)
                    && string.Equals(k.KeyId, sig.KeyId, StringComparison.Ordinal)
                    && string.Equals(k.IssuerId, expectedIssuerId, StringComparison.Ordinal)))
                {
                    byte[] pubBytes;
                    try
                    {
                        pubBytes = Convert.FromHexString(trustedKey.PublicKey);
                    }
                    catch (FormatException)
                    {
                        continue;
                    }

                    if (VerifyRaw(alg, pubBytes, message, sigBytes))
                    {
                        verifiedForAlg = true;
                        break;
                    }
                }

                if (verifiedForAlg)
                {
                    break;
                }
            }

            if (!verifiedForAlg)
            {
                return false;
            }
        }

        return true;
    }

    public static bool IsSupportedAlg(string alg)
        => alg is AlgMlDsa65 or AlgSlhDsaSha2128s or AlgEcdsaP384Sha384;

    public static byte[] DerivePublicKey(string alg, byte[] secretBytes)
    {
        switch (alg)
        {
            case AlgMlDsa65:
            {
                if (secretBytes.Length != 32)
                {
                    throw new ArgumentException("ML-DSA-65 seed must be 32 bytes.", nameof(secretBytes));
                }
                var priv = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, secretBytes);
                return priv.GetPublicKey().GetEncoded();
            }

            case AlgSlhDsaSha2128s:
            {
                var priv = SlhDsaPrivateKeyParameters.FromEncoding(SlhDsaParameters.slh_dsa_sha2_128s, secretBytes);
                return priv.GetPublicKey().GetEncoded();
            }

            case AlgEcdsaP384Sha384:
            {
                if (secretBytes.Length != 48)
                {
                    throw new ArgumentException("ECDSA P-384 private scalar must be 48 bytes.", nameof(secretBytes));
                }
                var scalar = new BigInteger(1, secretBytes);
                if (scalar.SignValue <= 0 || scalar.CompareTo(P384Domain.N) >= 0)
                {
                    throw new ArgumentException("ECDSA P-384 private scalar is out of range.", nameof(secretBytes));
                }
                var point = P384Domain.G.Multiply(scalar).Normalize();
                return point.GetEncoded(compressed: true);
            }

            default:
                throw new NotSupportedException($"Unsupported algorithm: {alg}");
        }
    }

    public static byte[] SignRaw(string alg, byte[] secretBytes, byte[] message)
    {
        switch (alg)
        {
            case AlgMlDsa65:
            {
                if (secretBytes.Length != 32)
                {
                    throw new ArgumentException("ML-DSA-65 seed must be 32 bytes.", nameof(secretBytes));
                }
                var priv = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, secretBytes);
                var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: true);
                signer.Init(true, priv);
                signer.BlockUpdate(message, 0, message.Length);
                return signer.GenerateSignature();
            }

            case AlgSlhDsaSha2128s:
            {
                var priv = SlhDsaPrivateKeyParameters.FromEncoding(SlhDsaParameters.slh_dsa_sha2_128s, secretBytes);
                var signer = new SlhDsaSigner(SlhDsaParameters.slh_dsa_sha2_128s, deterministic: true);
                signer.Init(true, priv);
                signer.BlockUpdate(message, 0, message.Length);
                return signer.GenerateSignature();
            }

            case AlgEcdsaP384Sha384:
            {
                if (secretBytes.Length != 48)
                {
                    throw new ArgumentException("ECDSA P-384 private scalar must be 48 bytes.", nameof(secretBytes));
                }
                var scalar = new BigInteger(1, secretBytes);
                var priv = new ECPrivateKeyParameters(scalar, P384Domain);
                var signer = new DsaDigestSigner(
                    new ECDsaSigner(new HMacDsaKCalculator(new Sha384Digest())),
                    new Sha384Digest(),
                    PlainDsaEncoding.Instance);
                signer.Init(true, priv);
                signer.BlockUpdate(message, 0, message.Length);
                return signer.GenerateSignature();
            }

            default:
                throw new NotSupportedException($"Unsupported algorithm: {alg}");
        }
    }

    public static bool VerifyRaw(string alg, byte[] publicKeyBytes, byte[] message, byte[] signatureBytes)
    {
        try
        {
            switch (alg)
            {
                case AlgMlDsa65:
                {
                    var pub = MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_65, publicKeyBytes);
                    var verifier = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: true);
                    verifier.Init(false, pub);
                    verifier.BlockUpdate(message, 0, message.Length);
                    return verifier.VerifySignature(signatureBytes);
                }

                case AlgSlhDsaSha2128s:
                {
                    var pub = SlhDsaPublicKeyParameters.FromEncoding(SlhDsaParameters.slh_dsa_sha2_128s, publicKeyBytes);
                    var verifier = new SlhDsaSigner(SlhDsaParameters.slh_dsa_sha2_128s, deterministic: true);
                    verifier.Init(false, pub);
                    verifier.BlockUpdate(message, 0, message.Length);
                    return verifier.VerifySignature(signatureBytes);
                }

                case AlgEcdsaP384Sha384:
                {
                    if (publicKeyBytes.Length is not (49 or 97) || signatureBytes.Length != 96)
                    {
                        return false;
                    }
                    var q = P384Domain.Curve.DecodePoint(publicKeyBytes);
                    var pub = new ECPublicKeyParameters(q, P384Domain);
                    var verifier = new DsaDigestSigner(
                        new ECDsaSigner(),
                        new Sha384Digest(),
                        PlainDsaEncoding.Instance);
                    verifier.Init(false, pub);
                    verifier.BlockUpdate(message, 0, message.Length);
                    return verifier.VerifySignature(signatureBytes);
                }

                default:
                    return false;
            }
        }
        catch
        {
            return false;
        }
    }

    private static byte[] GenerateSecretBytes(string alg)
    {
        switch (alg)
        {
            case AlgMlDsa65:
                return RandomNumberGenerator.GetBytes(32);

            case AlgSlhDsaSha2128s:
            {
                var gen = new SlhDsaKeyPairGenerator();
                gen.Init(new SlhDsaKeyGenerationParameters(new SecureRandom(), SlhDsaParameters.slh_dsa_sha2_128s));
                var pair = gen.GenerateKeyPair();
                var priv = (SlhDsaPrivateKeyParameters)pair.Private;
                return priv.GetEncoded();
            }

            case AlgEcdsaP384Sha384:
            {
                while (true)
                {
                    var candidate = RandomNumberGenerator.GetBytes(48);
                    var scalar = new BigInteger(1, candidate);
                    if (scalar.SignValue > 0 && scalar.CompareTo(P384Domain.N) < 0)
                    {
                        return candidate;
                    }
                    CryptographicOperations.ZeroMemory(candidate);
                }
            }

            default:
                throw new NotSupportedException($"Unsupported algorithm: {alg}");
        }
    }
}
