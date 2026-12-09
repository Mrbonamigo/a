using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Aipc.Crypto.Pqc;

const string SchemaVersion = "aipc.reference-edition.release-signature.v2";
const string SigningDomain = "aipc.reference-edition.release-signature.v2";
const string IssuerId = "aipc-e24-reference-edition-authority";
const string DefaultKeyId = "e24-release-pqc-1";
string[] requiredAlgs = [PqcCrypto.AlgMlDsa65, PqcCrypto.AlgSlhDsaSha2128s];

if (args.Length == 0)
{
    Console.Error.WriteLine(Usage());
    return 2;
}

if (args[0].Equals("keygen", StringComparison.OrdinalIgnoreCase))
{
    return CmdKeygen(args[1..]);
}

if (args[0].Equals("verify", StringComparison.OrdinalIgnoreCase))
{
    return CmdVerify(args[1..]);
}

var signArgs = args[0].Equals("sign", StringComparison.OrdinalIgnoreCase) ? args[1..] : args;
return CmdSign(signArgs);

static string Usage() =>
    string.Join(
        Environment.NewLine,
        "Usage:",
        "  Aipc.ReferenceEdition.Signer keygen <secret-bundle-out> <trust-store-out>",
        "  Aipc.ReferenceEdition.Signer [sign] <manifest> <secret-bundle-path> <signature-output>",
        "  Aipc.ReferenceEdition.Signer verify <manifest> <signature-json> --trust-store <public-trust-store.json>");

int CmdKeygen(string[] rest)
{
    if (rest.Length != 2) { Console.Error.WriteLine(Usage()); return 2; }
    var secretOut = Path.GetFullPath(rest[0]);
    var trustOut = Path.GetFullPath(rest[1]);
    if (File.Exists(secretOut))
    {
        throw new InvalidOperationException($"Refusing to overwrite existing Reference Edition key bundle: {secretOut}");
    }
    Directory.CreateDirectory(Path.GetDirectoryName(secretOut)!);
    Directory.CreateDirectory(Path.GetDirectoryName(trustOut)!);

    var bundle = PqcCrypto.GenerateKeyBundle(IssuerId, DefaultKeyId, requiredAlgs);
    var trust = PqcCrypto.ToTrustStore(bundle, requiredAlgs);
    File.WriteAllText(secretOut, JsonSerializer.Serialize(bundle, PqcJson.Options) + Environment.NewLine);
    File.WriteAllText(trustOut, JsonSerializer.Serialize(trust, PqcJson.Options) + Environment.NewLine);
    Console.WriteLine(JsonSerializer.Serialize(new { ok = true, issuerId = IssuerId, keyId = DefaultKeyId, requiredAlgs, trustOut }, PqcJson.Options));
    return 0;
}

int CmdSign(string[] rest)
{
    if (rest.Length != 3) { Console.Error.WriteLine(Usage()); return 2; }
    var manifestPath = Path.GetFullPath(rest[0]);
    var keyPath = Path.GetFullPath(rest[1]);
    var outputPath = Path.GetFullPath(rest[2]);
    if (!File.Exists(keyPath))
    {
        throw new FileNotFoundException($"Reference Edition key bundle missing: {keyPath}", keyPath);
    }

    var manifest = File.ReadAllBytes(manifestPath);
    var manifestSha256 = "sha256:" + Convert.ToHexStringLower(SHA256.HashData(manifest));
    var bundle = JsonSerializer.Deserialize<PqcKeyBundle>(File.ReadAllText(keyPath), PqcJson.Options)
        ?? throw new InvalidOperationException("Invalid Reference Edition PQC key bundle.");
    var signatures = PqcCrypto.SignEnvelope(SigningDomain, SchemaVersion, manifestSha256, bundle, requiredAlgs);
    var selfTrust = PqcCrypto.ToTrustStore(bundle, requiredAlgs);
    if (!PqcCrypto.VerifyEnvelope(SigningDomain, SchemaVersion, manifestSha256, signatures, selfTrust, IssuerId))
    {
        throw new CryptographicException("Release PQC signature self-verification failed.");
    }

    var record = new
    {
        schemaVersion = SchemaVersion,
        issuerId = IssuerId,
        requiredAlgs,
        manifestSha256,
        signatures,
        verified = true,
        privateKeyIncluded = false,
    };
    Directory.CreateDirectory(Path.GetDirectoryName(outputPath)!);
    File.WriteAllText(outputPath, JsonSerializer.Serialize(record, PqcJson.Options) + Environment.NewLine);
    Console.WriteLine(JsonSerializer.Serialize(record, PqcJson.Options));
    return 0;
}

int CmdVerify(string[] rest)
{
    var trustStorePath = ExtractFlag(rest, "--trust-store");
    var positional = StripFlag(rest, "--trust-store");
    if (positional.Count != 2 || string.IsNullOrWhiteSpace(trustStorePath))
    {
        Console.Error.WriteLine("verify requires <manifest> <signature-json> --trust-store <public-trust-store.json> (fail closed without pinned trust store)");
        return 2;
    }

    var verificationManifest = File.ReadAllBytes(Path.GetFullPath(positional[0]));
    var signatureJsonBytes = File.ReadAllBytes(Path.GetFullPath(positional[1]));
    var resolvedTrust = Path.GetFullPath(trustStorePath);
    if (!File.Exists(resolvedTrust))
    {
        Console.Error.WriteLine($"External pinned trust store missing: {resolvedTrust}");
        return 1;
    }

    var trustStore = JsonSerializer.Deserialize<PqcTrustStore>(File.ReadAllText(resolvedTrust), PqcJson.Options);
    if (trustStore is null || !requiredAlgs.All(a => trustStore.RequiredAlgs.Contains(a, StringComparer.Ordinal)))
    {
        Console.WriteLine(JsonSerializer.Serialize(new { verified = false, reason = "trust_store_missing_required_pqc_algs", privateKeyRequired = false }, PqcJson.Options));
        return 1;
    }

    using var document = JsonDocument.Parse(signatureJsonBytes);
    var root = document.RootElement;
    if (!string.Equals(root.GetProperty("schemaVersion").GetString(), SchemaVersion, StringComparison.Ordinal))
    {
        Console.WriteLine(JsonSerializer.Serialize(new { verified = false, reason = "unsupported_schema_version", privateKeyRequired = false }, PqcJson.Options));
        return 1;
    }

    var expectedHash = root.GetProperty("manifestSha256").GetString() ?? string.Empty;
    var actualHash = "sha256:" + Convert.ToHexStringLower(SHA256.HashData(verificationManifest));
    var hashOk = FixedAsciiEqual(actualHash, expectedHash);
    var sigs = JsonSerializer.Deserialize<PqcSignatureEntry[]>(root.GetProperty("signatures").GetRawText(), PqcJson.Options);

    // Verify strictly against external pinned trustStore (never reads self-embedded public keys).
    var verified = hashOk && PqcCrypto.VerifyEnvelope(SigningDomain, SchemaVersion, expectedHash, sigs, trustStore, IssuerId);
    Console.WriteLine(JsonSerializer.Serialize(new { verified, manifestSha256 = actualHash, requiredAlgs, privateKeyRequired = false }, PqcJson.Options));
    return verified ? 0 : 1;
}

static bool FixedAsciiEqual(string a, string b)
{
    var ab = Encoding.ASCII.GetBytes(a);
    var bb = Encoding.ASCII.GetBytes(b);
    return ab.Length == bb.Length && CryptographicOperations.FixedTimeEquals(ab, bb);
}

static string? ExtractFlag(string[] input, string flag)
{
    for (var i = 0; i + 1 < input.Length; i++)
    {
        if (string.Equals(input[i], flag, StringComparison.Ordinal)) return input[i + 1];
    }
    return null;
}

static List<string> StripFlag(string[] input, string flag)
{
    var list = new List<string>();
    for (var i = 0; i < input.Length; i++)
    {
        if (string.Equals(input[i], flag, StringComparison.Ordinal) && i + 1 < input.Length) { i++; continue; }
        list.Add(input[i]);
    }
    return list;
}
