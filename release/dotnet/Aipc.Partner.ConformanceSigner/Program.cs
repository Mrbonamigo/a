using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Aipc.Crypto.Pqc;

const string SchemaVersion = "aipc.partner-conformance-signed-result.v3";
const string SigningDomain = "aipc.partner-conformance-signed-result.v3";
const string IssuerId = "aipc-e23-partner-verifier";
const string DefaultKeyId = "e23-partner-pqc-1";
string[] requiredAlgs = [PqcCrypto.AlgMlDsa65, PqcCrypto.AlgSlhDsaSha2128s];

if (args.Length == 0)
{
    Console.Error.WriteLine(Usage());
    return 2;
}

return args[0] switch
{
    "keygen" => CmdKeygen(args[1..]),
    "sign" => CmdSign(args[1..]),
    "verify" => CmdVerify(args[1..]),
    _ => RunLegacyOrError(args),
};

int RunLegacyOrError(string[] allArgs)
{
    if (allArgs.Length == 1) return CmdSign(allArgs);
    Console.Error.WriteLine(Usage());
    return 2;
}

static string Usage() =>
    string.Join(
        Environment.NewLine,
        "Usage:",
        "  Aipc.Partner.ConformanceSigner keygen <secret-bundle-out> <trust-store-out>",
        "  Aipc.Partner.ConformanceSigner sign <repo-root> [secret-bundle-path]",
        "  Aipc.Partner.ConformanceSigner verify <result-json> <signed-json> --trust-store <trust-store-json>");

int CmdKeygen(string[] rest)
{
    if (rest.Length != 2) { Console.Error.WriteLine(Usage()); return 2; }
    var secretOut = Path.GetFullPath(rest[0]);
    var trustOut = Path.GetFullPath(rest[1]);
    if (File.Exists(secretOut))
    {
        throw new InvalidOperationException($"Refusing to overwrite existing partner key bundle: {secretOut}");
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
    if (rest.Length is not (1 or 2)) { Console.Error.WriteLine(Usage()); return 2; }
    var root = Path.GetFullPath(rest[0]);
    var keyPath = rest.Length == 2
        ? Path.GetFullPath(rest[1])
        : Path.Combine(ResolveSecretsDir(root), "aipc-e23-partner.pqc.json");
    if (!File.Exists(keyPath))
    {
        throw new FileNotFoundException($"Partner conformance PQC key bundle missing (never auto-generated): {keyPath}", keyPath);
    }

    var bundle = JsonSerializer.Deserialize<PqcKeyBundle>(File.ReadAllText(keyPath), PqcJson.Options)
        ?? throw new InvalidOperationException("Invalid partner PQC key bundle.");
    var resultPath = Path.Combine(root, "release", "evidence", "e23", "external-implementation-conformance-sample.json");
    var bytes = File.ReadAllBytes(resultPath);
    var resultSha256 = "sha256:" + Convert.ToHexStringLower(SHA256.HashData(bytes));
    var signatures = PqcCrypto.SignEnvelope(SigningDomain, SchemaVersion, resultSha256, bundle, requiredAlgs);
    var selfTrust = PqcCrypto.ToTrustStore(bundle, requiredAlgs);
    if (!PqcCrypto.VerifyEnvelope(SigningDomain, SchemaVersion, resultSha256, signatures, selfTrust, IssuerId))
    {
        throw new InvalidOperationException("Partner result PQC signature self-verification failed.");
    }

    var envelope = new
    {
        schemaVersion = SchemaVersion,
        resultSha256,
        requiredAlgs,
        verifierId = IssuerId,
        signatures,
        verified = true,
        endorsement = false,
        productionCertification = false,
        limitations = new[]
        {
            "Hybrid PQC signature (ML-DSA-65 + SLH-DSA-SHA2-128s) proves result integrity and reference independent-role verification only.",
            "It is not AIPC endorsement, whole-product certification, or production High-Assurance.",
        },
    };
    File.WriteAllText(
        Path.Combine(root, "release", "evidence", "e23", "external-implementation-conformance-sample.signed.json"),
        JsonSerializer.Serialize(envelope, PqcJson.Options) + Environment.NewLine);
    Console.WriteLine("E23 external sample: ML-DSA-65 + SLH-DSA-SHA2-128s signatures verified");
    return 0;
}

int CmdVerify(string[] rest)
{
    var trustStorePath = ExtractFlag(rest, "--trust-store");
    var positional = StripFlag(rest, "--trust-store");
    if (positional.Count != 2 || string.IsNullOrWhiteSpace(trustStorePath))
    {
        Console.Error.WriteLine("verify requires <result-json> <signed-json> --trust-store <trust-store-json>");
        return 2;
    }

    var resultBytes = File.ReadAllBytes(Path.GetFullPath(positional[0]));
    var signedBytes = File.ReadAllBytes(Path.GetFullPath(positional[1]));
    var resolvedTrust = Path.GetFullPath(trustStorePath);
    if (!File.Exists(resolvedTrust))
    {
        Console.Error.WriteLine($"External trust store not found: {resolvedTrust}");
        return 1;
    }

    var trustStore = JsonSerializer.Deserialize<PqcTrustStore>(File.ReadAllText(resolvedTrust), PqcJson.Options);
    if (trustStore is null || !requiredAlgs.All(a => trustStore.RequiredAlgs.Contains(a, StringComparer.Ordinal)))
    {
        Console.WriteLine(JsonSerializer.Serialize(new { verified = false, reason = "trust_store_missing_required_pqc_algs" }, PqcJson.Options));
        return 1;
    }

    using var doc = JsonDocument.Parse(signedBytes);
    var rootEl = doc.RootElement;
    if (!string.Equals(rootEl.GetProperty("schemaVersion").GetString(), SchemaVersion, StringComparison.Ordinal))
    {
        Console.WriteLine(JsonSerializer.Serialize(new { verified = false, reason = "unsupported_schema_version" }, PqcJson.Options));
        return 1;
    }

    var declaredHash = rootEl.GetProperty("resultSha256").GetString() ?? string.Empty;
    var actualHash = "sha256:" + Convert.ToHexStringLower(SHA256.HashData(resultBytes));
    var hashOk = FixedAsciiEqual(actualHash, declaredHash);
    var sigs = JsonSerializer.Deserialize<PqcSignatureEntry[]>(rootEl.GetProperty("signatures").GetRawText(), PqcJson.Options);
    var verified = hashOk && PqcCrypto.VerifyEnvelope(SigningDomain, SchemaVersion, declaredHash, sigs, trustStore, IssuerId);

    Console.WriteLine(JsonSerializer.Serialize(new { verified, resultSha256 = actualHash, requiredAlgs }, PqcJson.Options));
    return verified ? 0 : 1;
}

static string ResolveSecretsDir(string repoRoot)
    => Environment.GetEnvironmentVariable("AIPC_SECRETS_DIR")
        ?? (Environment.GetEnvironmentVariable("AIPC_RUNTIME_DIR") is { Length: > 0 } rt
            ? Path.Combine(rt, "secrets")
            : Path.Combine(Directory.GetParent(repoRoot)!.FullName, ".runtime", "secrets"));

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
