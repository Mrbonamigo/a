using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Aipc.Crypto.Pqc;

const string SchemaVersion = "aipc.canon-signed-release.v3";
const string SigningDomain = "aipc.canon-signed-release.v3";
const string IssuerId = "aipc-e21-canon-authority";
const string DefaultKeyId = "e21-canon-pqc-1";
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
    if (allArgs.Length == 1)
    {
        return CmdSign(allArgs);
    }
    Console.Error.WriteLine(Usage());
    return 2;
}

static string Usage() =>
    string.Join(
        Environment.NewLine,
        "Usage:",
        "  Aipc.Canon.Signer keygen <secret-bundle-out> <trust-store-out>",
        "  Aipc.Canon.Signer sign <repo-root> [secret-bundle-path]",
        "  Aipc.Canon.Signer verify <signed-release-json> --trust-store <trust-store-json>");

int CmdKeygen(string[] rest)
{
    if (rest.Length != 2)
    {
        Console.Error.WriteLine(Usage());
        return 2;
    }
    var secretOut = Path.GetFullPath(rest[0]);
    var trustOut = Path.GetFullPath(rest[1]);
    if (File.Exists(secretOut))
    {
        throw new InvalidOperationException($"Refusing to overwrite existing Canon key bundle: {secretOut}");
    }
    Directory.CreateDirectory(Path.GetDirectoryName(secretOut)!);
    Directory.CreateDirectory(Path.GetDirectoryName(trustOut)!);

    var bundle = PqcCrypto.GenerateKeyBundle(IssuerId, DefaultKeyId, requiredAlgs);
    var trustStore = PqcCrypto.ToTrustStore(bundle, requiredAlgs);
    File.WriteAllText(secretOut, JsonSerializer.Serialize(bundle, PqcJson.Options) + Environment.NewLine);
    File.WriteAllText(trustOut, JsonSerializer.Serialize(trustStore, PqcJson.Options) + Environment.NewLine);
    Console.WriteLine(JsonSerializer.Serialize(new { ok = true, issuerId = IssuerId, keyId = DefaultKeyId, requiredAlgs, trustOut }, PqcJson.Options));
    return 0;
}

int CmdSign(string[] rest)
{
    if (rest.Length is not (1 or 2))
    {
        Console.Error.WriteLine(Usage());
        return 2;
    }
    var root = Path.GetFullPath(rest[0]);
    var keyPath = rest.Length == 2
        ? Path.GetFullPath(rest[1])
        : Path.Combine(ResolveSecretsDir(root), "aipc-e21-canon.pqc.json");
    if (!File.Exists(keyPath))
    {
        throw new FileNotFoundException($"Canon PQC key bundle is missing (never auto-generated; run keygen first): {keyPath}", keyPath);
    }

    var bundle = JsonSerializer.Deserialize<PqcKeyBundle>(File.ReadAllText(keyPath), PqcJson.Options)
        ?? throw new InvalidOperationException("Invalid Canon PQC key bundle.");
    var manifestPath = Path.Combine(root, "release", "canon", "manifest.json");
    var manifest = File.ReadAllBytes(manifestPath);
    using var manifestDocument = JsonDocument.Parse(manifest);
    var artifactHashes = new SortedDictionary<string, string>(StringComparer.Ordinal);
    foreach (var file in manifestDocument.RootElement.GetProperty("files").EnumerateArray())
    {
        var relative = file.GetString() ?? throw new InvalidOperationException("Invalid Canon manifest file.");
        var bytes = File.ReadAllBytes(Path.Combine(root, "release", "canon", relative));
        artifactHashes[relative] = "sha256:" + Convert.ToHexStringLower(SHA256.HashData(bytes));
    }

    var payload = new
    {
        schemaVersion = "aipc.canon-release-payload.v2",
        release = manifestDocument.RootElement.GetProperty("release").GetString(),
        manifestSha256 = "sha256:" + Convert.ToHexStringLower(SHA256.HashData(manifest)),
        artifactSha256 = artifactHashes,
        offlineSnapshotSha256 = artifactHashes["offline-snapshot.json"],
    };
    var payloadSha256 = CanonicalJson.Sha256Prefixed(payload);
    var signatures = PqcCrypto.SignEnvelope(SigningDomain, SchemaVersion, payloadSha256, bundle, requiredAlgs);
    var trustStore = PqcCrypto.ToTrustStore(bundle, requiredAlgs);
    if (!PqcCrypto.VerifyEnvelope(SigningDomain, SchemaVersion, payloadSha256, signatures, trustStore, IssuerId))
    {
        throw new InvalidOperationException("Canon PQC signature self-verification failed.");
    }

    var receipt = new
    {
        schemaVersion = SchemaVersion,
        issuerId = IssuerId,
        requiredAlgs,
        payloadSha256,
        payload,
        signatures,
        privateKeyEmbedded = false,
        verified = true,
    };
    var json = JsonSerializer.Serialize(receipt, PqcJson.Options) + Environment.NewLine;
    File.WriteAllText(Path.Combine(root, "release", "canon", "signed-release.json"), json);
    File.WriteAllText(Path.Combine(root, "release", "evidence", "e21", "signed-canon-release.json"), json);
    var partnerSpecCopy = Path.Combine(root, "release", "partner-kit", "public-specs", "canon-signed-release.json");
    if (Directory.Exists(Path.GetDirectoryName(partnerSpecCopy)!))
    {
        File.WriteAllText(partnerSpecCopy, json);
    }
    Console.WriteLine("E21 Canon signature: ML-DSA-65 + SLH-DSA-SHA2-128s verified");
    return 0;
}

int CmdVerify(string[] rest)
{
    var trustStorePath = ExtractFlag(rest, "--trust-store");
    var positional = StripFlag(rest, "--trust-store");
    if (positional.Count != 1 || string.IsNullOrWhiteSpace(trustStorePath))
    {
        Console.Error.WriteLine("verify requires <signed-release-json> --trust-store <trust-store-json>");
        return 2;
    }
    var signedPath = Path.GetFullPath(positional[0]);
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

    using var doc = JsonDocument.Parse(File.ReadAllBytes(signedPath));
    var rootEl = doc.RootElement;
    if (!string.Equals(rootEl.GetProperty("schemaVersion").GetString(), SchemaVersion, StringComparison.Ordinal))
    {
        Console.WriteLine(JsonSerializer.Serialize(new { verified = false, reason = "unsupported_schema_version" }, PqcJson.Options));
        return 1;
    }

    var declaredHash = rootEl.GetProperty("payloadSha256").GetString() ?? string.Empty;
    var actualHash = CanonicalJson.Sha256Prefixed(rootEl.GetProperty("payload"));
    var hashOk = FixedAsciiEqual(actualHash, declaredHash);
    var sigs = JsonSerializer.Deserialize<PqcSignatureEntry[]>(rootEl.GetProperty("signatures").GetRawText(), PqcJson.Options);
    var sigOk = hashOk && PqcCrypto.VerifyEnvelope(SigningDomain, SchemaVersion, declaredHash, sigs, trustStore, IssuerId);

    Console.WriteLine(JsonSerializer.Serialize(new { verified = sigOk, payloadSha256 = actualHash, requiredAlgs }, PqcJson.Options));
    return sigOk ? 0 : 1;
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
