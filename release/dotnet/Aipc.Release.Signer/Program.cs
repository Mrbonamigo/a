using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Aipc.Crypto.Pqc;

const string ReleaseSignatureSchemaVersion = "aipc.release-signature.v3";
const string BuildChainSchemaVersion = "aipc.signed-build-chain.v3";
const string ReleaseDomain = "aipc.release-signature.v3";
const string IndependentDomain = "aipc.independent-build-attestation.v3";
const string ReleaseIssuerId = "aipc-release-authority";
const string IndependentIssuerId = "aipc-independent-build-verifier";
const string ReleaseKeyId = "aipc-release-v3-1";
const string IndependentKeyId = "aipc-independent-v3-1";
string[] requiredAlgs = [PqcCrypto.AlgMlDsa65, PqcCrypto.AlgSlhDsaSha2128s];

if (args.Length < 2)
{
    Console.Error.WriteLine(Usage());
    return 2;
}

return args[0] switch
{
    "keygen-release" => CmdKeygen(args[1..], ReleaseIssuerId, ReleaseKeyId),
    "keygen-independent" => CmdKeygen(args[1..], IndependentIssuerId, IndependentKeyId),
    "sign-release" => CmdSignRelease(args[1..]),
    "attest-independent" => CmdAttestIndependent(args[1..]),
    "verify" => CmdVerify(args[1..]),
    _ => BadUsage(),
};

int BadUsage()
{
    Console.Error.WriteLine(Usage());
    return 2;
}

static string Usage() =>
    string.Join(
        Environment.NewLine,
        "Aipc.Release.Signer (PQC ML-DSA-65 + SLH-DSA-SHA2-128s, external TrustStore pinning):",
        "  keygen-release <secret-bundle-out> <trust-store-out>",
        "  keygen-independent <secret-bundle-out> <trust-store-out>",
        "  sign-release <repo-root> <release-key-bundle-path>",
        "  attest-independent <repo-root> <independent-key-bundle-path> --release-trust-store <release-trust-store.json>",
        "  verify <signed-build-chain.json> (--trust-store <combined.json> | --release-trust-store <rel.json> --independent-trust-store <ind.json>) [--repo-root <root>]",
        "    --repo-root also re-hashes every artifact the signed payload lists; without it only the signatures are checked.");

int CmdKeygen(string[] rest, string issuerId, string keyId)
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
        throw new InvalidOperationException($"Refusing to overwrite existing key bundle: {secretOut}");
    }
    Directory.CreateDirectory(Path.GetDirectoryName(secretOut)!);
    Directory.CreateDirectory(Path.GetDirectoryName(trustOut)!);

    var bundle = PqcCrypto.GenerateKeyBundle(issuerId, keyId, requiredAlgs);
    var trust = PqcCrypto.ToTrustStore(bundle, requiredAlgs);
    File.WriteAllText(secretOut, JsonSerializer.Serialize(bundle, PqcJson.Options) + Environment.NewLine);
    File.WriteAllText(trustOut, JsonSerializer.Serialize(trust, PqcJson.Options) + Environment.NewLine);
    Console.WriteLine(JsonSerializer.Serialize(new
    {
        ok = true,
        issuerId,
        keyId,
        requiredAlgs,
        keyPath = secretOut,
        trustPath = trustOut,
        sameHostReferenceOnly = true,
        productionCertification = false,
    }, PqcJson.Options));
    return 0;
}

int CmdSignRelease(string[] rest)
{
    if (rest.Length != 2)
    {
        Console.Error.WriteLine("Usage: sign-release <repo-root> <release-key-bundle-path>");
        return 2;
    }
    var root = Path.GetFullPath(rest[0]);
    var releaseKeyPath = Path.GetFullPath(rest[1]);
    if (!File.Exists(releaseKeyPath))
    {
        throw new FileNotFoundException($"Release signing key bundle does not exist (never auto-generated): {releaseKeyPath}", releaseKeyPath);
    }

    var releaseBundle = JsonSerializer.Deserialize<PqcKeyBundle>(File.ReadAllText(releaseKeyPath), PqcJson.Options)
        ?? throw new InvalidOperationException("Invalid release PQC key bundle.");
    var evidence = Path.Combine(root, "release", "evidence", "e22");
    var governance = Path.Combine(root, "release", "governance");
    Directory.CreateDirectory(governance);

    var files = new[]
    {
        Path.Combine(governance, "aipc-self-governance.aipl"),
        Path.Combine(governance, "release-policies.json"),
        Path.Combine(governance, "release-node-integration.json"),
        Path.Combine(evidence, "governed-release-trace.json"),
        Path.Combine(evidence, "denied-unauthorized-change.json"),
        Path.Combine(evidence, "secure-update-rings.json"),
        Path.Combine(evidence, "break-glass-closure.json"),
        Path.Combine(evidence, "independent-build-attestation.json"),
        Path.Combine(evidence, "policy-matrix.json"),
        Path.Combine(evidence, "targeted-tests.json"),
    };
    var hashes = files.ToDictionary(
        x => Path.GetRelativePath(root, x).Replace('\\', '/'),
        x => "sha256:" + Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(x))),
        StringComparer.Ordinal);
    var payload = new
    {
        schemaVersion = "aipc.governed-release-payload.v2",
        charter = "aipc-reference-release",
        node = "release-node",
        artifacts = hashes,
        immutableEvidence = true,
    };
    var payloadSha256 = CanonicalJson.Sha256Prefixed(payload);
    var releaseSignatures = PqcCrypto.SignEnvelope(ReleaseDomain, ReleaseSignatureSchemaVersion, payloadSha256, releaseBundle, requiredAlgs);
    var selfTrust = PqcCrypto.ToTrustStore(releaseBundle, requiredAlgs);
    if (!PqcCrypto.VerifyEnvelope(ReleaseDomain, ReleaseSignatureSchemaVersion, payloadSha256, releaseSignatures, selfTrust, ReleaseIssuerId))
    {
        throw new InvalidOperationException("Release PQC signature self-verification failed.");
    }

    var releaseEnvelope = new
    {
        schemaVersion = ReleaseSignatureSchemaVersion,
        issuerId = ReleaseIssuerId,
        requiredAlgs,
        payloadSha256,
        payload,
        releaseSignatures,
        sameHostReferenceOnly = true,
        productionCertification = false,
        privateKeysEmbedded = false,
    };
    File.WriteAllText(Path.Combine(governance, "release-signature.json"), JsonSerializer.Serialize(releaseEnvelope, PqcJson.Options) + Environment.NewLine);
    Console.WriteLine("PQC release signature created (awaiting separate attest-independent step)");
    return 0;
}

int CmdAttestIndependent(string[] rest)
{
    var releaseTrustPath = ExtractFlag(rest, "--release-trust-store");
    var positional = StripFlag(rest, "--release-trust-store");
    if (positional.Count != 2 || string.IsNullOrWhiteSpace(releaseTrustPath))
    {
        Console.Error.WriteLine("Usage: attest-independent <repo-root> <independent-key-bundle-path> --release-trust-store <release-trust-store.json>");
        return 2;
    }

    var root = Path.GetFullPath(positional[0]);
    var independentKeyPath = Path.GetFullPath(positional[1]);
    var resolvedReleaseTrust = Path.GetFullPath(releaseTrustPath);
    if (!File.Exists(independentKeyPath))
    {
        throw new FileNotFoundException($"Independent attestation key bundle does not exist (never auto-generated; run keygen-independent in a separate step): {independentKeyPath}", independentKeyPath);
    }
    if (!File.Exists(resolvedReleaseTrust))
    {
        throw new FileNotFoundException($"Release trust store is required for pinning: {resolvedReleaseTrust}", resolvedReleaseTrust);
    }

    var governance = Path.Combine(root, "release", "governance");
    var evidence = Path.Combine(root, "release", "evidence", "e22");
    var releaseSignaturePath = Path.Combine(governance, "release-signature.json");
    if (!File.Exists(releaseSignaturePath))
    {
        throw new FileNotFoundException($"Release signature stage output is missing; run sign-release first: {releaseSignaturePath}", releaseSignaturePath);
    }

    var releaseTrust = JsonSerializer.Deserialize<PqcTrustStore>(File.ReadAllText(resolvedReleaseTrust), PqcJson.Options)
        ?? throw new InvalidOperationException("Invalid release trust store.");
    using var releaseDoc = JsonDocument.Parse(File.ReadAllBytes(releaseSignaturePath));
    var rootElement = releaseDoc.RootElement;
    if (!string.Equals(rootElement.GetProperty("schemaVersion").GetString(), ReleaseSignatureSchemaVersion, StringComparison.Ordinal))
    {
        throw new InvalidOperationException("Unsupported release-signature schemaVersion.");
    }

    var payloadElement = rootElement.GetProperty("payload");
    var declaredPayloadSha256 = rootElement.GetProperty("payloadSha256").GetString() ?? string.Empty;
    var actualPayloadSha256 = CanonicalJson.Sha256Prefixed(payloadElement);
    if (!FixedAsciiEqual(actualPayloadSha256, declaredPayloadSha256))
    {
        throw new InvalidOperationException("Release payload digest mismatch.");
    }

    var releaseSigs = JsonSerializer.Deserialize<PqcSignatureEntry[]>(rootElement.GetProperty("releaseSignatures").GetRawText(), PqcJson.Options);
    if (!HasAllRequiredAlgs(releaseTrust)
        || !PqcCrypto.VerifyEnvelope(ReleaseDomain, ReleaseSignatureSchemaVersion, declaredPayloadSha256, releaseSigs, releaseTrust, ReleaseIssuerId))
    {
        throw new InvalidOperationException("Release signature verification against external trust store failed.");
    }

    var independentBundle = JsonSerializer.Deserialize<PqcKeyBundle>(File.ReadAllText(independentKeyPath), PqcJson.Options)
        ?? throw new InvalidOperationException("Invalid independent attestation PQC key bundle.");
    var releasePubSet = releaseTrust.Keys.Select(k => k.PublicKey).ToHashSet(StringComparer.OrdinalIgnoreCase);
    if (independentBundle.Keys.Any(k => releasePubSet.Contains(k.PublicKeyHex)))
    {
        throw new InvalidOperationException("Independent attestation keys must be cryptographically distinct from release keys.");
    }

    var attestationDigest = CanonicalJson.Sha256Prefixed(new
    {
        payloadSha256 = declaredPayloadSha256,
        releaseSignatures = releaseSigs,
    });
    var independentSignatures = PqcCrypto.SignEnvelope(IndependentDomain, BuildChainSchemaVersion, attestationDigest, independentBundle, requiredAlgs);
    var independentTrust = PqcCrypto.ToTrustStore(independentBundle, requiredAlgs);
    if (!PqcCrypto.VerifyEnvelope(IndependentDomain, BuildChainSchemaVersion, attestationDigest, independentSignatures, independentTrust, IndependentIssuerId))
    {
        throw new InvalidOperationException("Independent attestation signature self-verification failed.");
    }

    var chain = new
    {
        schemaVersion = BuildChainSchemaVersion,
        issuerId = ReleaseIssuerId,
        requiredAlgs,
        payloadSha256 = declaredPayloadSha256,
        payload = payloadElement,
        releaseSignatures = releaseSigs,
        independentAttestation = new
        {
            verifierId = IndependentIssuerId,
            requiredAlgs,
            attestationDigest,
            signatures = independentSignatures,
            verified = true,
            sameHostReferenceOnly = true,
            productionCertification = false,
            independentKeyAutoGenerated = false,
        },
        sameHostReferenceOnly = true,
        productionCertification = false,
        privateKeysEmbedded = false,
        limitations = new[]
        {
            "Same-host reference build-chain attestation validates separated release/verifier PQC steps (ML-DSA-65 + SLH-DSA-SHA2-128s) and cryptographic binding; it does not constitute independent production infrastructure custody or production certification (sameHostReferenceOnly=true, productionCertification=false)."
        },
    };
    var json = JsonSerializer.Serialize(chain, PqcJson.Options) + Environment.NewLine;
    Directory.CreateDirectory(evidence);
    File.WriteAllText(Path.Combine(governance, "signed-build-chain.json"), json);
    File.WriteAllText(Path.Combine(evidence, "signed-provenance.json"), json);
    Console.WriteLine("Signed build chain: separated release and independent-role PQC signatures verified");
    return 0;
}

int CmdVerify(string[] rest)
{
    var combinedPath = ExtractFlag(rest, "--trust-store");
    var releaseTrustPath = ExtractFlag(rest, "--release-trust-store");
    var indTrustPath = ExtractFlag(rest, "--independent-trust-store");
    var repoRoot = ExtractFlag(rest, "--repo-root");
    var positional = StripFlags(rest, "--trust-store", "--release-trust-store", "--independent-trust-store", "--repo-root");
    if (positional.Count != 1)
    {
        Console.Error.WriteLine(Usage());
        return 2;
    }

    PqcTrustStore? releaseTrust = null;
    PqcTrustStore? indTrust = null;
    if (!string.IsNullOrWhiteSpace(combinedPath))
    {
        var full = Path.GetFullPath(combinedPath);
        if (!File.Exists(full)) { Console.Error.WriteLine($"Trust store missing: {full}"); return 1; }
        var combined = JsonSerializer.Deserialize<PqcTrustStore>(File.ReadAllText(full), PqcJson.Options);
        releaseTrust = combined;
        indTrust = combined;
    }
    if (!string.IsNullOrWhiteSpace(releaseTrustPath))
    {
        var full = Path.GetFullPath(releaseTrustPath);
        if (!File.Exists(full)) { Console.Error.WriteLine($"Release trust store missing: {full}"); return 1; }
        releaseTrust = JsonSerializer.Deserialize<PqcTrustStore>(File.ReadAllText(full), PqcJson.Options);
    }
    if (!string.IsNullOrWhiteSpace(indTrustPath))
    {
        var full = Path.GetFullPath(indTrustPath);
        if (!File.Exists(full)) { Console.Error.WriteLine($"Independent trust store missing: {full}"); return 1; }
        indTrust = JsonSerializer.Deserialize<PqcTrustStore>(File.ReadAllText(full), PqcJson.Options);
    }

    if (releaseTrust is null || indTrust is null || !HasAllRequiredAlgs(releaseTrust) || !HasAllRequiredAlgs(indTrust))
    {
        Console.WriteLine(JsonSerializer.Serialize(new { verified = false, reason = "pinned_trust_store_required" }, PqcJson.Options));
        return 1;
    }

    using var doc = JsonDocument.Parse(File.ReadAllBytes(Path.GetFullPath(positional[0])));
    var rootEl = doc.RootElement;
    if (!string.Equals(rootEl.GetProperty("schemaVersion").GetString(), BuildChainSchemaVersion, StringComparison.Ordinal))
    {
        Console.WriteLine(JsonSerializer.Serialize(new { verified = false, reason = "unsupported_schema_version" }, PqcJson.Options));
        return 1;
    }

    var declaredPayloadSha256 = rootEl.GetProperty("payloadSha256").GetString() ?? string.Empty;
    var actualPayloadSha256 = CanonicalJson.Sha256Prefixed(rootEl.GetProperty("payload"));
    var releaseSigs = JsonSerializer.Deserialize<PqcSignatureEntry[]>(rootEl.GetProperty("releaseSignatures").GetRawText(), PqcJson.Options);

    var indSection = rootEl.GetProperty("independentAttestation");
    var declaredAttDigest = indSection.GetProperty("attestationDigest").GetString() ?? string.Empty;
    var actualAttDigest = CanonicalJson.Sha256Prefixed(new
    {
        payloadSha256 = actualPayloadSha256,
        releaseSignatures = releaseSigs,
    });
    var indSigs = JsonSerializer.Deserialize<PqcSignatureEntry[]>(indSection.GetProperty("signatures").GetRawText(), PqcJson.Options);

    var releaseOk = FixedAsciiEqual(actualPayloadSha256, declaredPayloadSha256)
        && PqcCrypto.VerifyEnvelope(ReleaseDomain, ReleaseSignatureSchemaVersion, declaredPayloadSha256, releaseSigs, releaseTrust, ReleaseIssuerId);
    var indOk = FixedAsciiEqual(actualAttDigest, declaredAttDigest)
        && PqcCrypto.VerifyEnvelope(IndependentDomain, BuildChainSchemaVersion, declaredAttDigest, indSigs, indTrust, IndependentIssuerId);

    // A valid signature over a list of hashes says nothing about the files unless they are
    // hashed again: with --repo-root every listed artifact must exist and match.
    var mismatched = new List<string>();
    bool? artifactsOk = null;
    if (!string.IsNullOrWhiteSpace(repoRoot))
    {
        var root = Path.GetFullPath(repoRoot);
        foreach (var artifact in rootEl.GetProperty("payload").GetProperty("artifacts").EnumerateObject())
        {
            var path = Path.GetFullPath(Path.Combine(root, artifact.Name));
            var inside = path.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.Ordinal);
            var actual = inside && File.Exists(path)
                ? "sha256:" + Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)))
                : string.Empty;
            if (!FixedAsciiEqual(actual, artifact.Value.GetString() ?? "missing")) mismatched.Add(artifact.Name);
        }
        artifactsOk = mismatched.Count == 0;
    }

    var verified = releaseOk && indOk && artifactsOk != false;
    Console.WriteLine(JsonSerializer.Serialize(new { verified, releaseOk, independentOk = indOk, artifactsChecked = artifactsOk is not null, mismatchedArtifacts = mismatched, requiredAlgs }, PqcJson.Options));
    return verified ? 0 : 1;
}

bool HasAllRequiredAlgs(PqcTrustStore store)
    => requiredAlgs.All(a => store.RequiredAlgs.Contains(a, StringComparer.Ordinal));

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
    => StripFlags(input, flag);

static List<string> StripFlags(string[] input, params string[] flags)
{
    var flagSet = new HashSet<string>(flags, StringComparer.Ordinal);
    var list = new List<string>();
    for (var i = 0; i < input.Length; i++)
    {
        if (flagSet.Contains(input[i]) && i + 1 < input.Length) { i++; continue; }
        list.Add(input[i]);
    }
    return list;
}
