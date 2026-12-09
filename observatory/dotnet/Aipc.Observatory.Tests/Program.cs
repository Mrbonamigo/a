using System.Text.Json;
using Aipc.Crypto.Pqc;
using Aipc.Observatory.Shared;

if (args.Length != 1) throw new ArgumentException("Repository root is required.");
var root = Path.GetFullPath(args[0]);
var evidence = Path.Combine(root, "release", "evidence", "e20");
var runtimeSecrets = Environment.GetEnvironmentVariable("AIPC_SECRETS_DIR")
    ?? (Environment.GetEnvironmentVariable("AIPC_RUNTIME_DIR") is { Length: > 0 } rt
        ? Path.Combine(rt, "secrets")
        : Path.Combine(Directory.GetParent(root)!.FullName, ".runtime", "secrets"));
Directory.CreateDirectory(evidence);
Directory.CreateDirectory(runtimeSecrets);

var checks = new List<object>();
void Check(string id, bool passed, object? detail = null)
{
    checks.Add(new { id, passed, detail });
    if (!passed) throw new InvalidOperationException($"E20 check failed: {id}");
}

var routes = ObservatoryContract.Routes;
Check("routes.count", routes.Length == 8, routes.Length);
Check("routes.unique", routes.Select(x => x.Id).Distinct().Count() == routes.Length);
Check("routes.read-only", routes.All(x => x.ReadOnly));
Check("routes.pt-br", routes.All(x => !string.IsNullOrWhiteSpace(x.LabelPtBr)));
Check("routes.en-us", routes.All(x => !string.IsNullOrWhiteSpace(x.LabelEnUs)));
Check("routes.paths", routes.All(x => x.Path == "/" + x.Id));
Check("routes.fields", routes.All(x => x.RequiredFields.Length >= 3));

var institutional = new PartnerProfile("institutional-review", routes.Select(x => x.Id).ToArray(),
    ["nodeHealth", "activeCharters", "claimState", "claims", "freshness", "limitations", "reasons", "obligations", "acknowledgements", "outcomes", "timeline", "affectedScope", "redress", "closure", "profile", "result", "buildHash"],
    ["secret", "connectorCredential", "personalData"]);
var partner = new PartnerProfile("design-partner", ["overview", "authority", "claims", "decisions", "incidents", "conformance", "snapshot"],
    ["nodeHealth", "claimState", "freshness", "limitations", "reasons", "obligations", "outcomes", "affectedScope", "redress", "profile", "result"],
    ["principal", "secret", "connectorCredential", "personalData", "internalOwner"]);
var source = new Dictionary<string, object> { ["nodeHealth"] = "READY", ["claimState"] = "limited", ["secret"] = "must-not-escape", ["internalOwner"] = "private", ["limitations"] = "reference snapshot" };
var redacted = ObservatoryContract.Redact(source, partner);
Check("partner.approvals-hidden", !partner.AllowedRoutes.Contains("approvals"));
Check("partner.allowed-fields", redacted.Keys.All(partner.AllowedFields.Contains));
Check("partner.secret-redacted", !redacted.ContainsKey("secret"));
Check("partner.owner-redacted", !redacted.ContainsKey("internalOwner"));
Check("partner.useful-data", redacted.ContainsKey("nodeHealth") && redacted.ContainsKey("limitations"));

var keyPath = Path.Combine(runtimeSecrets, "aipc-e20-observatory.pqc.json");
PqcKeyBundle signingBundle;
if (File.Exists(keyPath))
{
    signingBundle = JsonSerializer.Deserialize<PqcKeyBundle>(File.ReadAllText(keyPath), PqcJson.Options)
        ?? throw new InvalidOperationException("Failed to deserialize E20 PQC key bundle.");
}
else
{
    signingBundle = PqcCrypto.GenerateKeyBundle(
        ObservatoryContract.SnapshotIssuerId,
        "e20-observatory-hybrid-1",
        ObservatoryContract.RequiredAlgorithms);
    File.WriteAllText(keyPath, JsonSerializer.Serialize(signingBundle, PqcJson.Options) + Environment.NewLine);
}

var pinnedTrustStore = PqcCrypto.ToTrustStore(signingBundle, ObservatoryContract.RequiredAlgorithms);
var trustStoreJson = JsonSerializer.Serialize(pinnedTrustStore, PqcJson.Options) + Environment.NewLine;
File.WriteAllText(Path.Combine(root, "observatory", "dotnet", "Aipc.Observatory.Browser", "wwwroot", "trust-store.json"), trustStoreJson);
File.WriteAllText(Path.Combine(evidence, "trust-store.json"), trustStoreJson);
if (Directory.Exists(Path.Combine(root, "release", "observatory")))
{
    File.WriteAllText(Path.Combine(root, "release", "observatory", "trust-store.json"), trustStoreJson);
}

var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
var payload = new Dictionary<string, object>
{
    ["nodeHealth"] = "READY",
    ["claimState"] = "verified",
    ["freshnessSeconds"] = 120,
    ["limitations"] = "reference snapshot",
    ["summaryPtBr"] = "Visão operacional • verificação concluída com êxito",
};
var snapshot = ObservatoryContract.Sign(payload, institutional, now, now + 31536000, signingBundle);
var snapshotJson = JsonSerializer.Serialize(snapshot, PqcJson.Options) + Environment.NewLine;

// Roundtrip test proves Portuguese UTF-8 accents canonicalize identically after JSON deserialization.
var roundtripped = JsonSerializer.Deserialize<ObservatorySnapshot>(snapshotJson, PqcJson.Options)
    ?? throw new InvalidOperationException("Snapshot JSON failed roundtrip.");
Check("snapshot.schema-v3", snapshot.SchemaVersion == "aipc.observatory-snapshot.v3");
Check("snapshot.hybrid-sigs", snapshot.Signatures.Select(s => s.Alg).OrderBy(a => a).SequenceEqual(["ecdsa-p384-sha384", "ml-dsa-65"]));
Check("snapshot.ptbr-accents-preserve", !snapshotJson.Contains("\\u00", StringComparison.OrdinalIgnoreCase));
Check("snapshot.valid", ObservatoryContract.Verify(roundtripped, pinnedTrustStore, now));
Check("snapshot.expired", !ObservatoryContract.Verify(roundtripped, pinnedTrustStore, now + 31536001));

var tampered = roundtripped with { Payload = new Dictionary<string, object>(roundtripped.Payload) { ["claimState"] = "forged" } };
Check("snapshot.tamper-detected", !ObservatoryContract.Verify(tampered, pinnedTrustStore, now));

// Forged keypair outside pinned TrustStore must fail closed.
var rogueBundle = PqcCrypto.GenerateKeyBundle(
    ObservatoryContract.SnapshotIssuerId,
    "e20-observatory-hybrid-1",
    ObservatoryContract.RequiredAlgorithms);
var forgedKeySnapshot = ObservatoryContract.Sign(payload, institutional, now, now + 31536000, rogueBundle);
Check("snapshot.unpinned-forged-key-rejected", !ObservatoryContract.Verify(forgedKeySnapshot, pinnedTrustStore, now));

// Downgrade attack: stripping ml-dsa-65 or ecdsa-p384-sha384 must fail closed.
var strippedMlDsa = roundtripped with
{
    Signatures = roundtripped.Signatures.Where(s => s.Alg != PqcCrypto.AlgMlDsa65).ToArray(),
};
Check("snapshot.downgrade-mldsa-rejected", !ObservatoryContract.Verify(strippedMlDsa, pinnedTrustStore, now));

var strippedP384 = roundtripped with
{
    Signatures = roundtripped.Signatures.Where(s => s.Alg != PqcCrypto.AlgEcdsaP384Sha384).ToArray(),
};
Check("snapshot.downgrade-p384-rejected", !ObservatoryContract.Verify(strippedP384, pinnedTrustStore, now));

var session = ObservatoryContract.SecureSession;
Check("session.http-only", session.HttpOnly);
Check("session.secure", session.Secure);
Check("session.same-site", session.SameSite == "Strict");
Check("session.rotation", session.Rotation);
Check("session.no-browser-secrets", !session.BrowserSecretsAllowed);
Check("session.bounds", session.IdleMinutes == 15 && session.AbsoluteMinutes == 480);

var headersPath = Path.Combine(root, "observatory", "dotnet", "Aipc.Observatory.Browser", "wwwroot", "headers.json");
var headersText = File.ReadAllText(headersPath);
Check("headers.csp", headersText.Contains("Content-Security-Policy", StringComparison.Ordinal));
Check("headers.frame", headersText.Contains("X-Frame-Options", StringComparison.Ordinal));
Check("headers.referrer", headersText.Contains("Referrer-Policy", StringComparison.Ordinal));
Check("headers.permissions", headersText.Contains("Permissions-Policy", StringComparison.Ordinal));

var browserSource = File.ReadAllText(Path.Combine(root, "observatory", "dotnet", "Aipc.Observatory.Browser", "MainView.axaml.cs"));
var forbidden = new[] { "AWS_SECRET_ACCESS_KEY=", "OPENAI_API_KEY=", "Authorization: Bearer", "connectorCredential =" };
Check("browser.no-embedded-credential", forbidden.All(x => !browserSource.Contains(x, StringComparison.OrdinalIgnoreCase)));
Check("browser.snapshot-real-verification", browserSource.Contains("ObservatoryContract.Verify", StringComparison.Ordinal));
Check("browser.no-webcrypto-js", !browserSource.Contains("snapshotVerifier", StringComparison.Ordinal)
    && !File.Exists(Path.Combine(root, "observatory", "dotnet", "Aipc.Observatory.Browser", "wwwroot", "snapshotVerifier.js"))
    && !File.Exists(Path.Combine(root, "release", "observatory", "snapshotVerifier.js")));

File.WriteAllText(Path.Combine(evidence, "route-matrix.json"), JsonSerializer.Serialize(routes, PqcJson.Options) + Environment.NewLine);
File.WriteAllText(Path.Combine(evidence, "redaction-report.json"), JsonSerializer.Serialize(new { sourceFields = source.Keys, outputFields = redacted.Keys, redacted = partner.RedactedFields }, PqcJson.Options) + Environment.NewLine);
File.WriteAllText(Path.Combine(evidence, "partner-mode-test.json"), JsonSerializer.Serialize(new { institutional, partner, passed = true }, PqcJson.Options) + Environment.NewLine);
File.WriteAllText(Path.Combine(evidence, "snapshot-verification.json"), JsonSerializer.Serialize(new
{
    schemaVersion = "aipc.e20.snapshot-verification.v2",
    valid = true,
    expiredRejected = true,
    tamperRejected = true,
    forgedKeyRejected = true,
    downgradeRejected = true,
    ptBrAccentsCanonicalized = true,
    requiredAlgorithms = ObservatoryContract.RequiredAlgorithms,
    scheme = "Hybrid ECDSA-P384-SHA384 + ML-DSA-65 (BouncyCastle Managed C# + Pinned TrustStore)",
    privateKeyLocation = "external runtime secrets directory only (never embedded)",
}, PqcJson.Options) + Environment.NewLine);
File.WriteAllText(Path.Combine(evidence, "security-session-report.json"), JsonSerializer.Serialize(new { session, requiredHeaders = new[] { "CSP", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy" }, passed = true }, PqcJson.Options) + Environment.NewLine);
File.WriteAllText(Path.Combine(evidence, "targeted-tests.json"), JsonSerializer.Serialize(new { stage = "E20", passed = checks.Count, failed = 0, checks }, PqcJson.Options) + Environment.NewLine);
File.WriteAllText(Path.Combine(evidence, "signed-snapshot.json"), snapshotJson);
File.WriteAllText(Path.Combine(root, "observatory", "dotnet", "Aipc.Observatory.Browser", "wwwroot", "snapshot.json"), snapshotJson);
if (Directory.Exists(Path.Combine(root, "release", "observatory")))
{
    File.WriteAllText(Path.Combine(root, "release", "observatory", "snapshot.json"), snapshotJson);
}
Console.WriteLine($"E20 targeted checks: {checks.Count}/{checks.Count} green");
