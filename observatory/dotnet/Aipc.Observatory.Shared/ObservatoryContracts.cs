using System.Security.Cryptography;
using System.Text;
using Aipc.Crypto.Pqc;

namespace Aipc.Observatory.Shared;

public sealed record ObservatoryRoute(string Id, string Path, string LabelPtBr, string LabelEnUs, bool ReadOnly, string[] RequiredFields);
public sealed record PartnerProfile(string Id, string[] AllowedRoutes, string[] AllowedFields, string[] RedactedFields);
public sealed record ObservatorySnapshot(
    string SchemaVersion,
    long IssuedAtEpoch,
    long ExpiresAtEpoch,
    string ProfileId,
    IReadOnlyDictionary<string, object> Payload,
    string PayloadSha256,
    IReadOnlyList<PqcSignatureEntry> Signatures);
public sealed record SessionPolicy(bool HttpOnly, bool Secure, string SameSite, int IdleMinutes, int AbsoluteMinutes, bool Rotation, bool BrowserSecretsAllowed);

public static class ObservatoryContract
{
    public const string SnapshotSchemaVersion = "aipc.observatory-snapshot.v3";
    public const string SnapshotDomain = "aipc.observatory-snapshot.v3";
    public const string SnapshotIssuerId = "aipc-observatory-authority";
    public static readonly IReadOnlyList<string> RequiredAlgorithms =
    [
        PqcCrypto.AlgEcdsaP384Sha384,
        PqcCrypto.AlgMlDsa65,
    ];

    public static ObservatoryRoute[] Routes =>
    [
        new("overview", "/overview", "Visão operacional", "Operational overview", true, ["nodeHealth", "activeCharters", "claimState"]),
        new("authority", "/authority", "Snapshot de autoridade", "Authority snapshot", true, ["paths", "blastRadius", "bypasses"]),
        new("claims", "/claims", "Claim Ledger", "Claim Ledger", true, ["claims", "freshness", "limitations"]),
        new("decisions", "/decisions", "Revisão de decisões", "Decision review", true, ["reasons", "obligations", "acknowledgements", "outcomes"]),
        new("approvals", "/approvals", "Approvals explícitos", "Explicit approvals", true, ["workflow", "role", "status"]),
        new("incidents", "/incidents", "Incidentes", "Incidents", true, ["timeline", "affectedScope", "redress", "closure"]),
        new("conformance", "/conformance", "Conformance", "Conformance", true, ["profile", "buildHash", "result", "limitations"]),
        new("snapshot", "/snapshot", "Snapshot offline", "Offline snapshot", true, ["signature", "expiry", "payload"])
    ];

    public static SessionPolicy SecureSession => new(true, true, "Strict", 15, 480, true, false);

    public static IReadOnlyDictionary<string, object> Redact(IReadOnlyDictionary<string, object> source, PartnerProfile profile)
    {
        var allowed = new Dictionary<string, object>();
        foreach (var field in profile.AllowedFields)
        {
            if (source.TryGetValue(field, out var value)) allowed[field] = value;
        }
        foreach (var field in profile.RedactedFields) allowed.Remove(field);
        return allowed;
    }

    public static ObservatorySnapshot Sign(
        IReadOnlyDictionary<string, object> payload,
        PartnerProfile profile,
        long issued,
        long expires,
        PqcKeyBundle signingBundle)
    {
        var payloadSha256 = CanonicalJson.Sha256Prefixed(payload);
        var bindingSha256 = CanonicalJson.Sha256Prefixed(new
        {
            profileId = profile.Id,
            issuedAtEpoch = issued,
            expiresAtEpoch = expires,
            payloadSha256,
        });
        var signatures = PqcCrypto.SignEnvelope(
            SnapshotDomain,
            SnapshotSchemaVersion,
            bindingSha256,
            signingBundle,
            RequiredAlgorithms);
        return new(SnapshotSchemaVersion, issued, expires, profile.Id, payload, payloadSha256, signatures);
    }

    public static bool Verify(ObservatorySnapshot? snapshot, PqcTrustStore? pinnedTrustStore, long now)
    {
        if (snapshot is null
            || pinnedTrustStore is null
            || !string.Equals(snapshot.SchemaVersion, SnapshotSchemaVersion, StringComparison.Ordinal)
            || snapshot.IssuedAtEpoch > snapshot.ExpiresAtEpoch
            || now > snapshot.ExpiresAtEpoch)
        {
            return false;
        }

        // Fail closed unless the pinned trust store enforces every required hybrid PQC algorithm.
        var required = new HashSet<string>(pinnedTrustStore.RequiredAlgs, StringComparer.Ordinal);
        if (!RequiredAlgorithms.All(required.Contains))
        {
            return false;
        }

        var actualHash = CanonicalJson.Sha256Prefixed(snapshot.Payload);
        if (!FixedAsciiEqual(actualHash, snapshot.PayloadSha256))
        {
            return false;
        }

        var bindingSha256 = CanonicalJson.Sha256Prefixed(new
        {
            profileId = snapshot.ProfileId,
            issuedAtEpoch = snapshot.IssuedAtEpoch,
            expiresAtEpoch = snapshot.ExpiresAtEpoch,
            payloadSha256 = snapshot.PayloadSha256,
        });
        return PqcCrypto.VerifyEnvelope(
            SnapshotDomain,
            snapshot.SchemaVersion,
            bindingSha256,
            snapshot.Signatures,
            pinnedTrustStore,
            SnapshotIssuerId);
    }

    private static bool FixedAsciiEqual(string a, string b)
    {
        if (a is null || b is null) return false;
        var ab = Encoding.ASCII.GetBytes(a);
        var bb = Encoding.ASCII.GetBytes(b);
        return ab.Length == bb.Length && CryptographicOperations.FixedTimeEquals(ab, bb);
    }
}
