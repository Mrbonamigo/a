using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Aipc.ProofSpine;

public sealed class ProofSpineEngine
{
    public ProofSpineReview Compose(
        JsonElement decisionTrace,
        JsonElement claim,
        JsonElement proofBundle,
        JsonElement measureReport,
        string sourceId,
        int sourceStart,
        int sourceEnd,
        LinkState freshness = LinkState.Valid,
        LinkState scope = LinkState.Valid)
    {
        var source = decisionTrace.GetProperty("sourceIdentity");
        var decision = decisionTrace.GetProperty("decision");
        var enforcement = decisionTrace.TryGetProperty("enforcement", out var value) && value.ValueKind != JsonValueKind.Null ? value : default;
        var identity = new SourceIdentity(sourceId, sourceStart, sourceEnd, source.GetProperty("policyHash").GetString()!);
        var decisionId = decision.GetProperty("decisionId").GetString()!;
        var claimId = claim.GetProperty("claimId").GetString()!;
        var claimState = claim.GetProperty("state").GetString()!;
        var proofValid = proofBundle.TryGetProperty("verification", out var verification) && verification.GetProperty("valid").GetBoolean();
        var observedOutcome = enforcement.ValueKind == JsonValueKind.Object && enforcement.TryGetProperty("outcome", out var outcomeValue)
            ? outcomeValue.GetString()!
            : "missing";
        var hasOutcome = observedOutcome != "missing";
        var measureState = measureReport.GetProperty("state").GetString()!;
        var links = new List<ReviewLink>
        {
            new("source_policy", sourceId, "Source policy", LinkState.Valid, identity, $"range {sourceStart}..{sourceEnd}"),
            new("decision", decisionId, "Signed decision", LinkState.Valid, identity, decision.GetProperty("effect").GetString()!),
            new("observed_outcome", decisionId, "Observed outcome", hasOutcome ? LinkState.Valid : LinkState.Missing, identity, observedOutcome),
            new("proof_bundle", claimId, "Proof bundle", proofValid ? LinkState.Valid : LinkState.Missing, identity, proofValid ? "signature and chain valid" : "bundle invalid"),
            new("evidence_freshness", claimId, "Evidence freshness", freshness, identity, freshness.ToString()),
            new("scope", claimId, "Evidence scope", scope, identity, scope.ToString()),
            new("measure", measureReport.GetProperty("reportId").GetString()!, "Governance measure", LinkState.Valid, identity, measureState)
        };
        var effectiveState = EffectiveClaimState(claimState, links);
        var orphans = new List<OrphanFinding>();
        if (!hasOutcome) orphans.Add(new("control_orphan", decisionId, "Decision has no observed enforcement point."));
        if (!proofValid) orphans.Add(new("evidence_orphan", claimId, "Claim has no valid proof bundle."));
        var roundTrip = new[]
        {
            new NavigationStep("claim", claimId, identity),
            new NavigationStep("source_policy", sourceId, identity),
            new NavigationStep("observed_outcome", decisionId, identity),
            new NavigationStep("claim", claimId, identity)
        };
        if (roundTrip.Any(step => step.SourceIdentity != identity)) throw new InvalidOperationException("Source identity was lost during navigation.");
        return new("aipc.proof-spine-review.v2", claimId, claim.GetProperty("statement").GetString()!, effectiveState,
            decisionId, decision.GetProperty("effect").GetString()!, observedOutcome, identity, links, roundTrip, orphans,
            decisionTrace.Clone(), claim.Clone(), proofBundle.Clone(), measureReport.Clone());
    }

    public static string EffectiveClaimState(string nodeState, IEnumerable<ReviewLink> requiredLinks)
    {
        var states = requiredLinks.Select(link => link.State).ToArray();
        if (states.Contains(LinkState.Missing)) return "unproven";
        if (states.Contains(LinkState.Stale)) return "stale";
        if (states.Contains(LinkState.OutsideScope)) return "limited";
        return nodeState == "verified" ? "verified" : nodeState;
    }

    public static BilingualEvidencePacket Export(ProofSpineReview review, string locale, byte[] signingKey, long epoch)
    {
        var normalizedLocale = locale == "pt-BR" ? "pt-BR" : "en-US";
        var labels = normalizedLocale == "pt-BR"
            ? new[] { "Pacote de evidência", "Claim", "Policy de origem", "Outcome observado" }
            : new[] { "Evidence packet", "Claim", "Source policy", "Observed outcome" };
        var unsigned = new { schemaVersion = "aipc.evidence-packet.v2", locale = normalizedLocale, review, exportedAtEpoch = epoch };
        var payload = JsonSerializer.Serialize(unsigned, ProofSpineJson.Options);
        var hash = "sha256:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(payload))).ToLowerInvariant();
        var signature = "hmac-sha256:" + Convert.ToHexString(HMACSHA256.HashData(signingKey, Encoding.UTF8.GetBytes(hash))).ToLowerInvariant();
        return new("aipc.evidence-packet.v2", normalizedLocale, labels[0], labels[1], labels[2], labels[3], review, epoch, hash, signature);
    }

    public static bool Verify(BilingualEvidencePacket packet, byte[] signingKey)
    {
        var expected = "hmac-sha256:" + Convert.ToHexString(HMACSHA256.HashData(signingKey, Encoding.UTF8.GetBytes(packet.PayloadSha256))).ToLowerInvariant();
        return CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(expected), Encoding.ASCII.GetBytes(packet.Signature));
    }
}
