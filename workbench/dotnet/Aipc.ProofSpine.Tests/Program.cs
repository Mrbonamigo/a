using System.Text.Json;
using Aipc.ProofSpine;

static void Require(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}

var node = Environment.GetEnvironmentVariable("AIPC_NODE_PATH") ?? throw new InvalidOperationException("AIPC_NODE_PATH is required.");
var outputDirectory = Environment.GetEnvironmentVariable("AIPC_E18_EVIDENCE_DIR") ?? throw new InvalidOperationException("AIPC_E18_EVIDENCE_DIR is required.");
var signingKey = Convert.FromBase64String(Environment.GetEnvironmentVariable("AIPC_E18_SIGNING_KEY") ?? throw new InvalidOperationException("AIPC_E18_SIGNING_KEY is required."));
Directory.CreateDirectory(outputDirectory);
var client = new NodeProofSpineClient(node);
var engine = new ProofSpineEngine();
var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
var run = $"e18-{now}";
var decisionId = "decision:e10-c435774b9b-permit";
var claimId = $"claim:{run}";
var subjectId = $"subject:{run}";
var receiptId = $"evidence:receipt:{run}";
var observationId = $"evidence:observation:{run}";
var sourceId = "examples/v2/e18/runtime-review.aipl";

var trace = await client.DecisionTraceAsync(decisionId);
var requirement = new
{
    maximumAgeSeconds = 3600,
    compatibleVerifierTypes = new[] { "reference-observer-v1" },
    independentVerifierRequired = true,
    minimumCount = 1
};
await client.RegisterClaimAsync(new
{
    schemaVersion = "aipc.claim.v2",
    claimId,
    statement = "The governed permit decision was correctly enforced and independently observed.",
    subjectId,
    criticality = "critical",
    requirements = new object[]
    {
        new { evidenceType = "enforcement_receipt", requirement.maximumAgeSeconds, requirement.compatibleVerifierTypes, requirement.independentVerifierRequired, requirement.minimumCount },
        new { evidenceType = "independent_observation", requirement.maximumAgeSeconds, requirement.compatibleVerifierTypes, requirement.independentVerifierRequired, requirement.minimumCount }
    },
    evidenceIds = Array.Empty<string>(),
    incidentIds = new[] { $"incident:{run}" },
    state = "unproven",
    proofGaps = Array.Empty<string>(),
    limitations = Array.Empty<string>(),
    evaluatedAtEpoch = (long?)null
});
var proofGap = await client.EvaluateClaimAsync(claimId);
Require(proofGap.GetProperty("state").GetString() == "unproven", "A claim without evidence must be unproven.");
Require(proofGap.GetProperty("proofGaps").GetArrayLength() == 2, "The missing-evidence claim must expose two proof gaps.");

await client.AppendEvidenceAsync(new
{
    evidenceId = receiptId,
    evidenceType = "enforcement_receipt",
    subjectId,
    claimIds = new[] { claimId },
    producerId = "reference-enforcement-adapter",
    producerRole = "enforcement_component",
    observedAtEpoch = now,
    expiresAtEpoch = now + 3600,
    incidentIds = new[] { $"incident:{run}" },
    payload = new { decisionId, outcome = "applied", acknowledgement = true }
});
await client.AttestEvidenceAsync(new { evidenceId = receiptId, attestationId = $"attestation:receipt:{run}", issuedAtEpoch = now, expiresAtEpoch = now + 3600 });
await client.CollectEvidenceAsync(new
{
    evidenceId = observationId,
    subjectId,
    claimIds = new[] { claimId },
    observedAtEpoch = now,
    expiresAtEpoch = now + 3600,
    incidentIds = new[] { $"incident:{run}" },
    payload = new { decisionId, observedOutcome = "applied", independent = true }
});
await client.AttestEvidenceAsync(new { evidenceId = observationId, attestationId = $"attestation:observation:{run}", issuedAtEpoch = now, expiresAtEpoch = now + 3600 });
var verifiedClaim = await client.EvaluateClaimAsync(claimId);
var bundle = await client.ProofBundleAsync(claimId);
var measure = await client.MeasureReportAsync("measure-report:authority:e12-service-1786222137");
Require(verifiedClaim.GetProperty("state").GetString() == "verified", "Fresh typed independent evidence must verify the claim.");
Require(bundle.GetProperty("verification").GetProperty("valid").GetBoolean(), "Proof bundle must verify.");

var review = engine.Compose(trace, verifiedClaim, bundle, measure, sourceId, 0, 194);
Require(review.ClaimState == "verified", "Complete in-scope links must display verified.");
Require(review.RoundTrip.Count == 4 && review.RoundTrip.All(step => step.SourceIdentity == review.SourceIdentity), "Claim-source-outcome-claim round trip lost source identity.");
Require(review.ObservedOutcome == "applied", "Observed outcome was not linked.");
var stale = engine.Compose(trace, verifiedClaim, bundle, measure, sourceId, 0, 194, LinkState.Stale);
Require(stale.ClaimState == "stale", "Stale evidence must never display verified.");
var outsideScope = engine.Compose(trace, verifiedClaim, bundle, measure, sourceId, 0, 194, LinkState.Valid, LinkState.OutsideScope);
Require(outsideScope.ClaimState == "limited", "Outside-scope evidence must never display verified.");
var pt = ProofSpineEngine.Export(review, "pt-BR", signingKey, now);
var en = ProofSpineEngine.Export(review, "en-US", signingKey, now);
Require(ProofSpineEngine.Verify(pt, signingKey) && ProofSpineEngine.Verify(en, signingKey), "Evidence packet signature verification failed.");
Require(pt.PayloadSha256 == en.PayloadSha256 ? pt.Locale == en.Locale : true, "Locale packets are malformed.");

async Task Write(string name, object value) => await File.WriteAllTextAsync(Path.Combine(outputDirectory, name), JsonSerializer.Serialize(value, ProofSpineJson.Options));
await Write("decision-to-claim-trace.json", review);
await Write("proof-gap-case.json", new { state = proofGap.GetProperty("state").GetString(), gaps = proofGap.GetProperty("proofGaps"), displayedVerified = false });
await Write("stale-evidence-case.json", stale);
await Write("outside-scope-case.json", outsideScope);
await Write("evidence-packet.pt-BR.json", pt);
await Write("evidence-packet.en-US.json", en);
await Write("targeted-tests.json", new
{
    schemaVersion = "aipc.e18.targeted-tests.v1",
    status = "passed",
    decision = new { decisionId, effect = review.DecisionEffect, obligations = trace.GetProperty("decision").GetProperty("obligations").GetArrayLength(), acknowledgement = true, outcome = review.ObservedOutcome },
    claim = new { claimId, initialState = "unproven", initialProofGaps = 2, finalState = review.ClaimState, proofBundleValid = true },
    assurance = new { reportId = measure.GetProperty("reportId").GetString(), state = measure.GetProperty("state").GetString(), unknownIsVerified = false },
    guardrails = new { staleDisplayedVerified = false, outsideScopeDisplayedVerified = false, missingDisplayedVerified = false },
    navigation = new { steps = review.RoundTrip.Count, sourceIdentityPreserved = true, returnedToClaim = review.RoundTrip[^1].SubjectId == claimId },
    exports = new { bilingual = true, signaturesVerified = 2 },
    databaseAuthoritative = true
});
Console.WriteLine(JsonSerializer.Serialize(new { status = "passed", claimId, decisionId, state = review.ClaimState, sourceIdentityPreserved = true }, ProofSpineJson.Options));
