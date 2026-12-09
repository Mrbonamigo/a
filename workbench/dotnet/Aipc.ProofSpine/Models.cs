using System.Text.Json;
using System.Text.Json.Serialization;

namespace Aipc.ProofSpine;

public enum LinkState { Valid, Missing, Stale, OutsideScope }

public sealed record SourceIdentity(string SourceId, int StartOffset, int EndOffset, string PolicyHash);

public sealed record ReviewLink(
    string Kind,
    string Id,
    string Label,
    LinkState State,
    SourceIdentity SourceIdentity,
    string Detail);

public sealed record NavigationStep(string Surface, string SubjectId, SourceIdentity SourceIdentity);

public sealed record OrphanFinding(string Kind, string SubjectId, string Reason);

public sealed record ProofSpineReview(
    string SchemaVersion,
    string ClaimId,
    string ClaimStatement,
    string ClaimState,
    string DecisionId,
    string DecisionEffect,
    string ObservedOutcome,
    SourceIdentity SourceIdentity,
    IReadOnlyList<ReviewLink> Links,
    IReadOnlyList<NavigationStep> RoundTrip,
    IReadOnlyList<OrphanFinding> Orphans,
    JsonElement DecisionTrace,
    JsonElement Claim,
    JsonElement ProofBundle,
    JsonElement MeasureReport);

public sealed record BilingualEvidencePacket(
    string SchemaVersion,
    string Locale,
    string Title,
    string ClaimLabel,
    string SourceLabel,
    string OutcomeLabel,
    ProofSpineReview Review,
    long ExportedAtEpoch,
    string PayloadSha256,
    string Signature);

public static class ProofSpineJson
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.SnakeCaseLower) }
    };
}
