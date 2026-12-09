using System.Text.Json;
using System.Text.Json.Serialization;

namespace Aipc.AuthorityCanvas;

public enum SemanticZoomTier { Overview, Clusters, Detail }
public enum PathMode { Consequence, Delegation, Bypass, All }
public enum ChangePlanState { Draft, Reviewed, Approved, Applied, RolledBack, Drifted }
public enum ChangeOperationKind { AddEdge, RemoveEdge }
public enum ScenarioKind { Normal, Boundary, Bad, Adversarial, Cascade }
public enum ScenarioStepKind { AddEdge, RemoveEdge, QueryBlastRadius, AdvanceTime, RevokeNode }

public sealed record NodeGraphEdge(string From, string To, string Kind, string? Capability);
public sealed record NodeAuthorityGraph(string SchemaVersion, IReadOnlyList<string> Nodes, IReadOnlyList<NodeGraphEdge> Edges);

public sealed record CanvasNode(
    string Id,
    string Label,
    double X,
    double Y,
    string SourceNodeId,
    bool Synthetic,
    long ValidFromEpoch,
    long ValidUntilEpoch);

public sealed record CanvasEdge(
    string Id,
    string From,
    string To,
    string Kind,
    string? Capability,
    long ValidFromEpoch,
    long ValidUntilEpoch);

public sealed record AuthorityCanvasGraph(
    string SchemaVersion,
    string SourceSchemaVersion,
    string SourceGraphHash,
    IReadOnlyList<CanvasNode> Nodes,
    IReadOnlyList<CanvasEdge> Edges);

public sealed record CanvasViewport(double CenterX, double CenterY, double Width, double Height, double Zoom)
{
    public CanvasViewport Pan(double worldDeltaX, double worldDeltaY) => this with { CenterX = CenterX + worldDeltaX, CenterY = CenterY + worldDeltaY };
    public CanvasViewport ZoomAt(double factor) => this with { Zoom = Math.Clamp(Zoom * factor, 0.03, 8) };
    public SemanticZoomTier Tier => Zoom switch { < 0.18 => SemanticZoomTier.Overview, < 0.75 => SemanticZoomTier.Clusters, _ => SemanticZoomTier.Detail };
}

public sealed record CanvasFrame(
    long Epoch,
    SemanticZoomTier Tier,
    IReadOnlyList<CanvasNode> Nodes,
    IReadOnlyList<CanvasEdge> Edges,
    int TotalActiveNodes,
    int TotalActiveEdges,
    string StateHash);

public sealed record AuthorityPath(PathMode Mode, string From, string To, IReadOnlyList<string> NodeIds, IReadOnlyList<string> EdgeIds, bool Found);
public sealed record BlastRadius(string RootId, IReadOnlyList<string> NodeIds, IReadOnlyList<string> ConsequenceIds, int MaximumDepth);
public sealed record BypassFinding(string EdgeId, string From, string To, string Reason);

public sealed record ChangeOperation(ChangeOperationKind Kind, NodeGraphEdge Edge);
public sealed record ChangeReviewRecord(string ActorId, string Role, bool Accepted, string Comment, long AtEpoch);
public sealed record ChangePlan(string Id, string BaseGraphHash, IReadOnlyList<ChangeOperation> Operations, string Rationale, string AuthorId, long CreatedAtEpoch);
public sealed record ChangeHistoryEvent(string Kind, string ActorId, long AtEpoch, string StateHash, string Detail);
public sealed record PowerDelta(IReadOnlyList<string> GainedConsequences, IReadOnlyList<string> LostConsequences);
public sealed record AppliedChangeResult(AuthorityCanvasGraph Graph, PowerDelta PowerDelta, string AppliedGraphHash);

public sealed record ScenarioStep(ScenarioStepKind Kind, string From, string To, string EdgeKind, string? Capability, long EpochDelta);
public sealed record ScenarioDefinition(string Id, ScenarioKind Kind, string ActorId, long Seed, long StartEpoch, IReadOnlyList<ScenarioStep> Steps);
public sealed record ScenarioEvent(int Index, string Kind, string Detail, string StateHash);
public sealed record ScenarioResult(string SchemaVersion, string ScenarioId, ScenarioKind Kind, long Seed, IReadOnlyList<ScenarioEvent> Events, int FinalNodeCount, int FinalEdgeCount, int BypassCount, string ResultHash);
public sealed record ScenarioCliRequest(AuthorityCanvasGraph Graph, ScenarioDefinition Scenario);

public sealed record SignedExport<T>(string SchemaVersion, string Kind, string Algorithm, string KeyId, string PayloadHash, T Payload, string Signature);

public static class CanvasJson
{
    public static readonly JsonSerializerOptions Options = Create();

    private static JsonSerializerOptions Create()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web) { WriteIndented = true };
        options.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.SnakeCaseLower));
        return options;
    }
}
