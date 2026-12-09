using System.Text.Json;

namespace Aipc.AuthorityCanvas;

public sealed class ChangeReviewSession
{
    private readonly List<ChangeReviewRecord> _reviews = [];
    private readonly List<ChangeHistoryEvent> _history = [];
    private AuthorityCanvasGraph? _beforeApply;
    private string? _appliedHash;

    public ChangePlan Plan { get; }
    public ChangePlanState State { get; private set; } = ChangePlanState.Draft;
    public IReadOnlyList<ChangeReviewRecord> Reviews => _reviews;
    public IReadOnlyList<ChangeHistoryEvent> History => _history;

    public ChangeReviewSession(ChangePlan plan)
    {
        Plan = plan;
        _history.Add(Event("planned", plan.AuthorId, plan.CreatedAtEpoch, plan.BaseGraphHash, plan.Rationale));
    }

    public void Review(string actorId, bool accepted, string comment, long epoch)
    {
        Demand(ChangePlanState.Draft);
        DemandIndependent(actorId, Plan.AuthorId, "reviewer");
        _reviews.Add(new(actorId, "reviewer", accepted, comment, epoch));
        _history.Add(Event("reviewed", actorId, epoch, Plan.BaseGraphHash, accepted ? "accepted" : "rejected"));
        if (!accepted) throw new InvalidOperationException("AIPC-CHANGE-E1710: reviewer rejected the plan.");
        State = ChangePlanState.Reviewed;
    }

    public void Approve(string actorId, bool accepted, string comment, long epoch)
    {
        Demand(ChangePlanState.Reviewed);
        DemandIndependent(actorId, Plan.AuthorId, "approver");
        DemandIndependent(actorId, _reviews.Single(item => item.Role == "reviewer" && item.Accepted).ActorId, "approver");
        _reviews.Add(new(actorId, "approver", accepted, comment, epoch));
        _history.Add(Event("approved", actorId, epoch, Plan.BaseGraphHash, accepted ? "accepted" : "rejected"));
        if (!accepted) throw new InvalidOperationException("AIPC-CHANGE-E1711: approver rejected the plan.");
        State = ChangePlanState.Approved;
    }

    public AppliedChangeResult Apply(AuthorityCanvasGraph graph, string actorId, long epoch)
    {
        Demand(ChangePlanState.Approved);
        if (GraphHash(graph) != Plan.BaseGraphHash) throw new InvalidOperationException("AIPC-CHANGE-E1712: base graph drifted before apply.");
        _beforeApply = graph;
        var edges = graph.Edges.ToList();
        foreach (var operation in Plan.Operations)
        {
            var match = edges.FindIndex(edge => edge.From == operation.Edge.From && edge.To == operation.Edge.To && edge.Kind == operation.Edge.Kind);
            if (operation.Kind == ChangeOperationKind.RemoveEdge)
            {
                if (match < 0) throw new InvalidOperationException("AIPC-CHANGE-E1713: remove target is missing.");
                edges.RemoveAt(match);
            }
            else if (match < 0)
            {
                edges.Add(new($"plan:{Plan.Id}:{edges.Count:D6}", operation.Edge.From, operation.Edge.To, operation.Edge.Kind, operation.Edge.Capability, epoch, long.MaxValue));
            }
        }
        var updated = graph with { Edges = edges };
        var before = Consequences(graph, Plan.AuthorId);
        var after = Consequences(updated, Plan.AuthorId);
        var delta = new PowerDelta(after.Except(before, StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray(), before.Except(after, StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray());
        _appliedHash = GraphHash(updated);
        State = ChangePlanState.Applied;
        _history.Add(Event("applied", actorId, epoch, _appliedHash, $"gained={delta.GainedConsequences.Count};lost={delta.LostConsequences.Count}"));
        return new(updated, delta, _appliedHash);
    }

    public AuthorityCanvasGraph Rollback(string actorId, long epoch)
    {
        Demand(ChangePlanState.Applied, ChangePlanState.Drifted);
        var restored = _beforeApply ?? throw new InvalidOperationException("AIPC-CHANGE-E1714: rollback snapshot is unavailable.");
        State = ChangePlanState.RolledBack;
        _history.Add(Event("rolled_back", actorId, epoch, GraphHash(restored), Plan.Id));
        return restored;
    }

    public bool DetectDrift(AuthorityCanvasGraph observed, string actorId, long epoch)
    {
        Demand(ChangePlanState.Applied);
        var observedHash = GraphHash(observed);
        var drifted = observedHash != _appliedHash;
        if (drifted)
        {
            State = ChangePlanState.Drifted;
            _history.Add(Event("drift_detected", actorId, epoch, observedHash, $"expected={_appliedHash}"));
        }
        return drifted;
    }

    public IReadOnlyList<ChangeHistoryEvent> Replay(long throughEpoch) => _history.Where(item => item.AtEpoch <= throughEpoch).OrderBy(item => item.AtEpoch).ToArray();

    public static string GraphHash(AuthorityCanvasGraph graph) => AuthorityGraphCompiler.Hash(JsonSerializer.Serialize(graph, CanvasJson.Options));

    private static HashSet<string> Consequences(AuthorityCanvasGraph graph, string actor) => new AuthorityCanvasEngine().BlastRadius(graph, actor, long.MaxValue, 32).ConsequenceIds.ToHashSet(StringComparer.Ordinal);
    private static ChangeHistoryEvent Event(string kind, string actor, long epoch, string hash, string detail) => new(kind, actor, epoch, hash, detail);
    private void Demand(params ChangePlanState[] allowed) { if (!allowed.Contains(State)) throw new InvalidOperationException($"AIPC-CHANGE-E1709: action unavailable while plan is {State}."); }
    private static void DemandIndependent(string actor, string other, string role) { if (actor == other) throw new InvalidOperationException($"AIPC-CHANGE-E1708: independent {role} is required."); }
}
