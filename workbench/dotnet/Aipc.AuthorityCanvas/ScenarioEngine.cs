using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Aipc.AuthorityCanvas;

public sealed class DeterministicScenarioEngine
{
    public ScenarioResult Run(AuthorityCanvasGraph input, ScenarioDefinition scenario)
    {
        var nodes = input.Nodes.ToList();
        var edges = input.Edges.ToList();
        var events = new List<ScenarioEvent>();
        var epoch = scenario.StartEpoch;
        var state = scenario.Seed == 0 ? 0x9E3779B97F4A7C15UL : unchecked((ulong)scenario.Seed);
        for (var index = 0; index < scenario.Steps.Count; index++)
        {
            var step = scenario.Steps[index];
            state = Next(state);
            string detail;
            switch (step.Kind)
            {
                case ScenarioStepKind.AddEdge:
                    var suffix = state.ToString("x16");
                    edges.Add(new($"scenario:{scenario.Id}:{index}:{suffix}", step.From, step.To, step.EdgeKind, step.Capability, epoch, long.MaxValue));
                    detail = $"added {step.EdgeKind} {step.From}->{step.To}";
                    break;
                case ScenarioStepKind.RemoveEdge:
                    var removed = edges.RemoveAll(edge => edge.From == step.From && edge.To == step.To && edge.Kind == step.EdgeKind);
                    detail = removed > 0 ? $"removed {removed} edge(s)" : "remove target missing; deterministic bad-case rejection";
                    break;
                case ScenarioStepKind.QueryBlastRadius:
                    var graph = input with { Nodes = nodes.ToArray(), Edges = edges.ToArray() };
                    var blast = new AuthorityCanvasEngine().BlastRadius(graph, step.From, epoch, 12);
                    detail = $"blast nodes={blast.NodeIds.Count};consequences={blast.ConsequenceIds.Count}";
                    break;
                case ScenarioStepKind.AdvanceTime:
                    epoch = checked(epoch + step.EpochDelta);
                    detail = $"epoch={epoch}";
                    break;
                case ScenarioStepKind.RevokeNode:
                    var revoked = nodes.FindIndex(node => node.Id == step.From);
                    if (revoked >= 0) nodes[revoked] = nodes[revoked] with { ValidUntilEpoch = epoch - 1 };
                    detail = revoked >= 0 ? $"revoked {step.From}" : "revoke target missing";
                    break;
                default: throw new InvalidOperationException("AIPC-SCENARIO-E1720: unsupported scenario step.");
            }
            var eventState = AuthorityGraphCompiler.Hash(JsonSerializer.Serialize(new { epoch, nodes = nodes.Count, edges = edges.Count, state, detail }, CanvasJson.Options));
            events.Add(new(index, step.Kind.ToString().ToLowerInvariant(), detail, eventState));
        }
        var finalGraph = input with { Nodes = nodes, Edges = edges };
        var bypassCount = new AuthorityCanvasEngine().DetectBypasses(finalGraph, epoch).Count;
        var unsigned = new { schemaVersion = "aipc.scenario-result.v2", scenarioId = scenario.Id, kind = scenario.Kind, scenario.Seed, events, finalNodeCount = nodes.Count, finalEdgeCount = edges.Count, bypassCount };
        var hash = AuthorityGraphCompiler.Hash(JsonSerializer.Serialize(unsigned, CanvasJson.Options));
        return new("aipc.scenario-result.v2", scenario.Id, scenario.Kind, scenario.Seed, events, nodes.Count, edges.Count, bypassCount, hash);
    }

    private static ulong Next(ulong state)
    {
        state ^= state << 13; state ^= state >> 7; state ^= state << 17; return state;
    }
}

public static class SignedExportService
{
    public const string ExpectedSchemaVersion = "aipc.signed-export.v2";
    public const string ExpectedAlgorithm = "hmac-sha256";

    public static SignedExport<T> Sign<T>(string kind, T payload, string keyId, ReadOnlySpan<byte> key)
    {
        if (key.Length < 32) throw new InvalidOperationException("AIPC-EXPORT-E1721: signing key must contain at least 32 bytes.");
        var payloadJson = JsonSerializer.Serialize(payload, CanvasJson.Options);
        var payloadHash = AuthorityGraphCompiler.Hash(payloadJson);
        var message = Encoding.UTF8.GetBytes($"{kind}\n{payloadHash}\n{payloadJson}");
        var signature = Convert.ToHexStringLower(HMACSHA256.HashData(key, message));
        return new(ExpectedSchemaVersion, kind, ExpectedAlgorithm, keyId, payloadHash, payload, signature);
    }

    public static bool Verify<T>(SignedExport<T> export, ReadOnlySpan<byte> key)
    {
        if (export is null
            || !string.Equals(export.SchemaVersion, ExpectedSchemaVersion, StringComparison.Ordinal)
            || !string.Equals(export.Algorithm, ExpectedAlgorithm, StringComparison.Ordinal)
            || key.Length < 32
            || string.IsNullOrEmpty(export.Signature)
            || export.Signature.Length != 64)
        {
            return false;
        }

        byte[] providedSignature;
        try
        {
            providedSignature = Convert.FromHexString(export.Signature);
        }
        catch (FormatException)
        {
            return false;
        }

        if (providedSignature.Length != 32)
        {
            return false;
        }

        var expected = Sign(export.Kind, export.Payload, export.KeyId, key);
        return string.Equals(expected.PayloadHash, export.PayloadHash, StringComparison.Ordinal)
            && CryptographicOperations.FixedTimeEquals(Convert.FromHexString(expected.Signature), providedSignature);
    }
}
