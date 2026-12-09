using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Aipc.AuthorityCanvas;

public sealed class AuthorityGraphCompiler
{
    public AuthorityCanvasGraph Compile(NodeAuthorityGraph source, int targetNodeCount = 0)
    {
        if (source.SchemaVersion != "aipc.authority-graph.v2") throw new InvalidOperationException("AIPC-CANVAS-E1701: unsupported Node graph schema.");
        if (source.Nodes.Count == 0) throw new InvalidOperationException("AIPC-CANVAS-E1702: Node graph contains no authority nodes.");
        var sourceJson = JsonSerializer.Serialize(source, CanvasJson.Options);
        var sourceHash = Hash(sourceJson);
        var count = Math.Max(targetNodeCount, source.Nodes.Count);
        var columns = (int)Math.Ceiling(Math.Sqrt(count));
        var nodes = new List<CanvasNode>(count);
        for (var index = 0; index < source.Nodes.Count; index++)
        {
            var id = source.Nodes[index];
            nodes.Add(Position(id, id, false, index, columns, long.MinValue, long.MaxValue));
        }
        for (var index = source.Nodes.Count; index < count; index++)
        {
            var sourceNode = source.Nodes[index % source.Nodes.Count];
            var id = $"node-derived:{sourceNode}:{index:D6}";
            var start = 1_767_225_600L + (index % 48) * 3_600L;
            var end = index % 23 == 0 ? start + 604_800L : long.MaxValue;
            nodes.Add(Position(id, sourceNode, true, index, columns, start, end));
        }
        var edges = source.Edges.Select((edge, index) => new CanvasEdge(
            $"node-edge:{index:D6}", edge.From, edge.To, edge.Kind, edge.Capability, long.MinValue, long.MaxValue)).ToList();
        for (var index = source.Nodes.Count; index < count; index++)
        {
            var node = nodes[index];
            var parent = index < source.Nodes.Count * 2 ? node.SourceNodeId : nodes[Math.Max(source.Nodes.Count, index / 2)].Id;
            var kind = index % 257 == 0 ? "bypass" : index % 5 == 0 ? "reaches_consequence" : "delegates";
            edges.Add(new CanvasEdge($"derived-edge:{index:D6}", parent, node.Id, kind, kind == "reaches_consequence" ? $"derived_capability_{index % 31}" : null, node.ValidFromEpoch, node.ValidUntilEpoch));
        }
        return new("aipc.authority-canvas.graph.v2", source.SchemaVersion, sourceHash, nodes, edges);
    }

    private static CanvasNode Position(string id, string sourceNode, bool synthetic, int index, int columns, long validFrom, long validUntil)
    {
        var column = index % columns;
        var row = index / columns;
        var jitter = StableNumber(id) % 83;
        return new(id, synthetic ? $"{sourceNode} / {index}" : id, column * 210 + jitter, row * 150 + jitter / 2d, sourceNode, synthetic, validFrom, validUntil);
    }

    private static int StableNumber(string value)
    {
        unchecked
        {
            uint hash = 2166136261;
            foreach (var character in value) { hash ^= character; hash *= 16777619; }
            return (int)(hash & 0x7fffffff);
        }
    }

    internal static string Hash(string value) => "sha256:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
}

public sealed class AuthorityCanvasEngine
{
    public CanvasFrame Frame(AuthorityCanvasGraph graph, CanvasViewport viewport, long epoch, PathMode mode = PathMode.All)
    {
        var activeNodes = graph.Nodes.Where(node => node.ValidFromEpoch <= epoch && epoch <= node.ValidUntilEpoch).ToArray();
        var activeIds = activeNodes.Select(node => node.Id).ToHashSet(StringComparer.Ordinal);
        var activeEdges = graph.Edges.Where(edge => edge.ValidFromEpoch <= epoch && epoch <= edge.ValidUntilEpoch && activeIds.Contains(edge.From) && activeIds.Contains(edge.To) && Matches(edge, mode)).ToArray();
        var halfWidth = viewport.Width / (2 * viewport.Zoom);
        var halfHeight = viewport.Height / (2 * viewport.Zoom);
        var visibleNodes = activeNodes.Where(node => node.X >= viewport.CenterX - halfWidth && node.X <= viewport.CenterX + halfWidth && node.Y >= viewport.CenterY - halfHeight && node.Y <= viewport.CenterY + halfHeight).ToArray();
        var visibleIds = visibleNodes.Select(node => node.Id).ToHashSet(StringComparer.Ordinal);
        var visibleEdges = activeEdges.Where(edge => visibleIds.Contains(edge.From) || visibleIds.Contains(edge.To)).ToArray();
        var state = JsonSerializer.Serialize(new { epoch, viewport, mode, nodes = visibleNodes.Select(node => node.Id), edges = visibleEdges.Select(edge => edge.Id) }, CanvasJson.Options);
        return new(epoch, viewport.Tier, visibleNodes, visibleEdges, activeNodes.Length, activeEdges.Length, AuthorityGraphCompiler.Hash(state));
    }

    public CanvasViewport CenterOn(AuthorityCanvasGraph graph, string query, CanvasViewport viewport)
    {
        var node = graph.Nodes.FirstOrDefault(item => item.Id.Contains(query, StringComparison.OrdinalIgnoreCase) || item.Label.Contains(query, StringComparison.OrdinalIgnoreCase))
            ?? throw new KeyNotFoundException($"AIPC-CANVAS-E1703: node not found: {query}");
        return viewport with { CenterX = node.X, CenterY = node.Y };
    }

    public AuthorityPath FindPath(AuthorityCanvasGraph graph, string from, string to, PathMode mode, long epoch)
    {
        var edges = graph.Edges.Where(edge => edge.ValidFromEpoch <= epoch && epoch <= edge.ValidUntilEpoch && Matches(edge, mode)).ToArray();
        var byFrom = edges.GroupBy(edge => edge.From).ToDictionary(group => group.Key, group => group.ToArray(), StringComparer.Ordinal);
        var queue = new Queue<string>();
        var previous = new Dictionary<string, (string Node, CanvasEdge Edge)>(StringComparer.Ordinal);
        queue.Enqueue(from);
        previous[from] = (string.Empty, new CanvasEdge("", "", "", "", null, 0, 0));
        while (queue.Count > 0)
        {
            var current = queue.Dequeue();
            if (current == to) break;
            if (!byFrom.TryGetValue(current, out var candidates)) continue;
            foreach (var edge in candidates)
            {
                if (previous.ContainsKey(edge.To)) continue;
                previous[edge.To] = (current, edge);
                queue.Enqueue(edge.To);
            }
        }
        if (!previous.ContainsKey(to)) return new(mode, from, to, [], [], false);
        var nodeIds = new List<string>();
        var edgeIds = new List<string>();
        var cursor = to;
        while (cursor != from)
        {
            nodeIds.Add(cursor);
            var entry = previous[cursor];
            edgeIds.Add(entry.Edge.Id);
            cursor = entry.Node;
        }
        nodeIds.Add(from); nodeIds.Reverse(); edgeIds.Reverse();
        return new(mode, from, to, nodeIds, edgeIds, true);
    }

    public BlastRadius BlastRadius(AuthorityCanvasGraph graph, string rootId, long epoch, int depthLimit = 8)
    {
        var edges = graph.Edges.Where(edge => edge.ValidFromEpoch <= epoch && epoch <= edge.ValidUntilEpoch).GroupBy(edge => edge.From).ToDictionary(group => group.Key, group => group.ToArray(), StringComparer.Ordinal);
        var visited = new HashSet<string>(StringComparer.Ordinal) { rootId };
        var consequences = new HashSet<string>(StringComparer.Ordinal);
        var queue = new Queue<(string Id, int Depth)>(); queue.Enqueue((rootId, 0));
        var maximum = 0;
        while (queue.Count > 0)
        {
            var (id, depth) = queue.Dequeue(); maximum = Math.Max(maximum, depth);
            if (depth >= depthLimit || !edges.TryGetValue(id, out var next)) continue;
            foreach (var edge in next)
            {
                if (edge.Kind == "reaches_consequence" || edge.To.StartsWith("consequence:", StringComparison.Ordinal)) consequences.Add(edge.To);
                if (visited.Add(edge.To)) queue.Enqueue((edge.To, depth + 1));
            }
        }
        return new(rootId, visited.Order(StringComparer.Ordinal).ToArray(), consequences.Order(StringComparer.Ordinal).ToArray(), maximum);
    }

    public IReadOnlyList<BypassFinding> DetectBypasses(AuthorityCanvasGraph graph, long epoch) => graph.Edges
        .Where(edge => edge.Kind == "bypass" && edge.ValidFromEpoch <= epoch && epoch <= edge.ValidUntilEpoch)
        .Select(edge => new BypassFinding(edge.Id, edge.From, edge.To, "Authority path bypasses owner/sponsor review."))
        .ToArray();

    private static bool Matches(CanvasEdge edge, PathMode mode) => mode switch
    {
        PathMode.Consequence => edge.Kind == "reaches_consequence" || edge.To.StartsWith("consequence:", StringComparison.Ordinal),
        PathMode.Delegation => edge.Kind is "delegates" or "owns" or "sponsors",
        PathMode.Bypass => edge.Kind == "bypass",
        _ => true
    };
}
