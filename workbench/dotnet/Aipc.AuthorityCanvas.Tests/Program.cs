using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Aipc.AuthorityCanvas;

RunSignedExportSecurityTests();
if (args is ["--security-unit"])
{
    Console.WriteLine(JsonSerializer.Serialize(new { schemaVersion = "aipc.lote5.signed-export-security.v1", status = "passed" }, CanvasJson.Options));
    return 0;
}

if (args.Length != 4)
{
    Console.Error.WriteLine("usage: Aipc.AuthorityCanvas.Tests <node-exe> <scenario-cli-dll> <scenario-suite-json> <evidence-dir>");
    return 64;
}

var nodePath = Path.GetFullPath(args[0]);
var cliPath = Path.GetFullPath(args[1]);
var suitePath = Path.GetFullPath(args[2]);
var evidence = Path.GetFullPath(args[3]);
foreach (var path in new[] { nodePath, cliPath, suitePath }) Require(File.Exists(path), $"Missing E17 input: {path}");
Directory.CreateDirectory(evidence);

var nodeGraph = await new NodeAuthorityGraphClient().LoadAsync(nodePath);
Require(nodeGraph.Nodes.Count >= 27 && nodeGraph.Edges.Count >= 21, "Public Node graph must contain the established authority topology.");
var compiler = new AuthorityGraphCompiler();
var realGraph = compiler.Compile(nodeGraph);
var largeGraph = compiler.Compile(nodeGraph, 5_000);
Require(largeGraph.Nodes.Count == 5_000, "Declared performance graph must contain exactly 5,000 nodes.");
var sourceIds = nodeGraph.Nodes.ToHashSet(StringComparer.Ordinal);
Require(largeGraph.Nodes.Where(item => item.Synthetic).All(item => sourceIds.Contains(item.SourceNodeId)), "Every performance node must derive from an observed Node node.");

var engine = new AuthorityCanvasEngine();
var viewport = new CanvasViewport(2_000, 1_500, 1_440, 900, 0.8);
Require(viewport.Tier == SemanticZoomTier.Detail && viewport.ZoomAt(0.5).Tier == SemanticZoomTier.Clusters && viewport.ZoomAt(0.1).Tier == SemanticZoomTier.Overview, "Semantic zoom tiers must be deterministic.");
var epoch = 1_786_201_000L;
var frameTimes = new List<double>();
var visibleCounts = new List<int>();
for (var index = 0; index < 240; index++)
{
    viewport = viewport.Pan(31 + index % 7, 19 + index % 5).ZoomAt(index % 13 == 0 ? 1.03 : index % 17 == 0 ? 0.97 : 1);
    var watch = Stopwatch.StartNew();
    var frame = engine.Frame(largeGraph, viewport, epoch + index * 3_600, index % 4 == 0 ? PathMode.All : PathMode.Delegation);
    watch.Stop();
    frameTimes.Add(watch.Elapsed.TotalMilliseconds);
    visibleCounts.Add(frame.Nodes.Count);
}
var ordered = frameTimes.Order().ToArray();
var p50 = Percentile(ordered, 0.50);
var p95 = Percentile(ordered, 0.95);
var p99 = Percentile(ordered, 0.99);
Require(p95 < 25, $"5,000-node frame p95 must stay below 25 ms; observed {p95:F3} ms.");
Require(visibleCounts.Max() > 0, "Viewport navigation must expose visible graph nodes.");

var target = largeGraph.Nodes[^1];
var centered = engine.CenterOn(largeGraph, target.Id, viewport with { Zoom = 1 });
var centeredFrame = engine.Frame(largeGraph, centered, long.MaxValue - 1);
Require(centeredFrame.Nodes.Any(item => item.Id == target.Id), "The last of thousands of nodes must remain directly navigable.");
var earlyFrame = engine.Frame(largeGraph, centered, 1_767_225_600L);
var lateFrame = engine.Frame(largeGraph, centered, 1_786_201_000L);
Require(earlyFrame.TotalActiveNodes != lateFrame.TotalActiveNodes, "Time travel must change the deterministic active graph state.");

var consequenceTarget = nodeGraph.Edges.First(edge => edge.From == "browser_saas_agent" && edge.Kind == "reaches_consequence").To;
var consequencePath = engine.FindPath(realGraph, "browser_saas_agent", consequenceTarget, PathMode.Consequence, epoch);
Require(consequencePath.Found && consequencePath.NodeIds.Count == 2, "Consequence path mode must find the Node-derived direct path.");
var blast = engine.BlastRadius(realGraph, "browser_saas_agent", epoch, 8);
Require(blast.ConsequenceIds.Count >= 2, "Blast radius must expose Node-derived browser consequences.");
Require(engine.DetectBypasses(largeGraph, epoch).Count > 0, "Declared adversarial performance state must expose bypass paths.");

var planEdge = new NodeGraphEdge("security_engineer", consequenceTarget, "reaches_consequence", "derived_review");
var plan = new ChangePlan("e17-plan-001", ChangeReviewSession.GraphHash(realGraph), [new(ChangeOperationKind.AddEdge, planEdge)], "Extend reviewed consequence visibility without bypass.", "security_engineer", epoch);
var reviewSession = new ChangeReviewSession(plan);
var applyBeforeApprovalRejected = false;
try { _ = reviewSession.Apply(realGraph, "operator", epoch + 1); }
catch (InvalidOperationException error) { applyBeforeApprovalRejected = error.Message.Contains("unavailable", StringComparison.Ordinal); }
Require(applyBeforeApprovalRejected, "Apply must not exist before approved plan state.");
reviewSession.Review("risk-reviewer", true, "Scope and power delta reviewed.", epoch + 2);
reviewSession.Approve("governance-approver", true, "Approved with rollback snapshot.", epoch + 3);
var applied = reviewSession.Apply(realGraph, "change-operator", epoch + 4);
Require(reviewSession.State == ChangePlanState.Applied && applied.PowerDelta.GainedConsequences.Contains(consequenceTarget), "Approved apply must report gained consequence power.");
var driftGraph = applied.Graph with { Edges = applied.Graph.Edges.Append(new CanvasEdge("drift-edge", "platform_owner", consequenceTarget, "bypass", null, epoch, long.MaxValue)).ToArray() };
Require(reviewSession.DetectDrift(driftGraph, "drift-monitor", epoch + 5) && reviewSession.State == ChangePlanState.Drifted, "Observed graph divergence must enter Drifted state.");
var rolledBack = reviewSession.Rollback("change-operator", epoch + 6);
Require(reviewSession.State == ChangePlanState.RolledBack && ChangeReviewSession.GraphHash(rolledBack) == plan.BaseGraphHash, "Rollback must restore the exact approved base graph.");
Require(reviewSession.Replay(epoch + 3).Last().Kind == "approved", "Historical replay must stop exactly at requested epoch.");

var scenarios = JsonSerializer.Deserialize<ScenarioDefinition[]>(await File.ReadAllTextAsync(suitePath), CanvasJson.Options) ?? [];
Require(scenarios.Select(item => item.Kind).ToHashSet().SetEquals(Enum.GetValues<ScenarioKind>()), "Scenario suite must cover normal, boundary, bad, adversarial, and cascade types.");
var scenarioEngine = new DeterministicScenarioEngine();
var results = scenarios.Select(item => scenarioEngine.Run(realGraph, item)).ToArray();
var replays = scenarios.Select(item => scenarioEngine.Run(realGraph, item)).ToArray();
Require(results.Zip(replays).All(pair => pair.First.ResultHash == pair.Second.ResultHash), "Scenario replay must be deterministic for every required kind.");
var adversarial = results.Single(item => item.Kind == ScenarioKind.Adversarial);
Require(adversarial.BypassCount > 0, "Adversarial scenario must expose the injected bypass.");
var bad = results.Single(item => item.Kind == ScenarioKind.Bad);
Require(bad.Events.Any(item => item.Detail.Contains("rejection", StringComparison.Ordinal)), "Bad scenario must preserve explicit deterministic rejection.");

var parityScenario = scenarios.Single(item => item.Kind == ScenarioKind.Cascade);
var uiResult = scenarioEngine.Run(realGraph, parityScenario);
var cliResult = await RunCliAsync(cliPath, new ScenarioCliRequest(realGraph, parityScenario));
Require(cliResult.ResultHash == uiResult.ResultHash, "Scenario CLI and UI engines must return the identical result hash.");
Require(JsonSerializer.Serialize(cliResult, CanvasJson.Options) == JsonSerializer.Serialize(uiResult, CanvasJson.Options), "Scenario CLI and UI result documents must match byte-for-byte after canonical serialization.");

var encodedKey = Environment.GetEnvironmentVariable("AIPC_E17_SIGNING_KEY") ?? throw new InvalidOperationException("AIPC_E17_SIGNING_KEY is required.");
var key = Convert.FromBase64String(encodedKey);
var signedGraph = SignedExportService.Sign("authority-graph", largeGraph, "e17-local", key);
var signedScenarios = SignedExportService.Sign("scenario-replays", results, "e17-local", key);
Require(SignedExportService.Verify(signedGraph, key) && SignedExportService.Verify(signedScenarios, key), "Graph and scenario exports must verify independently.");

var performance = new
{
    schemaVersion = "aipc.e17.frame-time.v1",
    status = "green",
    hardware = new { machine = Environment.MachineName, logicalProcessors = Environment.ProcessorCount, runtime = Environment.Version.ToString() },
    configuration = new { renderer = "Avalonia DrawingContext on Skia backend", frames = frameTimes.Count, viewport = new { width = 1440, height = 900 }, semanticZoom = true, culling = true },
    dataset = new { source = "live AIPC Node authority-graph-json", sourceGraphHash = largeGraph.SourceGraphHash, sourceNodes = nodeGraph.Nodes.Count, sourceEdges = nodeGraph.Edges.Count, expandedNodes = largeGraph.Nodes.Count, expandedEdges = largeGraph.Edges.Count, derivation = "deterministic Node-root expansion" },
    frameMilliseconds = new { p50, p95, p99, max = ordered[^1] },
    visibleNodes = new { min = visibleCounts.Min(), max = visibleCounts.Max(), average = visibleCounts.Average() },
    limitations = new[] { "CPU frame-model timing excludes GPU driver presentation.", "Native Skia-backed capture separately proves the rendered control." }
};
var planEvidence = new { schemaVersion = "aipc.e17.plan-evidence.v1", status = "green", applyBeforeApprovalRejected, finalState = reviewSession.State, plan, reviews = reviewSession.Reviews, history = reviewSession.History, applied.PowerDelta, rollbackRestoredBaseHash = ChangeReviewSession.GraphHash(rolledBack) == plan.BaseGraphHash };
var parity = new { schemaVersion = "aipc.e17.cli-ui-parity.v1", status = "green", scenarioId = parityScenario.Id, uiHash = uiResult.ResultHash, cliHash = cliResult.ResultHash, byteEquivalent = true };
var replayArtifact = new { schemaVersion = "aipc.e17.scenario-replays.v1", status = "green", scenarios = results, deterministicReplay = true, requiredKinds = Enum.GetNames<ScenarioKind>() };
var testReport = new { schemaVersion = "aipc.e17.targeted-tests.v1", status = "passed", nodeGraph = new { nodeGraph.SchemaVersion, nodes = nodeGraph.Nodes.Count, edges = nodeGraph.Edges.Count }, largeGraph = new { nodes = largeGraph.Nodes.Count, edges = largeGraph.Edges.Count, everySyntheticNodeDerivedFromNode = true }, navigation = new { lastNodeReachable = true, consequencePath = consequencePath.Found, blastConsequences = blast.ConsequenceIds.Count, bypasses = engine.DetectBypasses(largeGraph, epoch).Count, timeTravelChangesState = true }, changeLifecycle = new { applyBeforeApprovalRejected, approvedApply = true, driftDetected = true, rollback = true, historicalReplay = true }, scenarios = new { count = results.Length, deterministic = true, cliUiParity = true }, signatures = new { graph = true, scenario = true } };

await WriteJson("frame-time-report.json", performance);
await WriteJson("node-graph-snapshot.json", nodeGraph);
await WriteJson("signed-graph-export.json", signedGraph);
await WriteJson("plan-evidence.json", planEvidence);
await WriteJson("scenario-replay-artifacts.json", replayArtifact);
await WriteJson("cli-ui-parity.json", parity);
await WriteJson("signed-scenario-export.json", signedScenarios);
await WriteJson("targeted-tests.json", testReport);
Console.WriteLine(JsonSerializer.Serialize(testReport, CanvasJson.Options));
return 0;

async Task WriteJson(string name, object value) => await File.WriteAllTextAsync(Path.Combine(evidence, name), JsonSerializer.Serialize(value, CanvasJson.Options) + Environment.NewLine);

static double Percentile(IReadOnlyList<double> values, double percentile) => values[Math.Clamp((int)Math.Ceiling(values.Count * percentile) - 1, 0, values.Count - 1)];

static async Task<ScenarioResult> RunCliAsync(string cliDll, ScenarioCliRequest request)
{
    var start = new ProcessStartInfo("dotnet")
    {
        RedirectStandardInput = true,
        RedirectStandardOutput = true,
        RedirectStandardError = true,
        UseShellExecute = false,
        CreateNoWindow = true,
        StandardOutputEncoding = Encoding.UTF8,
        StandardErrorEncoding = Encoding.UTF8
    };
    start.ArgumentList.Add(cliDll); start.ArgumentList.Add("run-json");
    using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start Scenario CLI.");
    await process.StandardInput.WriteAsync(JsonSerializer.Serialize(request, CanvasJson.Options));
    process.StandardInput.Close();
    var output = process.StandardOutput.ReadToEndAsync();
    var error = process.StandardError.ReadToEndAsync();
    await process.WaitForExitAsync();
    if (process.ExitCode != 0) throw new InvalidOperationException($"Scenario CLI failed: {await error}");
    return JsonSerializer.Deserialize<ScenarioResult>(await output, CanvasJson.Options) ?? throw new InvalidOperationException("Scenario CLI returned no result.");
}

static void Require(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}

static void RunSignedExportSecurityTests()
{
    var key = RandomNumberGenerator.GetBytes(32);
    var export = SignedExportService.Sign("security-test", new { item = "ok", count = 1 }, "key-1", key);
    Require(SignedExportService.Verify(export, key), "Valid signed export must verify.");

    // Corrupted non-hex signatures must return false cleanly without throwing FormatException.
    Require(!SignedExportService.Verify(export with { Signature = new string('z', 64) }, key),
        "64-char non-hex signature must return false.");
    Require(!SignedExportService.Verify(export with { Signature = "not-hex!!!" }, key),
        "Short non-hex signature must return false without FormatException.");
    Require(!SignedExportService.Verify(export with { Signature = "abc" }, key),
        "Odd-length hex signature must return false without FormatException.");
    Require(!SignedExportService.Verify(export with { Signature = string.Empty }, key),
        "Empty signature must return false.");

    // Valid hex with wrong decoded length (!= 32 bytes) must return false.
    Require(!SignedExportService.Verify(export with { Signature = new string('0', 32) }, key),
        "16-byte hex signature must return false.");
    Require(!SignedExportService.Verify(export with { Signature = new string('0', 66) }, key),
        "33-byte hex signature must return false.");

    // Altered Algorithm or SchemaVersion must return false.
    Require(!SignedExportService.Verify(export with { Algorithm = "none" }, key),
        "Altered Algorithm 'none' must fail verification.");
    Require(!SignedExportService.Verify(export with { Algorithm = "HMAC-SHA256" }, key),
        "Non-canonical Algorithm casing must fail verification.");
    Require(!SignedExportService.Verify(export with { SchemaVersion = "aipc.signed-export.v1" }, key),
        "Unexpected SchemaVersion must fail verification.");

    // Altered payload / payloadHash / short key must return false.
    Require(!SignedExportService.Verify(export with { Payload = new { item = "tampered", count = 1 } }, key),
        "Tampered payload must fail verification.");
    Require(!SignedExportService.Verify(export with { PayloadHash = "sha256:" + new string('0', 64) }, key),
        "Tampered payload hash must fail verification.");
    Require(!SignedExportService.Verify(export, key.AsSpan(0, 16)),
        "Key shorter than 32 bytes must fail verification.");
}
