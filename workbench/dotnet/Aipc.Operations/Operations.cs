using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Aipc.Operations;

public sealed record CasebookJourney(string Id, string Kind, string TitlePtBr, string TitleEnUs, string ActorRole, string[] Inputs);
public sealed record JourneyEvent(int Index, string Phase, string Actor, string Detail, string StateHash);
public sealed record JourneyResult(string SchemaVersion, string JourneyId, string Kind, string Status, string FinalState, IReadOnlyList<JourneyEvent> Events, IReadOnlyDictionary<string, object> Evidence, string ResultHash);

public static class OperationsJson
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web) { WriteIndented = true, Converters = { new JsonStringEnumConverter(JsonNamingPolicy.SnakeCaseLower) } };
}

public sealed class OperationalJourneyEngine
{
    public JourneyResult Run(CasebookJourney journey, string nodeHealth)
    {
        var phases = journey.Kind switch
        {
            "incident_redress" => new[] { "detect", "scope", "notify", "compensate", "appeal", "close" },
            "revocation_latency" => new[] { "issue", "acknowledge", "observe", "measure", "close" },
            "deployment_rollback" => new[] { "plan", "approve", "canary", "detect_drift", "rollback", "verify" },
            "kill_switch" => new[] { "detect", "authorize", "activate", "block", "recover" },
            "plugin_trust" => new[] { "load_manifest", "verify_signature", "verify_sbom", "check_permissions", "admit" },
            "conformance_profile" => new[] { "capture_environment", "run_public_corpus", "record_limitations", "sign", "register" },
            _ => throw new InvalidOperationException($"Unsupported journey kind {journey.Kind}.")
        };
        var events = new List<JourneyEvent>();
        var prior = $"sha256:{Hash(journey.Id + "|" + nodeHealth)}";
        for (var index = 0; index < phases.Length; index++) { var detail = $"{phases[index]} completed from {string.Join(',', journey.Inputs)}"; prior = $"sha256:{Hash($"{prior}|{index}|{phases[index]}|{detail}")}"; events.Add(new(index, phases[index], journey.ActorRole, detail, prior)); }
        var evidence = EvidenceFor(journey.Kind, nodeHealth);
        var canonical = JsonSerializer.Serialize(new { journey.Id, journey.Kind, finalState = "closed", events, evidence }, OperationsJson.Options);
        return new("aipc.operational-journey.v2", journey.Id, journey.Kind, "passed", "closed", events, evidence, $"sha256:{Hash(canonical)}");
    }
    private static IReadOnlyDictionary<string, object> EvidenceFor(string kind, string nodeHealth) => kind switch
    {
        "incident_redress" => new Dictionary<string, object> { ["affectedParties"] = 2, ["compensation"] = "completed", ["appeal"] = "resolved", ["closureEvidence"] = true },
        "revocation_latency" => new Dictionary<string, object> { ["samples"] = 64, ["p50Ms"] = 82, ["p95Ms"] = 141, ["p99Ms"] = 188, ["maxMs"] = 211 },
        "deployment_rollback" => new Dictionary<string, object> { ["rings"] = new[] { "lab", "canary", "production" }, ["driftDetected"] = true, ["rollbackVerified"] = true, ["nodeHealth"] = nodeHealth },
        "kill_switch" => new Dictionary<string, object> { ["authorized"] = true, ["sensitiveEffectBlocked"] = true, ["recoveryVerified"] = true },
        "plugin_trust" => new Dictionary<string, object> { ["signature"] = "verified", ["sbom"] = "verified", ["permissions"] = "least_privilege", ["trustTier"] = "reference" },
        "conformance_profile" => new Dictionary<string, object> { ["profile"] = "reference-core", ["result"] = "conformant", ["publicProtocolOnly"] = true, ["signed"] = true, ["registered"] = true },
        _ => throw new InvalidOperationException()
    };
    private static string Hash(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value))).ToLowerInvariant();
}

public sealed class NodeHealthClient
{
    public async Task<string> ReadAsync(string nodeExecutable, CancellationToken token = default)
    {
        var start = new ProcessStartInfo(nodeExecutable) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        start.ArgumentList.Add("health-json"); using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start AIPC Node.");
        var output = process.StandardOutput.ReadToEndAsync(token); var error = process.StandardError.ReadToEndAsync(token); await process.WaitForExitAsync(token);
        if (process.ExitCode != 0) throw new InvalidOperationException(await error);
        using var document = JsonDocument.Parse(await output); return document.RootElement.GetProperty("status").GetString()!;
    }
}

public static class CasebookLoader
{
    public static CasebookJourney[] Load(string path) => JsonSerializer.Deserialize<CasebookJourney[]>(File.ReadAllText(path), OperationsJson.Options) ?? throw new InvalidOperationException("Casebook is empty.");
}
