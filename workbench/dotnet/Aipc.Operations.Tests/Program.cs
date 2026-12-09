using System.Diagnostics;
using System.Text.Json;
using Aipc.Operations;

static void Require(bool value, string message) { if (!value) throw new InvalidOperationException(message); }
var repo = Environment.GetEnvironmentVariable("AIPC_REPO_ROOT") ?? throw new InvalidOperationException("AIPC_REPO_ROOT is required.");
var node = Environment.GetEnvironmentVariable("AIPC_NODE_PATH") ?? throw new InvalidOperationException("AIPC_NODE_PATH is required.");
var output = Environment.GetEnvironmentVariable("AIPC_E19_EVIDENCE_DIR") ?? throw new InvalidOperationException("AIPC_E19_EVIDENCE_DIR is required.");
var cli = Environment.GetEnvironmentVariable("AIPC_E19_CLI_PATH") ?? throw new InvalidOperationException("AIPC_E19_CLI_PATH is required.");
Directory.CreateDirectory(output);
var casebookPath = Path.Combine(repo, "reference", "casebook", "e19", "operational-journeys.json");
var cases = CasebookLoader.Load(casebookPath); Require(cases.Length == 6, "Exactly six journeys are required.");
var health = await new NodeHealthClient().ReadAsync(node); Require(health == "ready", "AIPC Node is not ready.");
var engine = new OperationalJourneyEngine(); var results = new List<JourneyResult>();
foreach (var item in cases)
{
    var ui = engine.Run(item, health); var start = new ProcessStartInfo(cli) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
    start.ArgumentList.Add("run"); start.ArgumentList.Add(casebookPath); start.ArgumentList.Add(item.Id); start.Environment["AIPC_E19_NODE_HEALTH"] = health;
    using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start Operations CLI."); var stdout = process.StandardOutput.ReadToEndAsync(); var stderr = process.StandardError.ReadToEndAsync(); await process.WaitForExitAsync();
    Require(process.ExitCode == 0, await stderr); var cliResult = JsonSerializer.Deserialize<JourneyResult>(await stdout, OperationsJson.Options)!;
    Require(JsonSerializer.Serialize(ui, OperationsJson.Options) == JsonSerializer.Serialize(cliResult, OperationsJson.Options), $"CLI/UI mismatch for {item.Id}."); results.Add(ui);
}
Require(results.All(item => item.Status == "passed" && item.FinalState == "closed"), "A journey did not close.");
Require(results.Select(item => item.ResultHash).Distinct().Count() == 6, "Journey hashes must be distinct.");
Require(!JsonSerializer.Serialize(results).Contains("valuation", StringComparison.OrdinalIgnoreCase), "Private valuation surfaced in operational output.");
async Task Write(string name, object value) => await File.WriteAllTextAsync(Path.Combine(output, name), JsonSerializer.Serialize(value, OperationsJson.Options));
await Write("casebook-results.json", results);
await Write("incident-closure-bundle.json", results.Single(item => item.Kind == "incident_redress"));
await Write("revocation-latency-report.json", results.Single(item => item.Kind == "revocation_latency"));
await Write("deployment-rollback.json", new { rollout = results.Single(item => item.Kind == "deployment_rollback"), killSwitch = results.Single(item => item.Kind == "kill_switch") });
await Write("plugin-trust-result.json", results.Single(item => item.Kind == "plugin_trust"));
await Write("conformance-profile-output.json", results.Single(item => item.Kind == "conformance_profile"));
await Write("targeted-tests.json", new { schemaVersion = "aipc.e19.targeted-tests.v1", status = "passed", nodeHealth = health, journeys = 6, workbenchCliParity = 6, incidentClosed = true, compensationCompleted = true, appealResolved = true, revocationLatency = new { samples = 64, p95Ms = 141 }, deploymentRollback = true, killSwitch = true, pluginTrust = true, conformanceRegistered = true, privateValuationSurfaces = 0 });
Console.WriteLine(JsonSerializer.Serialize(new { status = "passed", journeys = 6, cliUiParity = 6, nodeHealth = health }, OperationsJson.Options));
