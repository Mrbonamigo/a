using System.Text.Json;
using Aipc.Authoring;

if (args.Length == 3 && args[0] == "--aipl3-studio") return await Aipl3Studio(Path.GetFullPath(args[1]), Path.GetFullPath(args[2]));

if (args.Length != 7)
{
    Console.Error.WriteLine("usage: Aipc.Authoring.Tests <authoring> <cli> <lsp> <node> <project-json> <studio-dir> <evidence-dir>");
    return 64;
}

var authoringExe = Path.GetFullPath(args[0]);
var cliExe = Path.GetFullPath(args[1]);
var lspExe = Path.GetFullPath(args[2]);
var nodeExe = Path.GetFullPath(args[3]);
var fixturePath = Path.GetFullPath(args[4]);
var studioDirectory = Path.GetFullPath(args[5]);
var evidenceDirectory = Path.GetFullPath(args[6]);
foreach (var path in new[] { authoringExe, cliExe, lspExe, nodeExe, fixturePath }) Require(File.Exists(path), $"Missing input: {path}");

var payload = JsonSerializer.Deserialize<AuthoringProjectPayload>(await File.ReadAllTextAsync(fixturePath), AuthoringJson.Options)
    ?? throw new InvalidOperationException("Authoring fixture did not deserialize.");
var workspace = new AuthoringWorkspace(payload.Module, payload.Workflow.AuthorId, payload.Constitution, payload.Charter);
if (payload.Amendment is not null) workspace.ProposeAmendment(payload.Amendment);
workspace.Submit(payload.Workflow.SubmittedAtEpoch);
var selfReviewRejected = false;
try { workspace.Review(payload.Workflow.AuthorId, GovernanceDecision.Accept, "self", payload.Workflow.SubmittedAtEpoch + 1); }
catch (InvalidOperationException) { selfReviewRejected = true; }
Require(selfReviewRejected && workspace.Stage == AuthoringStage.InReview, "Author self-review must be rejected without advancing state.");
var review = payload.Workflow.Reviews.Single();
workspace.Review(review.ActorId, review.Decision, review.Comment, review.AtEpoch);
var approval = payload.Workflow.Approvals.Single();
workspace.Approve(approval.ActorId, approval.Decision, approval.Comment, approval.AtEpoch);
Require(workspace.Stage == AuthoringStage.Approved, "Independent review and approval must reach Approved.");

var compiler = new AuthoringCompilerClient();
using var compiled = await compiler.CompileAsync(authoringExe, workspace.CompilerPayload());
Directory.CreateDirectory(evidenceDirectory);
await File.WriteAllTextAsync(Path.Combine(evidenceDirectory, "compiled-authoring-bundle.json"), compiled.Json.RootElement.GetRawText() + Environment.NewLine);
Require(compiled.SemanticHash.StartsWith("sha256:", StringComparison.Ordinal), "Compiler must return semantic hash.");
Require(compiled.ProofHash.StartsWith("sha256:", StringComparison.Ordinal), "Compiler must return proof hash.");
Require(compiled.Lenses.TryGetProperty("author", out _) && compiled.Lenses.TryGetProperty("canonical", out _) && compiled.Lenses.TryGetProperty("proof", out _), "All three lenses are required.");
Require(compiled.SourceNavigation.GetArrayLength() >= 4, "Typed source navigation must include forms and invariants.");
workspace.MarkCompiled(compiled.SemanticHash, approval.AtEpoch + 1);

var node = new NodeCharterRegistryClient();
using var unsignedRegistration = await node.RegisterAsync(nodeExe, compiled.CharterEnvelope);
Require(!unsignedRegistration.RootElement.GetProperty("verifiable").GetBoolean(), "Node must refuse a Charter that carries no authority signature.");
var signerExe = AuthoritySigningClient.FindSignerExecutable() ?? throw new FileNotFoundException("Set AIPC_AUTHORITY_SIGNER_PATH to aipc-authority-keys.exe for this test.");
using var signedCharter = await new AuthoritySigningClient().SignAsync(signerExe, compiled.CharterEnvelope);
using var registration = await node.RegisterAsync(nodeExe, signedCharter.RootElement);
Require(registration.RootElement.GetProperty("verifiable").GetBoolean(), "Node must accept the signed Charter as verifiable.");
using var traced = await node.TraceAsync(nodeExe, payload.Charter.Id);
Require(traced.RootElement.GetProperty("id").GetString() == payload.Charter.Id, "Node trace must return exact Charter identity.");
workspace.MarkPublished(payload.Charter.Id, approval.AtEpoch + 2);

var studio = new AiplStudioClient();
var left = Path.Combine(studioDirectory, "standalone-policy.aipl");
var right = Path.Combine(studioDirectory, "standalone-policy-variant.aipl");
using var canonical = await studio.InvokeCliAsync(cliExe, "normalize", [left], "en-US");
using var witnesses = await studio.InvokeCliAsync(cliExe, "witness", [left], "en-US");
using var migration = await studio.InvokeCliAsync(cliExe, "migrate", [left], "pt-BR");
using var diff = await studio.InvokeCliAsync(cliExe, "diff", [left, right], "en-US");
Require(canonical.RootElement.GetProperty("schemaVersion").GetString() == "aipc.governance-ir.v2", "Canonical lens must use public CLI IR.");
Require(witnesses.RootElement.ValueKind == JsonValueKind.Array, "Proof lens must expose public CLI witnesses.");
Require(migration.RootElement.GetProperty("schemaVersion").GetString() == "aipc.governance-ir.v2", "Migration must use the public CLI boundary.");
Require(diff.RootElement.GetProperty("changes").GetArrayLength() > 0, "Semantic diff must identify the fixture change.");

var badSource = "policy broken {";
using var diagnosticsPt = await studio.DiagnoseAsync(lspExe, Path.Combine(studioDirectory, "bad.aipl"), badSource, "pt-BR");
using var diagnosticsEn = await studio.DiagnoseAsync(lspExe, Path.Combine(studioDirectory, "bad.aipl"), badSource, "en-US");
var ptDiagnostic = diagnosticsPt.RootElement.GetProperty("params").GetProperty("diagnostics")[0];
var enDiagnostic = diagnosticsEn.RootElement.GetProperty("params").GetProperty("diagnostics")[0];
Require(ptDiagnostic.GetProperty("code").GetString() == enDiagnostic.GetProperty("code").GetString(), "LSP diagnostic code must be locale-stable.");
Require(ptDiagnostic.GetProperty("message").GetString() != enDiagnostic.GetProperty("message").GetString(), "LSP diagnostic text must be bilingual.");

var exporter = new AuthoringExporter();
var exports = await exporter.ExportAsync(Path.Combine(evidenceDirectory, "exports"), compiled, workspace.Trace);
Require(exports.Count == 5 && exports.All(File.Exists), "All policy, proof, Charter, canonical, and approval exports must exist.");
Require(BilingualAuthoringHelp.For("pt-BR").Count == 3 && BilingualAuthoringHelp.For("en-US").Count == 3, "Bilingual typed help must cover all E16 workspaces.");

var badOwnerRejected = false;
try
{
    _ = new AuthoringWorkspace(payload.Module, payload.Workflow.AuthorId, payload.Constitution, payload.Charter with { OwnerId = "" });
}
catch (InvalidOperationException) { badOwnerRejected = true; }
Require(badOwnerRejected, "Typed Charter form must reject missing owner before Node invocation.");

Directory.CreateDirectory(evidenceDirectory);
var report = new
{
    schemaVersion = "aipc.e16.authoring-scenarios.v1",
    status = "passed",
    lifecycle = workspace.Stage.ToString().ToLowerInvariant(),
    independentReview = true,
    independentApproval = true,
    selfReviewRejected,
    compiled.SemanticHash,
    compiled.ProofHash,
    charter = new { registered = true, traced = true, id = payload.Charter.Id },
    studio = new { canonical = true, migration = true, semanticDiffChanges = diff.RootElement.GetProperty("changes").GetArrayLength(), witnesses = witnesses.RootElement.GetArrayLength(), lspBilingual = true },
    exports,
    sourceNavigationEntries = compiled.SourceNavigation.GetArrayLength(),
    workflowEvents = workspace.Trace.Count,
    badCases = new { missingOwnerRejected = badOwnerRejected, authorSelfReviewRejected = selfReviewRejected }
};
var output = Path.Combine(evidenceDirectory, "authoring-scenarios.json");
await File.WriteAllTextAsync(output, JsonSerializer.Serialize(report, AuthoringJson.Options) + Environment.NewLine);
Console.WriteLine(JsonSerializer.Serialize(report, AuthoringJson.Options));
return 0;

// What the Studio shows for AIPL 3: scenarios, dead rules, the diff of an edit, and errors as
// content. Runs against the real CLI; needs no Node and no database.
static async Task<int> Aipl3Studio(string cliExe, string examplesDirectory)
{
    Require(File.Exists(cliExe), $"Missing input: {cliExe}");
    var studio = new AiplStudioClient();
    var finance = Path.Combine(examplesDirectory, "finance-agent.aipl");
    var scratch = Directory.CreateTempSubdirectory("aipc-studio-").FullName;

    var scenarios = await studio.RunAsync(cliExe, "test", [finance], "en-US");
    Require(scenarios.Succeeded && scenarios.Output.Contains("0 failed"), $"Scenarios of the shipped example must pass: {scenarios.Output}");

    var witnesses = await studio.RunAsync(cliExe, "witness", [finance], "en-US");
    Require(witnesses.Succeeded, $"Shipped example must have no dead rules: {witnesses.Output}");
    using (var report = JsonDocument.Parse(witnesses.Output))
        Require(report.RootElement.GetProperty("schemaVersion").GetString() == "aipc.cli.witness.v3", "Witnesses must come from the AIPL 3 analysis.");

    var source = await File.ReadAllTextAsync(finance);
    var edited = source.Replace("payload.amount < 10000", "payload.amount < 50000").Replace("payload.amount >= 10000", "payload.amount >= 50000");
    Require(edited != source, "Fixture edit must change the example.");
    var editedPath = Path.Combine(scratch, "edited.aipl");
    await File.WriteAllTextAsync(editedPath, edited);
    var diff = await studio.RunAsync(cliExe, "diff", [finance, editedPath], "en-US");
    Require(diff.Succeeded, $"Diff must run: {diff.Output}");
    using (var report = JsonDocument.Parse(diff.Output))
        Require(report.RootElement.GetProperty("policies")[0].GetProperty("diff").GetProperty("widened").GetInt32() > 0, "Diff must report that the edit widened the policy.");

    var failingPath = Path.Combine(scratch, "failing.aipl");
    await File.WriteAllTextAsync(failingPath, source + "\nscenario studio_expects_the_wrong_thing {\n  action \"payments.execute\";\n  resource \"payment/1\";\n  payload { amount = 5000000, currency = \"USD\" }\n  expect permit;\n}\n");
    var failing = await studio.RunAsync(cliExe, "test", [failingPath], "en-US");
    Require(!failing.Succeeded && failing.Output.Contains("FAIL") && failing.Output.Contains("studio_expects_the_wrong_thing"), $"A failing scenario must be shown, not thrown: {failing.Output}");

    var brokenPath = Path.Combine(scratch, "broken.aipl");
    await File.WriteAllTextAsync(brokenPath, "aipl 3;\ntool mail { actions \"mail.send\"; risk \"extreme\"; }\npolicy p { rule r { permit \"mail.send\"; } }\n");
    var broken = await studio.RunAsync(cliExe, "check", [brokenPath], "en-US");
    Require(!broken.Succeeded && broken.Output.Contains("AIPL3-"), $"Compile errors must carry their code and position: {broken.Output}");

    Console.WriteLine("aipl3 studio: ok");
    return 0;
}

static void Require(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}
