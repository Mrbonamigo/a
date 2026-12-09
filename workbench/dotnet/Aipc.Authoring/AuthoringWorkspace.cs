using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Aipc.Authoring;

public enum AuthoringStage { Draft, InReview, Reviewed, Approved, Compiled, Published }
public enum GovernanceDecision { Accept, Reject }
public enum PrincipalKind { Human, Workload, Service }

public sealed record ConstitutionInvariant(
    string Id,
    string Effect,
    IReadOnlyList<string> Actions,
    IReadOnlyList<string> Resources,
    string Rationale,
    string ViolationResponse,
    string ProofRequirement,
    int SourceLine);

public sealed record ConstitutionForm(
    string Id,
    string Version,
    string AuthorityId,
    string CharterId,
    string Purpose,
    IReadOnlyList<ConstitutionInvariant> Invariants,
    IReadOnlyList<string> AllowedExceptions,
    string SelfGovernanceRule);

public sealed record BudgetForm(string Id, ulong CountLimit, ulong WindowSeconds);

public sealed record CharterForm(
    string Id,
    string Version,
    string PrincipalId,
    PrincipalKind PrincipalKind,
    string Provider,
    string Subject,
    string OwnerId,
    string SponsorId,
    string Purpose,
    IReadOnlyList<string> Capabilities,
    IReadOnlyList<string> Prohibitions,
    IReadOnlyList<BudgetForm> Budgets,
    string? ParentCharterId,
    string? DelegatedBy,
    long IssuedAtEpoch,
    long ExpiresAtEpoch);

public sealed record GovernanceRecord(
    string ActorId,
    string Role,
    GovernanceDecision Decision,
    string Comment,
    long AtEpoch);

public sealed record AmendmentForm(
    string Id,
    string BaseVersion,
    string TargetVersion,
    string Rationale,
    IReadOnlyList<string> ChangedInvariantIds,
    IReadOnlyList<ConstitutionInvariant> PreviousInvariants);

public sealed record AuthoringWorkflowPayload(
    string AuthorId,
    long SubmittedAtEpoch,
    IReadOnlyList<GovernanceRecord> Reviews,
    IReadOnlyList<GovernanceRecord> Approvals);

public sealed record AuthoringProjectPayload(
    string SchemaVersion,
    string Module,
    ConstitutionForm Constitution,
    CharterForm Charter,
    AuthoringWorkflowPayload Workflow,
    AmendmentForm? Amendment);

public sealed record WorkflowEvent(string Kind, string ActorId, long AtEpoch, string Detail);

public sealed class AuthoringWorkspace
{
    private readonly List<GovernanceRecord> _reviews = [];
    private readonly List<GovernanceRecord> _approvals = [];
    private readonly List<WorkflowEvent> _trace = [];

    public string Module { get; }
    public string AuthorId { get; }
    public ConstitutionForm Constitution { get; private set; }
    public CharterForm Charter { get; private set; }
    public AmendmentForm? Amendment { get; private set; }
    public AuthoringStage Stage { get; private set; } = AuthoringStage.Draft;
    public long SubmittedAtEpoch { get; private set; }
    public IReadOnlyList<WorkflowEvent> Trace => _trace;

    public AuthoringWorkspace(string module, string authorId, ConstitutionForm constitution, CharterForm charter)
    {
        Module = Required(module, nameof(module));
        AuthorId = Required(authorId, nameof(authorId));
        Constitution = constitution;
        Charter = charter;
        ValidateTypedForms();
        _trace.Add(new("authored", AuthorId, DateTimeOffset.UtcNow.ToUnixTimeSeconds(), Constitution.Id));
    }

    public void ProposeAmendment(AmendmentForm amendment)
    {
        DemandStage(AuthoringStage.Draft);
        if (string.IsNullOrWhiteSpace(amendment.Rationale) || amendment.BaseVersion == amendment.TargetVersion || amendment.TargetVersion != Constitution.Version)
            throw new InvalidOperationException("A typed amendment needs rationale and matching base/target versions.");
        Amendment = amendment;
        _trace.Add(new("amendment_proposed", AuthorId, DateTimeOffset.UtcNow.ToUnixTimeSeconds(), amendment.Id));
    }

    public void Submit(long atEpoch)
    {
        DemandStage(AuthoringStage.Draft);
        ValidateTypedForms();
        SubmittedAtEpoch = atEpoch;
        Stage = AuthoringStage.InReview;
        _trace.Add(new("submitted", AuthorId, atEpoch, Constitution.Version));
    }

    public void Review(string actorId, GovernanceDecision decision, string comment, long atEpoch)
    {
        DemandStage(AuthoringStage.InReview);
        DemandIndependent(actorId, AuthorId, "reviewer");
        var record = new GovernanceRecord(Required(actorId, nameof(actorId)), "reviewer", decision, Required(comment, nameof(comment)), atEpoch);
        _reviews.Add(record);
        _trace.Add(new("reviewed", actorId, atEpoch, decision.ToString().ToLowerInvariant()));
        if (decision == GovernanceDecision.Reject) throw new InvalidOperationException("Review rejected the authoring project.");
        Stage = AuthoringStage.Reviewed;
    }

    public void Approve(string actorId, GovernanceDecision decision, string comment, long atEpoch)
    {
        DemandStage(AuthoringStage.Reviewed);
        DemandIndependent(actorId, AuthorId, "approver");
        DemandIndependent(actorId, _reviews.Single(item => item.Decision == GovernanceDecision.Accept).ActorId, "approver");
        var record = new GovernanceRecord(Required(actorId, nameof(actorId)), "approver", decision, Required(comment, nameof(comment)), atEpoch);
        _approvals.Add(record);
        _trace.Add(new("approved", actorId, atEpoch, decision.ToString().ToLowerInvariant()));
        if (decision == GovernanceDecision.Reject) throw new InvalidOperationException("Approval rejected the authoring project.");
        Stage = AuthoringStage.Approved;
    }

    public AuthoringProjectPayload CompilerPayload()
    {
        DemandStage(AuthoringStage.Approved, AuthoringStage.Compiled, AuthoringStage.Published);
        return new(
            "aipc.authoring-project.v2",
            Module,
            Constitution,
            Charter,
            new(AuthorId, SubmittedAtEpoch, _reviews.ToArray(), _approvals.ToArray()),
            Amendment);
    }

    public void MarkCompiled(string semanticHash, long atEpoch)
    {
        DemandStage(AuthoringStage.Approved);
        if (!semanticHash.StartsWith("sha256:", StringComparison.Ordinal)) throw new InvalidOperationException("Compiler did not return a semantic hash.");
        Stage = AuthoringStage.Compiled;
        _trace.Add(new("compiled", "aipc-authoring", atEpoch, semanticHash));
    }

    public void MarkPublished(string charterId, long atEpoch)
    {
        DemandStage(AuthoringStage.Compiled);
        if (!string.Equals(charterId, Charter.Id, StringComparison.Ordinal)) throw new InvalidOperationException("Published Charter identity does not match the typed form.");
        Stage = AuthoringStage.Published;
        _trace.Add(new("published", "aipc-node", atEpoch, charterId));
    }

    private void ValidateTypedForms()
    {
        Required(Constitution.Id, "Constitution id");
        Required(Constitution.Version, "Constitution version");
        Required(Constitution.AuthorityId, "Constitution authority");
        Required(Constitution.Purpose, "Constitution purpose");
        Required(Constitution.SelfGovernanceRule, "Constitution self-governance rule");
        if (Constitution.Invariants.Count == 0) throw new InvalidOperationException("At least one typed invariant is required.");
        if (Constitution.Invariants.Select(item => item.Id).Distinct(StringComparer.Ordinal).Count() != Constitution.Invariants.Count) throw new InvalidOperationException("Invariant ids must be unique.");
        Required(Charter.Id, "Charter id");
        Required(Charter.PrincipalId, "Charter principal");
        Required(Charter.OwnerId, "Charter owner");
        Required(Charter.SponsorId, "Charter sponsor");
        Required(Charter.Purpose, "Charter purpose");
        if (Charter.IssuedAtEpoch >= Charter.ExpiresAtEpoch) throw new InvalidOperationException("Charter validity window is invalid.");
    }

    private void DemandStage(params AuthoringStage[] stages)
    {
        if (!stages.Contains(Stage)) throw new InvalidOperationException($"Action is unavailable while authoring stage is {Stage}.");
    }

    private static void DemandIndependent(string actor, string other, string role)
    {
        if (string.Equals(actor, other, StringComparison.Ordinal)) throw new InvalidOperationException($"Independent {role} identity is required.");
    }

    private static string Required(string value, string field) => string.IsNullOrWhiteSpace(value) ? throw new InvalidOperationException($"{field} is required.") : value;
}

public sealed record ProcessResult(int ExitCode, string StandardOutput, string StandardError)
{
    public void DemandSuccess(string boundary)
    {
        if (ExitCode != 0) throw new InvalidOperationException($"{boundary} failed ({ExitCode}): {StandardError.Trim()}");
    }
}

public static class AuthoringJson
{
    public static readonly JsonSerializerOptions Options = CreateOptions();
    private static JsonSerializerOptions CreateOptions()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web) { WriteIndented = true };
        options.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.SnakeCaseLower));
        return options;
    }
}

public sealed record CompiledAuthoringDocument(JsonDocument Json) : IDisposable
{
    public string SemanticHash => Json.RootElement.GetProperty("semanticHash").GetString() ?? string.Empty;
    public string ProofHash => Json.RootElement.GetProperty("proofHash").GetString() ?? string.Empty;
    public JsonElement CharterEnvelope => Json.RootElement.GetProperty("charterEnvelope");
    public JsonElement Lenses => Json.RootElement.GetProperty("lenses");
    public JsonElement SourceNavigation => Json.RootElement.GetProperty("sourceNavigation");
    public void Dispose() => Json.Dispose();
}

public sealed class AuthoringCompilerClient
{
    public async Task<CompiledAuthoringDocument> CompileAsync(string executable, AuthoringProjectPayload project, CancellationToken cancellationToken = default)
    {
        var input = JsonSerializer.Serialize(project, AuthoringJson.Options);
        var result = await ProcessBoundary.RunAsync(executable, ["compile-json"], input, null, cancellationToken);
        result.DemandSuccess("AIPC authoring compiler");
        return new(JsonDocument.Parse(result.StandardOutput));
    }
}

public sealed record StudioRun(string Command, bool Succeeded, string Output)
{
    internal static string Pretty(string text)
    {
        var trimmed = text.Trim();
        if (trimmed.Length == 0 || (trimmed[0] != '{' && trimmed[0] != '[')) return trimmed;
        try
        {
            using var document = JsonDocument.Parse(trimmed);
            return JsonSerializer.Serialize(document.RootElement, AuthoringJson.Options);
        }
        catch (JsonException) { return trimmed; }
    }
}

public sealed class AiplStudioClient
{
    public async Task<JsonDocument> InvokeCliAsync(string executable, string command, IReadOnlyList<string> files, string locale, CancellationToken cancellationToken = default)
    {
        var arguments = new List<string> { $"--locale={locale}", command };
        arguments.AddRange(files.Select(Path.GetFullPath));
        var result = await ProcessBoundary.RunAsync(executable, arguments, null, null, cancellationToken);
        result.DemandSuccess($"AIPL {command}");
        return JsonDocument.Parse(result.StandardOutput);
    }

    /// <summary>
    /// Runs a CLI command and returns what it said instead of throwing on a non-zero exit.
    /// In AIPL 3 a compile error, a failing scenario or a rule that never decides is the answer
    /// the author asked for, so the Studio shows it rather than reporting a broken tool.
    /// </summary>
    public async Task<StudioRun> RunAsync(string executable, string command, IReadOnlyList<string> files, string locale, CancellationToken cancellationToken = default)
    {
        var arguments = new List<string> { $"--locale={locale}", command };
        arguments.AddRange(files.Select(Path.GetFullPath));
        var result = await ProcessBoundary.RunAsync(executable, arguments, null, null, cancellationToken);
        var text = string.IsNullOrWhiteSpace(result.StandardOutput) ? result.StandardError : result.StandardOutput;
        return new(command, result.ExitCode == 0, StudioRun.Pretty(text));
    }

    public async Task<JsonDocument> DiagnoseAsync(string lspExecutable, string path, string source, string locale, CancellationToken cancellationToken = default)
    {
        var request = JsonSerializer.Serialize(new
        {
            jsonrpc = "2.0",
            method = "textDocument/didOpen",
            @params = new { textDocument = new { uri = new Uri(Path.GetFullPath(path)).AbsoluteUri, languageId = "aipl", version = 1, text = source } }
        }, AuthoringJson.Options);
        var framed = $"Content-Length: {Encoding.UTF8.GetByteCount(request)}\r\n\r\n{request}";
        var result = await ProcessBoundary.RunAsync(lspExecutable, [], framed, new Dictionary<string, string?> { ["AIPC_LOCALE"] = locale }, cancellationToken);
        result.DemandSuccess("AIPL LSP");
        var separator = result.StandardOutput.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        if (separator < 0) throw new InvalidOperationException("AIPL LSP returned an invalid frame.");
        return JsonDocument.Parse(result.StandardOutput[(separator + 4)..]);
    }
}

public sealed class NodeCharterRegistryClient
{
    public async Task<JsonDocument> RegisterAsync(string nodeExecutable, JsonElement charterEnvelope, CancellationToken cancellationToken = default)
    {
        var result = await ProcessBoundary.RunAsync(nodeExecutable, ["charter-register-json"], charterEnvelope.GetRawText(), null, cancellationToken);
        result.DemandSuccess("AIPC Node Charter Registry");
        return JsonDocument.Parse(result.StandardOutput);
    }

    public async Task<JsonDocument> TraceAsync(string nodeExecutable, string charterId, CancellationToken cancellationToken = default)
    {
        var result = await ProcessBoundary.RunAsync(nodeExecutable, ["charter-get-json", charterId], null, null, cancellationToken);
        result.DemandSuccess("AIPC Node Charter trace");
        return JsonDocument.Parse(result.StandardOutput);
    }
}

/// Signs a compiled Charter with the authority's private key before it is published to a Node.
/// The key stays on the authoring machine: the Node only holds the public trust store, so it can
/// verify Charters but never issue them.
public sealed class AuthoritySigningClient
{
    public const string SignerExecutableName = "aipc-authority-keys.exe";
    public const string KeyFileVariable = "AIPC_AUTHORITY_SIGNING_KEY_FILE";
    public const string KeyIdVariable = "AIPC_AUTHORITY_KEY_ID";
    public const string SignerPathVariable = "AIPC_AUTHORITY_SIGNER_PATH";

    /// The signer receives the path of the authority's private key, so it is only ever taken from an
    /// explicit configuration or from this application's own install directory. It is never searched
    /// for in parent or sibling directories, which an unprivileged user could plant.
    public static string? FindSignerExecutable()
    {
        var configured = Environment.GetEnvironmentVariable(SignerPathVariable);
        if (!string.IsNullOrWhiteSpace(configured))
            return File.Exists(configured) && Path.IsPathFullyQualified(configured) ? configured : null;
        var bundled = Path.Combine(AppContext.BaseDirectory, SignerExecutableName);
        return File.Exists(bundled) ? bundled : null;
    }

    public async Task<JsonDocument> SignAsync(string signerExecutable, JsonElement charterEnvelope, CancellationToken cancellationToken = default)
    {
        var keyFile = Environment.GetEnvironmentVariable(KeyFileVariable);
        var keyId = Environment.GetEnvironmentVariable(KeyIdVariable);
        if (string.IsNullOrWhiteSpace(keyFile) || !File.Exists(keyFile))
            throw new InvalidOperationException($"{KeyFileVariable} must point to the authority signing key before a Charter can be published.");
        if (string.IsNullOrWhiteSpace(keyId))
            throw new InvalidOperationException($"{KeyIdVariable} is required to publish a Charter.");
        var issuerId = charterEnvelope.GetProperty("attestation").GetProperty("issuerId").GetString()
            ?? throw new InvalidOperationException("Charter has no issuer.");
        var result = await ProcessBoundary.RunAsync(signerExecutable, ["sign", keyFile, issuerId, keyId], charterEnvelope.GetRawText(), null, cancellationToken);
        result.DemandSuccess("AIPC authority signer");
        return JsonDocument.Parse(result.StandardOutput);
    }
}

public sealed class AuthoringExporter
{
    public async Task<IReadOnlyList<string>> ExportAsync(string directory, CompiledAuthoringDocument document, IReadOnlyList<WorkflowEvent> workflowTrace, CancellationToken cancellationToken = default)
    {
        var root = Path.GetFullPath(directory);
        Directory.CreateDirectory(root);
        var exports = new Dictionary<string, string>
        {
            ["constitution.canonical.json"] = document.Lenses.GetProperty("canonical").GetRawText(),
            ["charter.envelope.json"] = document.CharterEnvelope.GetRawText(),
            ["policy.bundle.json"] = document.Json.RootElement.GetProperty("governanceIr").GetRawText(),
            ["proof.bundle.json"] = document.Lenses.GetProperty("proof").GetRawText(),
            ["approval-trace.json"] = JsonSerializer.Serialize(new { schemaVersion = "aipc.authoring-approval-trace.v2", events = workflowTrace }, AuthoringJson.Options)
        };
        var paths = new List<string>();
        foreach (var (name, content) in exports)
        {
            var path = Path.Combine(root, name);
            var temporary = path + ".tmp";
            await File.WriteAllTextAsync(temporary, content + Environment.NewLine, cancellationToken);
            File.Move(temporary, path, true);
            paths.Add(path);
        }
        return paths;
    }
}

public static class BilingualAuthoringHelp
{
    public static IReadOnlyDictionary<string, string> For(string locale) => locale == "pt-BR"
        ? new Dictionary<string, string>
        {
            ["constitution"] = "Defina invariantes, violações, exceções e provas antes de enviar para revisão independente.",
            ["charter"] = "Delimite identidade, responsável, patrocinador, propósito, capacidades, proibições, orçamento e validade.",
            ["lenses"] = "Autor mostra intenção; Canônico mostra o significado compilado; Prova mostra testemunhas e contraexemplos."
        }
        : new Dictionary<string, string>
        {
            ["constitution"] = "Define invariants, violations, exceptions, and proof before independent review.",
            ["charter"] = "Bound identity, owner, sponsor, purpose, capabilities, prohibitions, budget, and validity.",
            ["lenses"] = "Author shows intent; Canonical shows compiled meaning; Proof shows witnesses and counterexamples."
        };
}

internal static class ProcessBoundary
{
    public static async Task<ProcessResult> RunAsync(string executable, IReadOnlyList<string> arguments, string? standardInput, IReadOnlyDictionary<string, string?>? environment, CancellationToken cancellationToken)
    {
        var path = Path.GetFullPath(executable);
        if (!File.Exists(path)) throw new FileNotFoundException("Required executable is missing.", path);
        var start = new ProcessStartInfo(path)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            WorkingDirectory = Path.GetDirectoryName(path)!
        };
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        if (environment is not null) foreach (var (key, value) in environment) start.Environment[key] = value;
        using var process = Process.Start(start) ?? throw new InvalidOperationException($"Could not start {path}.");
        var outputTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var errorTask = process.StandardError.ReadToEndAsync(cancellationToken);
        if (standardInput is not null) await process.StandardInput.WriteAsync(standardInput.AsMemory(), cancellationToken);
        process.StandardInput.Close();
        await process.WaitForExitAsync(cancellationToken);
        return new(process.ExitCode, await outputTask, await errorTask);
    }
}
