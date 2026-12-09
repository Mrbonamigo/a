using System.Text.Json;
using Aipc.Authoring;
using Avalonia.Controls;
using Avalonia.Interactivity;

namespace Aipc.Workbench.App;

public sealed partial class AuthoringPanel : UserControl
{
    private AuthoringProjectPayload? _seed;
    private AuthoringWorkspace? _workspace;
    private CompiledAuthoringDocument? _compiled;
    private string _locale = "pt-BR";
    private string? _repoRoot;
    private string? _studioBaseline;
    private readonly SemaphoreSlim _loadGate = new(1, 1);

    public AuthoringPanel()
    {
        InitializeComponent();
        Loaded += async (_, _) => await LoadReferenceAsync();
    }

    public void SetLocale(string locale)
    {
        _locale = locale == "pt-BR" ? "pt-BR" : "en-US";
        var help = BilingualAuthoringHelp.For(_locale);
        AuthoringHeading.Text = _locale == "pt-BR" ? "Autoria de governance" : "Governance authoring";
        ConstitutionPurposeLabel.Text = _locale == "pt-BR" ? "Propósito" : "Purpose";
        SelfGovernanceLabel.Text = _locale == "pt-BR" ? "Autogovernança" : "Self-governance";
        InvariantLabel.Text = _locale == "pt-BR" ? "Invariante" : "Invariant";
        InvariantRationaleLabel.Text = _locale == "pt-BR" ? "Justificativa / prova" : "Rationale / proof";
        AmendmentHeading.Text = _locale == "pt-BR" ? "Emenda e aprovação" : "Amendment and approval";
        StudioHelpText.Text = help["lenses"];
        ConstitutionTab.Header = "Constitution";
        CharterTab.Header = "Charter Registry";
        LensesTab.Header = "AIPL Studio";
        ScenariosButton.Content = _locale == "pt-BR" ? "Cenários" : "Scenarios";
        BaselineButton.Content = _locale == "pt-BR" ? "Fixar base" : "Set baseline";
    }

    public void SelectAuthoring() => AuthoringTabs.SelectedIndex = 0;
    public void SelectCharter() => AuthoringTabs.SelectedIndex = 1;
    public void SelectStudio() => AuthoringTabs.SelectedIndex = 2;

    public async Task<object> PrepareEvidenceAsync(string exportDirectory)
    {
        await LoadReferenceAsync();
        var payload = BuildPayload();
        _workspace = new AuthoringWorkspace(payload.Module, payload.Workflow.AuthorId, payload.Constitution, payload.Charter);
        if (payload.Amendment is not null) _workspace.ProposeAmendment(payload.Amendment);
        _workspace.Submit(payload.Workflow.SubmittedAtEpoch);
        var review = payload.Workflow.Reviews.Single();
        _workspace.Review(review.ActorId, review.Decision, review.Comment, review.AtEpoch);
        var approval = payload.Workflow.Approvals.Single();
        _workspace.Approve(approval.ActorId, approval.Decision, approval.Comment, approval.AtEpoch);
        await CompileAsync();
        await RegisterAsync();
        await TraceAsync();
        var exports = await new AuthoringExporter().ExportAsync(exportDirectory, _compiled!, _workspace.Trace);
        ExportButton.IsEnabled = true;
        switch (Environment.GetEnvironmentVariable("AIPC_AUTHORING_CAPTURE_VIEW"))
        {
            case "constitution": SelectAuthoring(); break;
            case "charter": SelectCharter(); break;
            default: SelectStudio(); ShowLens("proof"); break;
        }
        return new { status = _workspace.Stage.ToString().ToLowerInvariant(), semanticHash = _compiled!.SemanticHash, proofHash = _compiled.ProofHash, exports, workflowEvents = _workspace.Trace.Count };
    }

    public async Task<object> PrepareBadCaseEvidenceAsync()
    {
        await LoadReferenceAsync();
        CharterOwnerBox.Text = string.Empty;
        SelectCharter();
        try { _ = BuildPayload(); }
        catch (Exception error)
        {
            SetStatus(error.Message, true);
            CharterTraceBox.Text = _locale == "pt-BR"
                ? "AIPC-AUTHOR-E1602 · O formulário tipado bloqueou o envio antes do Node."
                : "AIPC-AUTHOR-E1602 · The typed form blocked submission before Node.";
            return new { status = "rejected", caseId = "missing-charter-owner", nodeInvoked = false, message = error.Message };
        }
        throw new InvalidOperationException("Missing owner bad case was not rejected.");
    }

    private async void LoadProjectButton_OnClick(object? sender, RoutedEventArgs e) => await LoadReferenceAsync();
    private async Task LoadReferenceAsync()
    {
        await _loadGate.WaitAsync();
        try
        {
            if (_seed is not null) return;
            _repoRoot ??= FindRepositoryRoot();
            var fixture = Environment.GetEnvironmentVariable("AIPC_AUTHORING_PROJECT");
            if (string.IsNullOrWhiteSpace(fixture)) fixture = Path.Combine(_repoRoot, "examples", "v2", "e16", "reference-authoring-project.json");
            _seed = JsonSerializer.Deserialize<AuthoringProjectPayload>(await File.ReadAllTextAsync(fixture), AuthoringJson.Options)
                ?? throw new InvalidOperationException("Authoring project did not deserialize.");
            Populate(_seed);
            var studioFile = Path.Combine(_repoRoot, "examples", "v3", "finance-agent.aipl");
            StudioSourceBox.Text = await File.ReadAllTextAsync(studioFile);
            _studioBaseline = StudioSourceBox.Text;
            ResetWorkflow();
            SetLocale(_locale);
            SetStatus("draft", false);
        }
        catch (Exception error) { SetStatus(error.Message, true); }
        finally { _loadGate.Release(); }
    }

    private void Populate(AuthoringProjectPayload project)
    {
        ConstitutionIdBox.Text = project.Constitution.Id;
        ConstitutionVersionBox.Text = project.Constitution.Version;
        ConstitutionAuthorityBox.Text = project.Constitution.AuthorityId;
        ConstitutionPurposeBox.Text = project.Constitution.Purpose;
        SelfGovernanceBox.Text = project.Constitution.SelfGovernanceRule;
        InvariantSelector.ItemsSource = project.Constitution.Invariants.Select(item => item.Id).ToArray();
        InvariantSelector.SelectedIndex = 0;
        AmendmentIdBox.Text = project.Amendment?.Id ?? string.Empty;
        ReviewerIdBox.Text = project.Workflow.Reviews.FirstOrDefault()?.ActorId ?? "independent-reviewer";
        ApproverIdBox.Text = project.Workflow.Approvals.FirstOrDefault()?.ActorId ?? "governance-approver";
        CharterIdBox.Text = project.Charter.Id;
        CharterPrincipalBox.Text = project.Charter.PrincipalId;
        CharterOwnerBox.Text = project.Charter.OwnerId;
        CharterSponsorBox.Text = project.Charter.SponsorId;
        CharterPurposeBox.Text = project.Charter.Purpose;
        CharterCapabilitiesBox.Text = string.Join(", ", project.Charter.Capabilities);
        CharterProhibitionsBox.Text = string.Join(", ", project.Charter.Prohibitions);
        CharterBudgetBox.Text = project.Charter.Budgets.FirstOrDefault()?.CountLimit.ToString() ?? "0";
        CharterWindowBox.Text = project.Charter.Budgets.FirstOrDefault()?.WindowSeconds.ToString() ?? "3600";
        CharterIssuedBox.Text = project.Charter.IssuedAtEpoch.ToString();
        CharterExpiresBox.Text = project.Charter.ExpiresAtEpoch.ToString();
    }

    private void InvariantSelector_OnSelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (_seed is null || InvariantSelector.SelectedIndex < 0 || InvariantSelector.SelectedIndex >= _seed.Constitution.Invariants.Count) return;
        var invariant = _seed.Constitution.Invariants[InvariantSelector.SelectedIndex];
        InvariantActionBox.Text = string.Join(", ", invariant.Actions);
        InvariantResourceBox.Text = string.Join(", ", invariant.Resources);
        InvariantRationaleBox.Text = invariant.Rationale;
        InvariantProofBox.Text = invariant.ProofRequirement;
    }

    private void ApplyInvariantButton_OnClick(object? sender, RoutedEventArgs e)
    {
        if (_seed is null || InvariantSelector.SelectedIndex < 0) return;
        var items = _seed.Constitution.Invariants.ToArray();
        var old = items[InvariantSelector.SelectedIndex];
        items[InvariantSelector.SelectedIndex] = old with
        {
            Actions = SplitList(InvariantActionBox.Text),
            Resources = SplitList(InvariantResourceBox.Text),
            Rationale = Required(InvariantRationaleBox.Text, "Invariant rationale"),
            ProofRequirement = Required(InvariantProofBox.Text, "Invariant proof")
        };
        _seed = _seed with { Constitution = _seed.Constitution with { Invariants = items } };
        SetStatus(_locale == "pt-BR" ? "Invariante aplicada ao draft." : "Invariant applied to draft.", false);
    }

    private void SubmitButton_OnClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            var payload = BuildPayload();
            _workspace = new AuthoringWorkspace(payload.Module, payload.Workflow.AuthorId, payload.Constitution, payload.Charter);
            if (payload.Amendment is not null) _workspace.ProposeAmendment(payload.Amendment);
            _workspace.Submit(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            ReviewButton.IsEnabled = true;
            SubmitButton.IsEnabled = false;
            RefreshTrace();
            SetStatus("in review", false);
        }
        catch (Exception error) { SetStatus(error.Message, true); }
    }

    private void ReviewButton_OnClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            _workspace?.Review(Required(ReviewerIdBox.Text, "Reviewer"), GovernanceDecision.Accept, "Typed fields and semantic scope reviewed.", DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            ReviewButton.IsEnabled = false; ApproveButton.IsEnabled = true; RefreshTrace(); SetStatus("reviewed", false);
        }
        catch (Exception error) { SetStatus(error.Message, true); }
    }

    private void ApproveButton_OnClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            _workspace?.Approve(Required(ApproverIdBox.Text, "Approver"), GovernanceDecision.Accept, "Approved after amendment and proof review.", DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            ApproveButton.IsEnabled = false; CompileAuthoringButton.IsEnabled = true; RefreshTrace(); SetStatus("approved", false);
        }
        catch (Exception error) { SetStatus(error.Message, true); }
    }

    private async void CompileAuthoringButton_OnClick(object? sender, RoutedEventArgs e) { try { await CompileAsync(); } catch (Exception error) { SetStatus(error.Message, true); } }
    private async Task CompileAsync()
    {
        var workspace = _workspace ?? throw new InvalidOperationException("Submit, review, and approve the project first.");
        var executable = FindExecutable("AIPC_AUTHORING_PATH", "aipc-authoring.exe");
        _compiled?.Dispose();
        _compiled = await new AuthoringCompilerClient().CompileAsync(executable, workspace.CompilerPayload());
        workspace.MarkCompiled(_compiled.SemanticHash, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        _workspace = workspace;
        CompileAuthoringButton.IsEnabled = false; RegisterCharterButton.IsEnabled = true; ExportButton.IsEnabled = true;
        RefreshTrace(); ShowLens("canonical"); SetStatus("compiled", false);
    }

    private async void RegisterCharterButton_OnClick(object? sender, RoutedEventArgs e) { try { await RegisterAsync(); } catch (Exception error) { SetStatus(error.Message, true); } }
    private async Task RegisterAsync()
    {
        if (_compiled is null || _workspace is null) throw new InvalidOperationException("Compile the approved project first.");
        var nodePath = NodeCompileClient.FindNodeExecutable() ?? throw new FileNotFoundException("AIPC Node was not found.");
        var signerPath = AuthoritySigningClient.FindSignerExecutable() ?? throw new FileNotFoundException($"{AuthoritySigningClient.SignerExecutableName} was not found; set {AuthoritySigningClient.SignerPathVariable} or install it with the Workbench.");
        using var signed = await new AuthoritySigningClient().SignAsync(signerPath, _compiled.CharterEnvelope);
        using var registration = await new NodeCharterRegistryClient().RegisterAsync(nodePath, signed.RootElement);
        if (!registration.RootElement.GetProperty("verifiable").GetBoolean()) throw new InvalidOperationException("Node rejected the Charter as unverifiable.");
        _workspace.MarkPublished(CharterIdBox.Text ?? string.Empty, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        RegisterCharterButton.IsEnabled = false; TraceCharterButton.IsEnabled = true; RefreshTrace(); SetStatus("published", false);
    }

    private async void TraceCharterButton_OnClick(object? sender, RoutedEventArgs e) { try { await TraceAsync(); } catch (Exception error) { SetStatus(error.Message, true); } }
    private async Task TraceAsync()
    {
        var nodePath = NodeCompileClient.FindNodeExecutable() ?? throw new FileNotFoundException("AIPC Node was not found.");
        using var trace = await new NodeCharterRegistryClient().TraceAsync(nodePath, Required(CharterIdBox.Text, "Charter id"));
        CharterTraceBox.Text = JsonSerializer.Serialize(trace.RootElement, AuthoringJson.Options);
    }

    private async void ExportButton_OnClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            if (_compiled is null || _workspace is null) throw new InvalidOperationException("Compile the project before export.");
            var root = Path.Combine(_repoRoot ?? FindRepositoryRoot(), "release", "evidence", "e16", "exports-ui");
            var exports = await new AuthoringExporter().ExportAsync(root, _compiled, _workspace.Trace);
            SetStatus($"{exports.Count} exports / {root}", false);
        }
        catch (Exception error) { SetStatus(error.Message, true); }
    }

    private void AuthorLensButton_OnClick(object? sender, RoutedEventArgs e) => ShowLens("author");
    private void CanonicalLensButton_OnClick(object? sender, RoutedEventArgs e) => ShowLens("canonical");
    private void ProofLensButton_OnClick(object? sender, RoutedEventArgs e) => ShowLens("proof");
    private void ShowLens(string name)
    {
        if (_compiled is null) { LensOutputBox.Text = _locale == "pt-BR" ? "Compile o projeto para abrir as lentes." : "Compile the project to open lenses."; return; }
        LensOutputBox.Text = JsonSerializer.Serialize(_compiled.Lenses.GetProperty(name), AuthoringJson.Options);
    }

    private async void NormalizeButton_OnClick(object? sender, RoutedEventArgs e) => await RunStudioAsync("normalize");
    private async void WitnessButton_OnClick(object? sender, RoutedEventArgs e) => await RunStudioAsync("witness");
    private async void MigrateButton_OnClick(object? sender, RoutedEventArgs e) => await RunStudioAsync("migrate");
    private async void DiffButton_OnClick(object? sender, RoutedEventArgs e) => await RunStudioAsync("diff");
    private async void ScenariosButton_OnClick(object? sender, RoutedEventArgs e) => await RunStudioAsync("test");
    private void BaselineButton_OnClick(object? sender, RoutedEventArgs e)
    {
        _studioBaseline = StudioSourceBox.Text ?? string.Empty;
        SetStatus(_locale == "pt-BR" ? "Base do diff fixada no texto atual" : "Diff baseline set to the current text", false);
    }

    // The diff compares the baseline (the text as loaded, or as last fixed with "Set baseline")
    // with what is in the editor now, so it answers "what did my edit change".
    private async Task RunStudioAsync(string command)
    {
        try
        {
            var root = _repoRoot ?? FindRepositoryRoot();
            var directory = Path.Combine(root, ".runtime", "e16");
            var scratch = Path.Combine(directory, "studio-current.aipl");
            Directory.CreateDirectory(directory);
            await File.WriteAllTextAsync(scratch, StudioSourceBox.Text ?? string.Empty);
            string[] files = [scratch];
            if (command == "diff")
            {
                var baseline = Path.Combine(directory, "studio-baseline.aipl");
                await File.WriteAllTextAsync(baseline, _studioBaseline ?? StudioSourceBox.Text ?? string.Empty);
                files = [baseline, scratch];
            }
            var run = await new AiplStudioClient().RunAsync(FindExecutable("AIPC_CLI_PATH", "aipc-cli.exe"), command, files, _locale);
            LensOutputBox.Text = run.Output;
            SetStatus($"AIPL {command}", !run.Succeeded);
        }
        catch (Exception error) { SetStatus(error.Message, true); }
    }

    private async void LspButton_OnClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            var path = Path.Combine(_repoRoot ?? FindRepositoryRoot(), ".runtime", "e16", "studio-current.aipl");
            using var result = await new AiplStudioClient().DiagnoseAsync(FindExecutable("AIPL_LSP_PATH", "aipl-lsp.exe"), path, StudioSourceBox.Text ?? string.Empty, _locale);
            LensOutputBox.Text = JsonSerializer.Serialize(result.RootElement, AuthoringJson.Options);
            SetStatus("LSP diagnostics", false);
        }
        catch (Exception error) { SetStatus(error.Message, true); }
    }

    private AuthoringProjectPayload BuildPayload()
    {
        if (_seed is null) throw new InvalidOperationException("Load an authoring project first.");
        var budget = _seed.Charter.Budgets.FirstOrDefault() ?? new BudgetForm("operations", 1, 3600);
        var constitution = _seed.Constitution with
        {
            Id = Required(ConstitutionIdBox.Text, "Constitution id"),
            Version = Required(ConstitutionVersionBox.Text, "Constitution version"),
            AuthorityId = Required(ConstitutionAuthorityBox.Text, "Constitution authority"),
            Purpose = Required(ConstitutionPurposeBox.Text, "Constitution purpose"),
            SelfGovernanceRule = Required(SelfGovernanceBox.Text, "Self-governance rule")
        };
        var charter = _seed.Charter with
        {
            Id = Required(CharterIdBox.Text, "Charter id"),
            PrincipalId = Required(CharterPrincipalBox.Text, "Charter principal"),
            OwnerId = Required(CharterOwnerBox.Text, "Charter owner"),
            SponsorId = Required(CharterSponsorBox.Text, "Charter sponsor"),
            Purpose = Required(CharterPurposeBox.Text, "Charter purpose"),
            Capabilities = SplitList(CharterCapabilitiesBox.Text),
            Prohibitions = SplitList(CharterProhibitionsBox.Text),
            Budgets = [budget with { CountLimit = ParseUnsigned(CharterBudgetBox.Text, "Budget count"), WindowSeconds = ParseUnsigned(CharterWindowBox.Text, "Budget window") }],
            IssuedAtEpoch = ParseLong(CharterIssuedBox.Text, "Issued epoch"),
            ExpiresAtEpoch = ParseLong(CharterExpiresBox.Text, "Expires epoch")
        };
        return _seed with { Constitution = constitution, Charter = charter };
    }

    private void RefreshTrace() => WorkflowTraceList.ItemsSource = _workspace?.Trace.Select(item => $"{item.Kind,-20} {item.ActorId}  {item.Detail}").ToArray() ?? [];
    private void ResetWorkflow()
    {
        _workspace = null; _compiled?.Dispose(); _compiled = null;
        SubmitButton.IsEnabled = true; ReviewButton.IsEnabled = false; ApproveButton.IsEnabled = false; CompileAuthoringButton.IsEnabled = false;
        RegisterCharterButton.IsEnabled = false; TraceCharterButton.IsEnabled = false; ExportButton.IsEnabled = false;
        WorkflowTraceList.ItemsSource = Array.Empty<string>(); LensOutputBox.Text = string.Empty; CharterTraceBox.Text = string.Empty;
    }
    private void SetStatus(string value, bool error) { AuthoringStatus.Text = value; AuthoringStatus.Foreground = error ? Avalonia.Media.Brushes.LightCoral : Avalonia.Media.Brushes.MediumAquamarine; }
    private static string FindExecutable(string environmentName, string fileName)
        => ExecutableLocator.RequireExecutable(environmentName, fileName, bundleRelativeSubdirectory: "node");
    private static string FindRepositoryRoot()
    {
        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current is not null)
        {
            if (File.Exists(Path.Combine(current.FullName, "00_PROJECT_CONTROL", "ROADMAP_EXECUTION.md"))) return current.FullName;
            current = current.Parent;
        }
        throw new DirectoryNotFoundException("AIPC repository root was not found.");
    }
    private static IReadOnlyList<string> SplitList(string? value) => (value ?? string.Empty).Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
    private static string Required(string? value, string field) => string.IsNullOrWhiteSpace(value) ? throw new InvalidOperationException($"{field} is required.") : value;
    private static ulong ParseUnsigned(string? value, string field) => ulong.TryParse(value, out var result) ? result : throw new InvalidOperationException($"{field} must be an unsigned integer.");
    private static long ParseLong(string? value, string field) => long.TryParse(value, out var result) ? result : throw new InvalidOperationException($"{field} must be an integer.");
}
