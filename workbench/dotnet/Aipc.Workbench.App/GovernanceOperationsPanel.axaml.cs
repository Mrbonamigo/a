using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Aipc.AuthorityCanvas;
using Avalonia.Controls;
using Avalonia.Interactivity;

namespace Aipc.Workbench.App;

public sealed partial class GovernanceOperationsPanel : UserControl
{
    private readonly SemaphoreSlim _loadGate = new(1, 1);
    private readonly AuthorityCanvasEngine _engine = new();
    private AuthorityCanvasGraph? _realGraph;
    private AuthorityCanvasGraph? _largeGraph;
    private AuthorityCanvasGraph? _currentGraph;
    private ChangeReviewSession? _change;
    private AppliedChangeResult? _applied;
    private ScenarioDefinition[] _scenarios = [];
    private ScenarioResult? _scenarioResult;
    private string? _repoRoot;
    private string _locale = "pt-BR";

    public GovernanceOperationsPanel()
    {
        InitializeComponent();
        Loaded += async (_, _) => await EnsureLoadedAsync();
    }

    public void SetLocale(string locale)
    {
        _locale = locale == "pt-BR" ? "pt-BR" : "en-US";
        OperationsHeading.Text = _locale == "pt-BR" ? "Opera\u00e7\u00f5es de autoridade" : "Authority operations";
        CanvasTab.Header = _locale == "pt-BR" ? "Mapa de Autoridade" : "Authority Canvas";
        ChangeTab.Header = _locale == "pt-BR" ? "Revis\u00e3o de Mudan\u00e7a" : "Change Review";
        ScenarioTab.Header = _locale == "pt-BR" ? "Laborat\u00f3rio de Cen\u00e1rios" : "Scenario Lab";
        GraphSearchBox.PlaceholderText = _locale == "pt-BR" ? "Buscar entre 5.000 n\u00f3s derivados do Node" : "Search 5,000 Node-derived nodes";
    }

    public void SelectCanvas() => OperationsTabs.SelectedIndex = 0;
    public void SelectChange() => OperationsTabs.SelectedIndex = 1;
    public void SelectScenario() => OperationsTabs.SelectedIndex = 2;

    public async Task<object> PrepareEvidenceAsync(string exportDirectory)
    {
        await EnsureLoadedAsync();
        CreatePlan();
        _change!.Review("risk-reviewer", true, "Scope and power delta reviewed.", 1_786_201_002);
        _change.Approve("governance-approver", true, "Approved with rollback snapshot.", 1_786_201_003);
        _applied = _change.Apply(_realGraph!, "change-operator", 1_786_201_004);
        _currentGraph = _applied.Graph;
        Canvas.Graph = _largeGraph;
        RefreshPlan();
        var scenario = _scenarios.Single(item => item.Kind == ScenarioKind.Cascade);
        ScenarioSelector.SelectedItem = scenario.Id;
        _scenarioResult = new DeterministicScenarioEngine().Run(_realGraph!, scenario);
        var cli = await RunCliAsync(scenario);
        if (cli.ResultHash != _scenarioResult.ResultHash) throw new InvalidOperationException("Scenario CLI/UI parity failed during native automation.");
        RefreshScenario();
        Directory.CreateDirectory(exportDirectory);
        var key = SigningKey();
        await File.WriteAllTextAsync(Path.Combine(exportDirectory, "graph.signed.json"), JsonSerializer.Serialize(SignedExportService.Sign("authority-graph", _largeGraph, "e17-local", key), CanvasJson.Options));
        await File.WriteAllTextAsync(Path.Combine(exportDirectory, "scenario.signed.json"), JsonSerializer.Serialize(SignedExportService.Sign("scenario-replay", _scenarioResult, "e17-local", key), CanvasJson.Options));
        switch (Environment.GetEnvironmentVariable("AIPC_E17_CAPTURE_VIEW"))
        {
            case "change": SelectChange(); break;
            case "scenario": SelectScenario(); break;
            default: SelectCanvas(); break;
        }
        return new
        {
            status = "passed",
            nodeSourceHash = _largeGraph!.SourceGraphHash,
            nodes = _largeGraph.Nodes.Count,
            edges = _largeGraph.Edges.Count,
            planState = _change.State.ToString().ToLowerInvariant(),
            scenarioHash = _scenarioResult.ResultHash,
            cliUiParity = true,
            signedExports = 2
        };
    }

    private async Task EnsureLoadedAsync()
    {
        await _loadGate.WaitAsync();
        try
        {
            if (_largeGraph is not null) return;
            _repoRoot ??= FindRepositoryRoot();
            var node = NodeCompileClient.FindNodeExecutable() ?? throw new FileNotFoundException("AIPC Node was not found.");
            var source = await new NodeAuthorityGraphClient().LoadAsync(node);
            var compiler = new AuthorityGraphCompiler();
            _realGraph = compiler.Compile(source);
            _largeGraph = compiler.Compile(source, 5_000);
            _currentGraph = _realGraph;
            Canvas.Graph = _largeGraph;
            Canvas.Epoch = (long)EpochSlider.Value;
            Canvas.Viewport = _engine.CenterOn(_largeGraph, source.Nodes[0], Canvas.Viewport with { Zoom = 0.8 });
            NodeProvenanceText.Text = $"Node → {_largeGraph.Nodes.Count:N0} nodes";
            var suite = Path.Combine(_repoRoot, "examples", "v2", "e17", "scenario-suite.json");
            _scenarios = JsonSerializer.Deserialize<ScenarioDefinition[]>(await File.ReadAllTextAsync(suite), CanvasJson.Options) ?? [];
            ScenarioSelector.ItemsSource = _scenarios.Select(item => item.Id).ToArray();
            ScenarioSelector.SelectedIndex = 0;
            OperationsStatus.Text = _locale == "pt-BR" ? "Grafo do Node carregado; estado determinístico." : "Node graph loaded; deterministic state.";
            UpdateFrameSummary();
        }
        catch (Exception error) { OperationsStatus.Text = error.Message; OperationsStatus.Foreground = Avalonia.Media.Brushes.LightCoral; }
        finally { _loadGate.Release(); }
    }

    private void FindNodeButton_OnClick(object? sender, RoutedEventArgs e)
    {
        try { if (_largeGraph is not null) Canvas.Viewport = _engine.CenterOn(_largeGraph, Required(GraphSearchBox.Text, "Search"), Canvas.Viewport); UpdateFrameSummary(); }
        catch (Exception error) { ShowError(error); }
    }
    private void ZoomOutButton_OnClick(object? sender, RoutedEventArgs e) { Canvas.Viewport = Canvas.Viewport.ZoomAt(0.7); UpdateFrameSummary(); }
    private void ZoomInButton_OnClick(object? sender, RoutedEventArgs e) { Canvas.Viewport = Canvas.Viewport.ZoomAt(1.3); UpdateFrameSummary(); }
    private void PathModeBox_OnSelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (PathModeBox.SelectedItem is ComboBoxItem item && Enum.TryParse<PathMode>(item.Content?.ToString(), out var mode)) { Canvas.Mode = mode; UpdateFrameSummary(); }
    }
    private void EpochSlider_OnValueChanged(object? sender, Avalonia.Controls.Primitives.RangeBaseValueChangedEventArgs e)
    {
        if (Canvas is null) return; Canvas.Epoch = (long)e.NewValue; EpochText.Text = ((long)e.NewValue).ToString(); UpdateFrameSummary();
    }
    private void BlastRadiusButton_OnClick(object? sender, RoutedEventArgs e)
    {
        if (_largeGraph is null) return; var root = string.IsNullOrWhiteSpace(GraphSearchBox.Text) ? _largeGraph.Nodes.First(item => !item.Synthetic).Id : GraphSearchBox.Text!;
        try { var blast = _engine.BlastRadius(_largeGraph, root, Canvas.Epoch, 12); GraphAnalysisList.ItemsSource = new[] { $"root  {blast.RootId}", $"nodes  {blast.NodeIds.Count}", $"consequences  {blast.ConsequenceIds.Count}", $"depth  {blast.MaximumDepth}" }.Concat(blast.ConsequenceIds).ToArray(); }
        catch (Exception error) { ShowError(error); }
    }
    private void BypassButton_OnClick(object? sender, RoutedEventArgs e)
    {
        if (_largeGraph is null) return; var findings = _engine.DetectBypasses(_largeGraph, Canvas.Epoch); GraphAnalysisList.ItemsSource = new[] { $"{findings.Count} bypass path(s)" }.Concat(findings.Take(40).Select(item => $"{item.From} → {item.To}")).ToArray(); Canvas.Mode = PathMode.Bypass; PathModeBox.SelectedIndex = 3;
    }
    private async void ExportGraphButton_OnClick(object? sender, RoutedEventArgs e)
    {
        try { if (_largeGraph is null) return; var path = Path.Combine(_repoRoot!, "release", "evidence", "e17", "ui-graph.signed.json"); await File.WriteAllTextAsync(path, JsonSerializer.Serialize(SignedExportService.Sign("authority-graph", _largeGraph, "e17-local", SigningKey()), CanvasJson.Options)); OperationsStatus.Text = path; }
        catch (Exception error) { ShowError(error); }
    }

    private void CreatePlanButton_OnClick(object? sender, RoutedEventArgs e) { try { CreatePlan(); } catch (Exception error) { ShowError(error); } }
    private void CreatePlan()
    {
        if (_realGraph is null) throw new InvalidOperationException("Node graph is not loaded.");
        var edge = new NodeGraphEdge(Required(PlanFromBox.Text, "From"), Required(PlanToBox.Text, "To"), "reaches_consequence", "ui-reviewed-extension");
        var plan = new ChangePlan(Required(PlanIdBox.Text, "Plan id"), ChangeReviewSession.GraphHash(_realGraph), [new(ChangeOperationKind.AddEdge, edge)], Required(PlanRationaleBox.Text, "Rationale"), Required(PlanAuthorBox.Text, "Author"), 1_786_201_000);
        _change = new ChangeReviewSession(plan); _applied = null; ReviewPlanButton.IsEnabled = true; ApprovePlanButton.IsEnabled = false; ApplyPlanButton.IsEnabled = false; DriftButton.IsEnabled = false; RollbackButton.IsEnabled = false; RefreshPlan();
    }
    private void ReviewPlanButton_OnClick(object? sender, RoutedEventArgs e) { try { _change?.Review("risk-reviewer", true, "Scope and power delta reviewed.", 1_786_201_002); ReviewPlanButton.IsEnabled = false; ApprovePlanButton.IsEnabled = true; RefreshPlan(); } catch (Exception error) { ShowError(error); } }
    private void ApprovePlanButton_OnClick(object? sender, RoutedEventArgs e) { try { _change?.Approve("governance-approver", true, "Approved with rollback snapshot.", 1_786_201_003); ApprovePlanButton.IsEnabled = false; ApplyPlanButton.IsEnabled = true; RefreshPlan(); } catch (Exception error) { ShowError(error); } }
    private void ApplyPlanButton_OnClick(object? sender, RoutedEventArgs e)
    {
        try { if (_change is null || _realGraph is null) return; _applied = _change.Apply(_realGraph, "change-operator", 1_786_201_004); _currentGraph = _applied.Graph; ApplyPlanButton.IsEnabled = false; DriftButton.IsEnabled = true; RollbackButton.IsEnabled = true; RefreshPlan(); }
        catch (Exception error) { ShowError(error); }
    }
    private void DriftButton_OnClick(object? sender, RoutedEventArgs e)
    {
        try { if (_change is null || _applied is null) return; var drift = _applied.Graph with { Edges = _applied.Graph.Edges.Append(new CanvasEdge("ui-drift", "platform_owner", "consequence:draft_form", "bypass", null, 1_786_201_005, long.MaxValue)).ToArray() }; _change.DetectDrift(drift, "drift-monitor", 1_786_201_005); DriftButton.IsEnabled = false; RefreshPlan(); }
        catch (Exception error) { ShowError(error); }
    }
    private void RollbackButton_OnClick(object? sender, RoutedEventArgs e) { try { if (_change is null) return; _currentGraph = _change.Rollback("change-operator", 1_786_201_006); RollbackButton.IsEnabled = false; RefreshPlan(); } catch (Exception error) { ShowError(error); } }
    private void RefreshPlan()
    {
        PlanStateText.Text = _change?.State.ToString() ?? "Draft";
        PowerDeltaText.Text = _applied is null ? string.Empty : $"Power gained: {string.Join(", ", _applied.PowerDelta.GainedConsequences)}\nPower lost: {string.Join(", ", _applied.PowerDelta.LostConsequences)}";
        PlanHistoryList.ItemsSource = _change?.History.Select(item => $"{item.Kind,-18} {item.ActorId,-22} {item.Detail}").ToArray() ?? [];
    }

    private async void RunScenarioButton_OnClick(object? sender, RoutedEventArgs e) { try { await RunSelectedScenarioAsync(false); } catch (Exception error) { ShowError(error); } }
    private async void VerifyParityButton_OnClick(object? sender, RoutedEventArgs e) { try { await RunSelectedScenarioAsync(true); } catch (Exception error) { ShowError(error); } }
    private async Task RunSelectedScenarioAsync(bool verifyCli)
    {
        if (_realGraph is null) throw new InvalidOperationException("Node graph is not loaded.");
        var id = ScenarioSelector.SelectedItem?.ToString() ?? throw new InvalidOperationException("Select a scenario.");
        var scenario = _scenarios.Single(item => item.Id == id);
        _scenarioResult = new DeterministicScenarioEngine().Run(_realGraph, scenario);
        if (verifyCli)
        {
            var cli = await RunCliAsync(scenario);
            if (cli.ResultHash != _scenarioResult.ResultHash) throw new InvalidOperationException("Scenario CLI and UI hashes differ.");
            OperationsStatus.Text = "CLI = UI / " + cli.ResultHash;
        }
        RefreshScenario();
    }
    private async Task<ScenarioResult> RunCliAsync(ScenarioDefinition scenario)
    {
        var cli = ExecutableLocator.FindDevBuildArtifact(
            "AIPC_SCENARIO_CLI_PATH",
            Path.Combine("workbench", "dotnet", "Aipc.ScenarioCli", "bin", "Debug", "net10.0", "Aipc.ScenarioCli.dll"))
            ?? throw new FileNotFoundException($"Aipc.ScenarioCli.dll was not found. Set AIPC_SCENARIO_CLI_PATH or {ExecutableLocator.DevWorkspaceRootVariable}.");
        var start = new ProcessStartInfo("dotnet") { RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true, StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8 };
        start.ArgumentList.Add(cli); start.ArgumentList.Add("run-json");
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start Scenario CLI.");
        await process.StandardInput.WriteAsync(JsonSerializer.Serialize(new ScenarioCliRequest(_realGraph!, scenario), CanvasJson.Options)); process.StandardInput.Close();
        var output = process.StandardOutput.ReadToEndAsync(); var error = process.StandardError.ReadToEndAsync(); await process.WaitForExitAsync();
        if (process.ExitCode != 0) throw new InvalidOperationException(await error);
        return JsonSerializer.Deserialize<ScenarioResult>(await output, CanvasJson.Options) ?? throw new InvalidOperationException("Scenario CLI returned no result.");
    }
    private async void ExportScenarioButton_OnClick(object? sender, RoutedEventArgs e)
    {
        try { if (_scenarioResult is null) await RunSelectedScenarioAsync(false); var path = Path.Combine(_repoRoot!, "release", "evidence", "e17", "ui-scenario.signed.json"); await File.WriteAllTextAsync(path, JsonSerializer.Serialize(SignedExportService.Sign("scenario-replay", _scenarioResult!, "e17-local", SigningKey()), CanvasJson.Options)); OperationsStatus.Text = path; }
        catch (Exception error) { ShowError(error); }
    }
    private void RefreshScenario()
    {
        if (_scenarioResult is null) return; ScenarioHashText.Text = _scenarioResult.ResultHash; ScenarioEventList.ItemsSource = _scenarioResult.Events.Select(item => $"{item.Index:D2}  {item.Kind,-18} {item.Detail}").ToArray(); ScenarioResultBox.Text = JsonSerializer.Serialize(_scenarioResult, CanvasJson.Options);
    }

    private void UpdateFrameSummary()
    {
        if (_largeGraph is null || Canvas is null || FrameSummaryText is null) return;
        var frame = _engine.Frame(_largeGraph, Canvas.Viewport with { Width = Math.Max(Canvas.Bounds.Width, 800), Height = Math.Max(Canvas.Bounds.Height, 500) }, Canvas.Epoch, Canvas.Mode);
        FrameSummaryText.Text = $"{frame.Tier} zoom\n{frame.Nodes.Count:N0} visible / {frame.TotalActiveNodes:N0} active\n{frame.Edges.Count:N0} visible edges\n{frame.StateHash}";
    }
    private byte[] SigningKey() => Convert.FromBase64String(Environment.GetEnvironmentVariable("AIPC_E17_SIGNING_KEY") ?? throw new InvalidOperationException("AIPC_E17_SIGNING_KEY is required."));
    private void ShowError(Exception error) { OperationsStatus.Text = error.Message; OperationsStatus.Foreground = Avalonia.Media.Brushes.LightCoral; }
    private static string Required(string? value, string name) => string.IsNullOrWhiteSpace(value) ? throw new InvalidOperationException($"{name} is required.") : value;
    private static string FindRepositoryRoot()
    {
        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current is not null) { if (File.Exists(Path.Combine(current.FullName, "00_PROJECT_CONTROL", "ROADMAP_EXECUTION.md"))) return current.FullName; current = current.Parent; }
        throw new DirectoryNotFoundException("AIPC repository root was not found.");
    }
}
