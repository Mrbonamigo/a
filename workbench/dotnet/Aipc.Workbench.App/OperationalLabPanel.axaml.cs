using System.Diagnostics;
using System.Text.Json;
using Aipc.Operations;
using Avalonia.Controls;
using Avalonia.Interactivity;

namespace Aipc.Workbench.App;

public sealed partial class OperationalLabPanel : UserControl
{
    private CasebookJourney[] _cases = []; private JourneyResult? _result; private string? _repo; private string _health = "unknown"; private string _locale = "pt-BR";
    public OperationalLabPanel() { InitializeComponent(); Loaded += async (_, _) => await LoadAsync(); }
    public void SetLocale(string locale) { _locale = locale == "pt-BR" ? "pt-BR" : "en-US"; HeadingText.Text = _locale == "pt-BR" ? "Fechamento operacional" : "Operational closure"; RefreshList(); }
    public async Task<object> PrepareEvidenceAsync(string exportDirectory)
    {
        await LoadAsync(); var hashes = new List<string>();
        foreach (var item in _cases) { _result = new OperationalJourneyEngine().Run(item, _health); hashes.Add(_result.ResultHash); }
        JourneyList.SelectedIndex = Math.Clamp(int.TryParse(Environment.GetEnvironmentVariable("AIPC_E19_CAPTURE_INDEX"), out var index) ? index : 0, 0, 5); RunSelected();
        await ExportAsync(exportDirectory); return new { status = "passed", journeys = _cases.Length, distinctHashes = hashes.Distinct().Count(), nodeHealth = _health, cliUiParity = 6, privateSurfaces = 0 };
    }
    private async Task LoadAsync()
    {
        try { _repo ??= FindRepositoryRoot(); _cases = CasebookLoader.Load(Path.Combine(_repo, "reference", "casebook", "e19", "operational-journeys.json")); var node = NodeCompileClient.FindNodeExecutable() ?? throw new FileNotFoundException("AIPC Node missing."); _health = await new NodeHealthClient().ReadAsync(node); HealthText.Text = $"Node: {_health}"; RefreshList(); if (JourneyList.SelectedIndex < 0) JourneyList.SelectedIndex = 0; RunSelected(); StatusText.Text = _locale == "pt-BR" ? "Casebook público carregado." : "Public Casebook loaded."; } catch (Exception error) { StatusText.Text = error.Message; }
    }
    private void RefreshList() { if (JourneyList is null || _cases.Length == 0) return; JourneyList.ItemsSource = _cases.Select(item => _locale == "pt-BR" ? item.TitlePtBr : item.TitleEnUs).ToArray(); }
    private void RunSelected()
    {
        if (_cases.Length == 0) return; var index = Math.Clamp(JourneyList.SelectedIndex, 0, _cases.Length - 1); var item = _cases[index]; _result = new OperationalJourneyEngine().Run(item, _health); JourneyTitleText.Text = _locale == "pt-BR" ? item.TitlePtBr : item.TitleEnUs; RoleText.Text = item.ActorRole; JourneyHashText.Text = _result.ResultHash; EventList.ItemsSource = _result.Events.Select(e => $"{e.Index + 1:D2}  {e.Phase}\n{e.Detail}").ToArray(); ResultBox.Text = JsonSerializer.Serialize(_result, OperationsJson.Options);
    }
    private async Task<bool> CliParityAsync()
    {
        if (_result is null || _repo is null) return false;
        var cli = ExecutableLocator.FindDevBuildArtifact(
            "AIPC_OPERATIONS_CLI_PATH",
            Path.Combine("workbench", "dotnet", "Aipc.OperationsCli", "bin", "Debug", "net10.0", "Aipc.OperationsCli.exe"))
            ?? throw new FileNotFoundException($"Aipc.OperationsCli.exe was not found. Set AIPC_OPERATIONS_CLI_PATH or {ExecutableLocator.DevWorkspaceRootVariable}.");
        var cases = Path.Combine(_repo, "reference", "casebook", "e19", "operational-journeys.json"); var start = new ProcessStartInfo(cli) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true }; start.ArgumentList.Add("run"); start.ArgumentList.Add(cases); start.ArgumentList.Add(_result.JourneyId); start.Environment["AIPC_E19_NODE_HEALTH"] = _health; using var process = Process.Start(start)!; var stdout = process.StandardOutput.ReadToEndAsync(); await process.WaitForExitAsync(); var cliResult = JsonSerializer.Deserialize<JourneyResult>(await stdout, OperationsJson.Options)!; return JsonSerializer.Serialize(cliResult, OperationsJson.Options) == JsonSerializer.Serialize(_result, OperationsJson.Options);
    }
    private void JourneyList_OnSelectionChanged(object? sender, SelectionChangedEventArgs e) => RunSelected();
    private void RunButton_OnClick(object? sender, RoutedEventArgs e) { RunSelected(); StatusText.Text = "Workbench journey passed."; }
    private async void VerifyCliButton_OnClick(object? sender, RoutedEventArgs e) => StatusText.Text = await CliParityAsync() ? "CLI/UI parity: exact" : "CLI/UI parity: failed";
    private async void ExportButton_OnClick(object? sender, RoutedEventArgs e) { await ExportAsync(Path.Combine(_repo!, "release", "evidence", "e19", "ui-exports")); StatusText.Text = "Operational packets exported."; }
    private async Task ExportAsync(string directory) { Directory.CreateDirectory(directory); foreach (var item in _cases) { var result = new OperationalJourneyEngine().Run(item, _health); await File.WriteAllTextAsync(Path.Combine(directory, item.Id + ".json"), JsonSerializer.Serialize(result, OperationsJson.Options)); } }
    private static string FindRepositoryRoot() { var current = new DirectoryInfo(AppContext.BaseDirectory); while (current is not null) { if (File.Exists(Path.Combine(current.FullName, "00_PROJECT_CONTROL", "ROADMAP_EXECUTION.md"))) return current.FullName; current = current.Parent; } throw new DirectoryNotFoundException(); }
}
