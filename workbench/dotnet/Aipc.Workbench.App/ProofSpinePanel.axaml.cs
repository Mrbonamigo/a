using System.Text.Json;
using Aipc.ProofSpine;
using Avalonia.Controls;
using Avalonia.Interactivity;

namespace Aipc.Workbench.App;

public sealed partial class ProofSpinePanel : UserControl
{
    private ProofSpineReview? _review;
    private string? _repoRoot;
    private string _locale = "pt-BR";

    public ProofSpinePanel() { InitializeComponent(); Loaded += async (_, _) => await LoadAsync(); }
    public void SetLocale(string locale)
    {
        _locale = locale == "pt-BR" ? "pt-BR" : "en-US";
        HeadingText.Text = _locale == "pt-BR" ? "Decisões, Proof Spine e Assurance" : "Decisions, Proof Spine & Assurance";
        DecisionTab.Header = _locale == "pt-BR" ? "Decisões de Runtime" : "Runtime Decisions";
        ProofTab.Header = "Proof Spine";
        AssuranceTab.Header = "Assurance";
        RefreshButton.Content = _locale == "pt-BR" ? "Atualizar do Node" : "Refresh from Node";
    }
    public void SelectDecision() => SpineTabs.SelectedIndex = 0;
    public void SelectProof() => SpineTabs.SelectedIndex = 1;
    public void SelectAssurance() => SpineTabs.SelectedIndex = 2;

    public async Task<object> PrepareEvidenceAsync(string exportDirectory)
    {
        await LoadAsync();
        if (_review is null) throw new InvalidOperationException("Proof Spine review did not load.");
        Directory.CreateDirectory(exportDirectory);
        await ExportPacketsAsync(exportDirectory);
        switch (Environment.GetEnvironmentVariable("AIPC_E18_CAPTURE_VIEW")) { case "decision": SelectDecision(); break; case "assurance": SelectAssurance(); break; default: SelectProof(); break; }
        return new { status = "passed", _review.ClaimId, _review.ClaimState, _review.DecisionId, _review.ObservedOutcome, sourceIdentityPreserved = _review.RoundTrip.All(step => step.SourceIdentity == _review.SourceIdentity), requiredLinks = _review.Links.Count, signedExports = 2 };
    }

    private async Task LoadAsync()
    {
        try
        {
            _repoRoot ??= FindRepositoryRoot();
            var targeted = JsonDocument.Parse(await File.ReadAllTextAsync(Path.Combine(_repoRoot, "release", "evidence", "e18", "targeted-tests.json"))).RootElement;
            var claimId = targeted.GetProperty("claim").GetProperty("claimId").GetString()!;
            var node = NodeCompileClient.FindNodeExecutable() ?? throw new FileNotFoundException("AIPC Node executable is missing.");
            var client = new NodeProofSpineClient(node);
            var trace = await client.DecisionTraceAsync(targeted.GetProperty("decision").GetProperty("decisionId").GetString()!);
            var claim = await client.EvaluateClaimAsync(claimId);
            var bundle = await client.ProofBundleAsync(claimId);
            var measure = await client.MeasureReportAsync(targeted.GetProperty("assurance").GetProperty("reportId").GetString()!);
            _review = new ProofSpineEngine().Compose(trace, claim, bundle, measure, "examples/v2/e18/runtime-review.aipl", 0, 194);
            RenderReview(); StatusText.Text = _locale == "pt-BR" ? "Node, Claim Ledger e measures carregados." : "Node, Claim Ledger, and measures loaded.";
        }
        catch (Exception error) { StatusText.Text = error.Message; StatusText.Foreground = Avalonia.Media.Brushes.LightCoral; }
    }
    private void RenderReview()
    {
        if (_review is null) return;
        DecisionIdText.Text = _review.DecisionId; DecisionEffectText.Text = _review.DecisionEffect; PolicyHashText.Text = _review.SourceIdentity.PolicyHash;
        OutcomeText.Text = _review.ObservedOutcome; AcknowledgementText.Text = "signed / acknowledged";
        var decision = _review.DecisionTrace.GetProperty("decision");
        ObligationList.ItemsSource = decision.GetProperty("obligations").EnumerateArray().Select((item, index) => $"{index + 1:D2}  {item}").ToArray();
        DecisionJsonBox.Text = JsonSerializer.Serialize(_review.DecisionTrace, ProofSpineJson.Options);
        SourceIdentityText.Text = $"{_review.SourceIdentity.SourceId}\n{_review.SourceIdentity.StartOffset}..{_review.SourceIdentity.EndOffset}\n{_review.SourceIdentity.PolicyHash}";
        ClaimStateText.Text = _review.ClaimState.ToUpperInvariant();
        RequiredLinkList.ItemsSource = _review.Links.Select(item => $"{item.State,-12} {item.Kind}\n{item.Detail}").ToArray();
        OrphanList.ItemsSource = _review.Orphans.Count == 0 ? new[] { "No control/evidence orphans" } : _review.Orphans.Select(item => $"{item.Kind}: {item.Reason}").ToArray();
        var measure = _review.MeasureReport; MeasureSummaryText.Text = $"{measure.GetProperty("measureId").GetString()}\nstate: {measure.GetProperty("state").GetString()}\nreport: {measure.GetProperty("reportId").GetString()}";
        AssuranceJsonBox.Text = JsonSerializer.Serialize(measure, ProofSpineJson.Options); ShowClaim();
    }
    private void ShowClaim() { if (_review is null) return; ReviewSurfaceText.Text = "Claim"; ReviewDetailBox.Text = JsonSerializer.Serialize(_review.Claim, ProofSpineJson.Options); }
    private void ShowSource() { if (_review is null || _repoRoot is null) return; ReviewSurfaceText.Text = "Source policy"; ReviewDetailBox.Text = File.ReadAllText(Path.Combine(_repoRoot, _review.SourceIdentity.SourceId.Replace('/', Path.DirectorySeparatorChar))); }
    private void ShowOutcome() { if (_review is null) return; ReviewSurfaceText.Text = "Observed outcome"; ReviewDetailBox.Text = JsonSerializer.Serialize(_review.DecisionTrace.GetProperty("enforcement"), ProofSpineJson.Options); }
    private async void RefreshButton_OnClick(object? sender, RoutedEventArgs e) => await LoadAsync();
    private void ClaimButton_OnClick(object? sender, RoutedEventArgs e) => ShowClaim();
    private void SourceButton_OnClick(object? sender, RoutedEventArgs e) => ShowSource();
    private void OutcomeButton_OnClick(object? sender, RoutedEventArgs e) => ShowOutcome();
    private void BackButton_OnClick(object? sender, RoutedEventArgs e) => ShowClaim();
    private async void ExportPacketsButton_OnClick(object? sender, RoutedEventArgs e) { try { await ExportPacketsAsync(Path.Combine(_repoRoot!, "release", "evidence", "e18", "ui-exports")); StatusText.Text = "PT-BR + EN-US signed packets exported."; } catch (Exception error) { StatusText.Text = error.Message; } }
    private async Task ExportPacketsAsync(string directory)
    {
        if (_review is null) throw new InvalidOperationException("Review is not loaded."); Directory.CreateDirectory(directory);
        var key = Convert.FromBase64String(Environment.GetEnvironmentVariable("AIPC_E18_SIGNING_KEY") ?? throw new InvalidOperationException("AIPC_E18_SIGNING_KEY is required."));
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        foreach (var locale in new[] { "pt-BR", "en-US" }) { var packet = ProofSpineEngine.Export(_review, locale, key, now); if (!ProofSpineEngine.Verify(packet, key)) throw new InvalidOperationException("Packet signature failed."); await File.WriteAllTextAsync(Path.Combine(directory, $"evidence-packet.{locale}.json"), JsonSerializer.Serialize(packet, ProofSpineJson.Options)); }
    }
    private static string FindRepositoryRoot() { var current = new DirectoryInfo(AppContext.BaseDirectory); while (current is not null) { if (File.Exists(Path.Combine(current.FullName, "00_PROJECT_CONTROL", "ROADMAP_EXECUTION.md"))) return current.FullName; current = current.Parent; } throw new DirectoryNotFoundException("AIPC repository root was not found."); }
}
