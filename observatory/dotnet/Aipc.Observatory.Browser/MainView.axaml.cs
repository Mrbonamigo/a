using Aipc.Crypto.Pqc;
using Aipc.Observatory.Shared;
using Avalonia.Controls;
using Avalonia.Interactivity;
using System.Reflection;
using System.Text.Json;

namespace Aipc.Observatory.Browser;

public sealed partial class MainView : UserControl
{
    private string _locale = "pt-BR";
    private bool _refreshing;
    private readonly PartnerProfile _institutional = new("institutional-review", ObservatoryContract.Routes.Select(r => r.Id).ToArray(), ["nodeHealth", "activeCharters", "claimState", "claims", "freshness", "limitations", "reasons", "obligations", "acknowledgements", "outcomes", "timeline", "affectedScope", "redress", "closure", "profile", "result", "buildHash"], ["secret", "connectorCredential", "personalData"]);
    private readonly PartnerProfile _partner = new("design-partner", ["overview", "authority", "claims", "decisions", "incidents", "conformance", "snapshot"], ["nodeHealth", "claimState", "freshness", "limitations", "reasons", "obligations", "outcomes", "affectedScope", "redress", "profile", "result"], ["principal", "secret", "connectorCredential", "personalData", "internalOwner"]);
    private PartnerProfile Profile => PartnerSwitch.IsChecked == true ? _partner : _institutional;
    public MainView() { InitializeComponent(); RouteList.SelectedIndex = 0; Refresh(); }
    private void Refresh()
    {
        if (_refreshing) return; _refreshing = true;
        var routes = ObservatoryContract.Routes.Where(route => Profile.AllowedRoutes.Contains(route.Id)).ToArray(); RouteList.ItemsSource = routes.Select(route => _locale == "pt-BR" ? route.LabelPtBr : route.LabelEnUs).ToArray();
        ProfileText.Text = $"Profile: {Profile.Id}"; ProductText.Text = _locale == "pt-BR" ? "Observatory • SOMENTE LEITURA" : "Observatory • READ-ONLY"; SecurityText.Text = _locale == "pt-BR" ? "SOMENTE LEITURA • SEM SECRETS NO BROWSER" : "READ-ONLY • NO BROWSER SECRETS"; SessionTitle.Text = _locale == "pt-BR" ? "Sessão segura" : "Secure session";
        if (RouteList.SelectedIndex < 0 || RouteList.SelectedIndex >= routes.Length) RouteList.SelectedIndex = 0; Render(routes[Math.Max(RouteList.SelectedIndex, 0)]); _refreshing = false;
    }
    private void Render(ObservatoryRoute route)
    {
        RouteTitleText.Text = _locale == "pt-BR" ? route.LabelPtBr : route.LabelEnUs; RouteDescriptionText.Text = route.Id switch { "overview" => L("Saúde do Node, Charters ativos, drift e estados de claim.", "Node health, active Charters, drift, and claim states."), "claims" => L("Proof, freshness, verifier e limitations sem esconder gaps.", "Proof, freshness, verifier, and limitations without hiding gaps."), "decisions" => L("Reasons, obligations, acknowledgements e outcomes filtrados.", "Filtered reasons, obligations, acknowledgements, and outcomes."), "incidents" => L("Timeline, affected scope, redress e closure evidence.", "Timeline, affected scope, redress, and closure evidence."), _ => L("Surface read-only derivada de contratos públicos e snapshots assinados.", "Read-only surface derived from public contracts and signed snapshots.") };
        MetricPanel.Children.Clear(); foreach (var metric in Metrics(route.Id)) MetricPanel.Children.Add(new Border { Background = Avalonia.Media.Brush.Parse("#17252B"), Padding = new Avalonia.Thickness(14), Margin = new Avalonia.Thickness(0, 0, 10, 10), CornerRadius = new Avalonia.CornerRadius(5), Child = new TextBlock { Text = metric, Foreground = Avalonia.Media.Brush.Parse("#E6EEF3") } });
        DetailTitleText.Text = L("Dados permitidos pelo profile", "Fields allowed by profile"); DetailList.ItemsSource = route.RequiredFields.Select(field => Profile.AllowedFields.Contains(field) ? $"✓ {field}" : $"REDACTED  {field}").ToArray(); LimitationText.Text = L("Freshness: 2 min • limitations: reference snapshot; privileged mutations unavailable.", "Freshness: 2 min • limitations: reference snapshot; privileged mutations unavailable.");
    }
    private string[] Metrics(string id) => id switch { "overview" => ["Node READY", "Charters 6 active", "Claims 1 verified / 2 limited"], "authority" => ["Paths 25", "Bypasses 19", "Blast consequences 2"], "claims" => ["Fresh 1", "Stale 1", "Proof gaps 2"], "decisions" => ["Permit 1", "Obligations 2", "Acknowledged 1"], "incidents" => ["Open 0", "Closed 1", "Redress complete"], "conformance" => ["Profile reference-core", "Conformant", "Expiry visible"], "snapshot" => ["Signature verified", "Offline", "Scoped"], _ => ["Explicit role", "Read-only", "Audited"] };
    private string L(string pt, string en) => _locale == "pt-BR" ? pt : en;
    private void PtButton_OnClick(object? sender, RoutedEventArgs e) { _locale = "pt-BR"; Refresh(); }
    private void EnButton_OnClick(object? sender, RoutedEventArgs e) { _locale = "en-US"; Refresh(); }
    private void PartnerSwitch_OnIsCheckedChanged(object? sender, RoutedEventArgs e) => Refresh();
    private void RouteList_OnSelectionChanged(object? sender, SelectionChangedEventArgs e) => Refresh();
    private void SnapshotButton_OnClick(object? sender, RoutedEventArgs e) => VerifySnapshot();

    private void VerifySnapshot()
    {
        SnapshotButton.IsEnabled = false;
        try
        {
            var assembly = Assembly.GetExecutingAssembly();
            var snapshotJson = ReadEmbeddedResource(assembly, "snapshot.json");
            var trustStoreJson = ReadEmbeddedResource(assembly, "trust-store.json");
            var snapshot = JsonSerializer.Deserialize<ObservatorySnapshot>(snapshotJson, PqcJson.Options)
                ?? throw new InvalidOperationException("invalid snapshot");
            var pinnedTrustStore = JsonSerializer.Deserialize<PqcTrustStore>(trustStoreJson, PqcJson.Options)
                ?? throw new InvalidOperationException("invalid pinned trust store");
            var verified = ObservatoryContract.Verify(snapshot, pinnedTrustStore, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            SnapshotButton.Content = verified ? L("Snapshot PQC verificado ✓", "PQC Snapshot verified ✓") : L("Snapshot inválido", "Invalid snapshot");
        }
        catch
        {
            SnapshotButton.Content = L("Snapshot indisponível", "Snapshot unavailable");
        }
        finally { SnapshotButton.IsEnabled = true; }
    }

    private static string ReadEmbeddedResource(Assembly assembly, string suffix)
    {
        var resourceName = assembly.GetManifestResourceNames()
            .SingleOrDefault(name => name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
            ?? throw new InvalidOperationException($"embedded resource '{suffix}' missing");
        using var stream = assembly.GetManifestResourceStream(resourceName)
            ?? throw new InvalidOperationException($"embedded resource '{suffix}' unavailable");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }
}
