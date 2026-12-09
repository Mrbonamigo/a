using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;

namespace Aipc.Workbench.App;

public sealed partial class MainWindow : Window
{
    private readonly LocalizationService _localization = new();
    private readonly WorkbenchSession _session;
    private IReadOnlyList<WorkbenchCommand> _paletteCommands = [];
    private CancellationTokenSource? _checkpointDelay;
    private bool _suppressEditorChange = true;

    public MainWindow()
    {
        InitializeComponent();
        var stateRoot = Environment.GetEnvironmentVariable("AIPC_WORKBENCH_STATE_ROOT");
        if (string.IsNullOrWhiteSpace(stateRoot)) stateRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AIPC", "Workbench");
        _session = new WorkbenchSession(stateRoot);
        RoleSelector.SelectedIndex = 1;
        ApplyLocale("pt-BR");
        NotificationBar.IsVisible = false;
        Loaded += MainWindow_OnLoaded;
    }

    private async void MainWindow_OnLoaded(object? sender, RoutedEventArgs e)
    {
        await _session.InitializeAsync();
        ApplyLayout(_session.Layout);
        UpdateStateChrome();
        var automationFile = Environment.GetEnvironmentVariable("AIPC_WORKBENCH_AUTOMATION_FILE");
        if (!string.IsNullOrWhiteSpace(automationFile) && File.Exists(automationFile)) await OpenPathAsync(automationFile);
    }

    public void SetLocaleForEvidence(string locale) => ApplyLocale(locale);

    public async Task<CompileResult?> PrepareAutomationAsync()
    {
        var file = Environment.GetEnvironmentVariable("AIPC_WORKBENCH_AUTOMATION_FILE");
        if (!string.IsNullOrWhiteSpace(file) && File.Exists(file) && _session.Workspace.Current is null) await OpenPathAsync(file);
        return await CompileCurrentAsync();
    }

    public async Task<object> PrepareAuthoringAutomationAsync(string exportDirectory)
    {
        PrimaryWorkspaceTabs.SelectedItem = GovernanceAuthoringTab;
        return await GovernanceAuthoringPanel.PrepareEvidenceAsync(exportDirectory);
    }

    public async Task<object> PrepareAuthoringBadCaseAutomationAsync()
    {
        PrimaryWorkspaceTabs.SelectedItem = GovernanceAuthoringTab;
        return await GovernanceAuthoringPanel.PrepareBadCaseEvidenceAsync();
    }

    public async Task<object> PrepareE17AutomationAsync(string exportDirectory)
    {
        PrimaryWorkspaceTabs.SelectedItem = GovernanceOperationsTab;
        return await GovernanceOperationsPanel.PrepareEvidenceAsync(exportDirectory);
    }

    public async Task<object> PrepareE18AutomationAsync(string exportDirectory)
    {
        PrimaryWorkspaceTabs.SelectedItem = ProofSpineWorkspaceTab;
        return await ProofSpinePanel.PrepareEvidenceAsync(exportDirectory);
    }

    public async Task<object> PrepareE19AutomationAsync(string exportDirectory)
    {
        await SetLayoutAsync(DockLayoutState.Focused);
        PrimaryWorkspaceTabs.SelectedItem = OperationalLabWorkspaceTab;
        return await OperationalLabPanel.PrepareEvidenceAsync(exportDirectory);
    }

    private void PtBrButton_OnClick(object? sender, RoutedEventArgs e) => ApplyLocale("pt-BR");
    private void EnUsButton_OnClick(object? sender, RoutedEventArgs e) => ApplyLocale("en-US");

    private void ApplyLocale(string locale)
    {
        _localization.SetLocale(locale);
        Title = _localization["window.title"];
        WindowHeadingText.Text = _localization["heading"];
        OpenButton.Content = _localization["action.open"];
        CompileButton.Content = _localization["action.compile"];
        PaletteButton.Content = _localization["action.palette"];
        SourceNavText.Text = _localization["nav.source"];
        ConstitutionNavText.Text = locale == "pt-BR" ? "Const." : "Const.";
        CharterNavText.Text = "Charter";
        GovernanceAuthoringTab.Header = locale == "pt-BR" ? "Autoria de governance" : "Governance authoring";
        PolicySourceTab.Header = locale == "pt-BR" ? "Source de policy" : "Policy source";
        GovernanceAuthoringPanel.SetLocale(locale);
        GovernanceOperationsTab.Header = locale == "pt-BR" ? "Operações de autoridade" : "Authority operations";
        OperationsNavText.Text = locale == "pt-BR" ? "Oper." : "Ops";
        GovernanceOperationsPanel.SetLocale(locale);
        ProofSpineWorkspaceTab.Header = "Proof Spine";
        ProofNavText.Text = "Proof";
        ProofSpinePanel.SetLocale(locale);
        OperationalLabWorkspaceTab.Header = locale == "pt-BR" ? "Laboratório Operacional" : "Operational Lab";
        OperationalLabNavText.Text = "Lab";
        OperationalLabPanel.SetLocale(locale);
        DiagnosticsNavText.Text = _localization["nav.diagnostics"];
        NodeNavText.Text = _localization["nav.node"];
        RecoveryNavText.Text = _localization["nav.recovery"];
        SourceLabel.Text = _localization["source"];
        InspectorLabel.Text = _localization["inspector"];
        DiagnosticsLabel.Text = _localization["diagnostics"];
        ResultLabel.Text = _localization["result"];
        RoleLabel.Text = _localization["role"];
        NodeLabel.Text = _localization["node"];
        LayoutLabel.Text = _localization["layout"];
        RecoveryLabel.Text = _localization["recovery"];
        PaletteSearchBox.PlaceholderText = _localization["palette.search"];
        PaletteHintText.Text = _localization["palette.hint"];
        StatusBarCenterText.Text = _localization["status.native"];
        if (string.IsNullOrWhiteSpace(StatusText.Text)) StatusText.Text = _localization["ready"];
        AutomationProperties.SetName(OpenButton, _localization["accessibility.open"]);
        AutomationProperties.SetName(CompileButton, _localization["accessibility.compile"]);
        AutomationProperties.SetName(PaletteButton, _localization["accessibility.palette"]);
        AutomationProperties.SetName(SourceEditor, _localization["accessibility.source"]);
        AutomationProperties.SetName(DiagnosticList, _localization["accessibility.result"]);
        AutomationProperties.SetName(PaletteSearchBox, _localization["accessibility.paletteSearch"]);
        PtBrButton.BorderBrush = locale == "pt-BR" ? Avalonia.Media.Brushes.MediumAquamarine : Avalonia.Media.Brushes.DimGray;
        EnUsButton.BorderBrush = locale == "en-US" ? Avalonia.Media.Brushes.MediumAquamarine : Avalonia.Media.Brushes.DimGray;
        RefreshPalette();
        UpdateStateChrome();
    }

    private async void OpenButton_OnClick(object? sender, RoutedEventArgs e)
    {
        var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = _localization["action.open"], AllowMultiple = false,
            FileTypeFilter = [new FilePickerFileType("AIPL") { Patterns = ["*.aipl"] }]
        });
        var path = files.FirstOrDefault()?.TryGetLocalPath();
        if (!string.IsNullOrWhiteSpace(path)) await OpenPathAsync(path);
    }

    private async Task OpenPathAsync(string path)
    {
        try
        {
            var document = await _session.OpenAsync(path);
            _suppressEditorChange = true;
            SourceEditor.Text = document.Source;
            _suppressEditorChange = false;
            PrimaryWorkspaceTabs.SelectedItem = PolicySourceTab;
            WorkspacePathText.Text = document.Path;
            StatusText.Text = _localization["ready"];
            DiagnosticList.ItemsSource = Array.Empty<string>();
            PolicyList.ItemsSource = Array.Empty<string>();
            ShowNotification("information", $"{_localization["notification.opened"]} {Path.GetFileName(document.Path)}");
            SourceEditor.Focus();
            UpdateStateChrome();
        }
        catch (Exception error) { ShowNotification("violation", error.Message); }
    }

    private async void CompileButton_OnClick(object? sender, RoutedEventArgs e) => await CompileCurrentAsync();

    private async Task<CompileResult?> CompileCurrentAsync()
    {
        var nodePath = NodeCompileClient.FindNodeExecutable();
        if (nodePath is null) { StatusText.Text = _localization["node.missing"]; ShowNotification("violation", StatusText.Text); return null; }
        if (_session.Workspace.Current is null) { ShowNotification("exception", _localization["workspace.missing"]); return null; }
        CompileButton.IsEnabled = false;
        StatusText.Text = _localization["working"];
        try
        {
            _session.Workspace.UpdateSource(SourceEditor.Text ?? string.Empty);
            var result = await _session.CompileAndPersistAsync(nodePath, _localization.Locale);
            StatusText.Text = result.Ok ? _localization["success"] : _localization["failure"];
            StatusText.Foreground = result.Ok ? Avalonia.Media.Brushes.MediumAquamarine : Avalonia.Media.Brushes.LightCoral;
            FingerprintText.Text = result.SourceFingerprint;
            PolicyList.ItemsSource = result.Policies.Select(policy => $"{policy.Id}  /  {policy.Effect}").ToArray();
            DiagnosticList.ItemsSource = result.Diagnostics.Select(item => $"{item.Code}  L{item.Line}:{item.Column}  {item.Message}").ToArray();
            DiagnosticCountText.Text = result.Diagnostics.Count.ToString(System.Globalization.CultureInfo.InvariantCulture);
            ShowNotification(result.Ok ? "verified" : "violation", result.Ok ? _localization["notification.persisted"] : _localization["notification.diagnostics"]);
            UpdateStateChrome();
            return result;
        }
        catch (Exception error) { StatusText.Text = error.Message; StatusText.Foreground = Avalonia.Media.Brushes.LightCoral; ShowNotification("violation", error.Message); return null; }
        finally { CompileButton.IsEnabled = true; }
    }

    private async void SourceEditor_OnTextChanged(object? sender, TextChangedEventArgs e)
    {
        if (_suppressEditorChange || _session.Workspace.Current is null) return;
        _session.Workspace.UpdateSource(SourceEditor.Text ?? string.Empty);
        DirtyStateText.Text = "●";
        _checkpointDelay?.Cancel(); _checkpointDelay?.Dispose(); _checkpointDelay = new CancellationTokenSource();
        try { await Task.Delay(250, _checkpointDelay.Token); await _session.CheckpointAsync(_checkpointDelay.Token); UpdateStateChrome(); }
        catch (OperationCanceledException) { }
    }

    private void PaletteButton_OnClick(object? sender, RoutedEventArgs e) => OpenPalette();
    private void OpenPalette() { PaletteOverlay.IsVisible = true; PaletteSearchBox.Text = string.Empty; RefreshPalette(); PaletteSearchBox.Focus(); }
    private void ClosePalette() { PaletteOverlay.IsVisible = false; SourceEditor.Focus(); }
    private void PaletteSearchBox_OnTextChanged(object? sender, TextChangedEventArgs e) => RefreshPalette();
    private void RefreshPalette()
    {
        _paletteCommands = _session.Commands.Search(PaletteSearchBox?.Text, _session.Permissions);
        if (PaletteList is not null) PaletteList.ItemsSource = _paletteCommands.Select(command => $"{_localization[command.LabelKey]}    {command.Gesture}").ToArray();
    }
    private async void PaletteList_OnDoubleTapped(object? sender, TappedEventArgs e) => await ExecuteSelectedPaletteCommandAsync();
    private async void PaletteSearchBox_OnKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape) { ClosePalette(); e.Handled = true; }
        else if (e.Key == Key.Enter) { await ExecuteSelectedPaletteCommandAsync(); e.Handled = true; }
        else if (e.Key == Key.Down && PaletteList.ItemCount > 0) { PaletteList.SelectedIndex = Math.Min(PaletteList.SelectedIndex + 1, PaletteList.ItemCount - 1); PaletteList.Focus(); e.Handled = true; }
    }
    private async Task ExecuteSelectedPaletteCommandAsync()
    {
        var index = PaletteList.SelectedIndex < 0 ? 0 : PaletteList.SelectedIndex;
        if (index >= _paletteCommands.Count) return;
        var id = _paletteCommands[index].Id;
        ClosePalette();
        await ExecuteCommandAsync(id);
    }

    private async Task ExecuteCommandAsync(string id)
    {
        switch (id)
        {
            case "workspace.open": OpenButton_OnClick(this, new RoutedEventArgs()); break;
            case "policy.compile": await CompileCurrentAsync(); break;
            case "layout.focus": await SetLayoutAsync(DockLayoutState.Focused); break;
            case "layout.operational": await SetLayoutAsync(DockLayoutState.Operational); break;
            case "layout.forensic": await SetLayoutAsync(DockLayoutState.Forensic); break;
            case "dock.inspector": await SetLayoutAsync(_session.Layout with { InspectorVisible = !_session.Layout.InspectorVisible }); break;
            case "dock.diagnostics": await SetLayoutAsync(_session.Layout with { BottomVisible = !_session.Layout.BottomVisible }); break;
            case "workspace.recover": await RecoverAsync(); break;
        }
    }

    private async void FocusedLayoutButton_OnClick(object? sender, RoutedEventArgs e) => await SetLayoutAsync(DockLayoutState.Focused);
    private async void OperationalLayoutButton_OnClick(object? sender, RoutedEventArgs e) => await SetLayoutAsync(DockLayoutState.Operational);
    private async void ForensicLayoutButton_OnClick(object? sender, RoutedEventArgs e) => await SetLayoutAsync(DockLayoutState.Forensic);
    private async Task SetLayoutAsync(DockLayoutState layout) { await _session.SetLayoutAsync(layout); ApplyLayout(layout); ShowNotification("information", $"{_localization["notification.layout"]} {_localization[$"layout.{layout.Name}"]}"); }
    private void ApplyLayout(DockLayoutState layout)
    {
        NavigationDock.IsVisible = NavigationSplitter.IsVisible = layout.NavigationVisible;
        InspectorDock.IsVisible = InspectorSplitter.IsVisible = layout.InspectorVisible;
        BottomDock.IsVisible = BottomSplitter.IsVisible = layout.BottomVisible;
        WorkbenchGrid.ColumnDefinitions[0].Width = new GridLength(layout.NavigationVisible ? layout.NavigationWidth : 0);
        WorkbenchGrid.ColumnDefinitions[1].Width = new GridLength(layout.NavigationVisible ? 4 : 0);
        WorkbenchGrid.ColumnDefinitions[3].Width = new GridLength(layout.InspectorVisible ? 4 : 0);
        WorkbenchGrid.ColumnDefinitions[4].Width = new GridLength(layout.InspectorVisible ? layout.InspectorWidth : 0);
        WorkbenchGrid.RowDefinitions[1].Height = new GridLength(layout.BottomVisible ? 4 : 0);
        WorkbenchGrid.RowDefinitions[2].Height = new GridLength(layout.BottomVisible ? layout.BottomHeight : 0);
        UpdateStateChrome();
    }

    private void ConstitutionNavButton_OnClick(object? sender, RoutedEventArgs e) { PrimaryWorkspaceTabs.SelectedItem = GovernanceAuthoringTab; GovernanceAuthoringPanel.SelectAuthoring(); }
    private void CharterNavButton_OnClick(object? sender, RoutedEventArgs e) { PrimaryWorkspaceTabs.SelectedItem = GovernanceAuthoringTab; GovernanceAuthoringPanel.SelectCharter(); }
    private void SourceNavButton_OnClick(object? sender, RoutedEventArgs e) { PrimaryWorkspaceTabs.SelectedItem = GovernanceAuthoringTab; GovernanceAuthoringPanel.SelectStudio(); }
    private async void DiagnosticsNavButton_OnClick(object? sender, RoutedEventArgs e) { if (!_session.Layout.BottomVisible) await SetLayoutAsync(_session.Layout with { BottomVisible = true, BottomHeight = 220 }); DiagnosticList.Focus(); }
    private void NodeNavButton_OnClick(object? sender, RoutedEventArgs e) => ShowNotification(NodeCompileClient.FindNodeExecutable() is null ? "violation" : "verified", NodeCompileClient.FindNodeExecutable() is null ? _localization["node.missing"] : _localization["node.ready"]);
    private void OperationsNavButton_OnClick(object? sender, RoutedEventArgs e) { PrimaryWorkspaceTabs.SelectedItem = GovernanceOperationsTab; GovernanceOperationsPanel.SelectCanvas(); }
    private void ProofNavButton_OnClick(object? sender, RoutedEventArgs e) { PrimaryWorkspaceTabs.SelectedItem = ProofSpineWorkspaceTab; ProofSpinePanel.SelectProof(); }
    private void OperationalLabNavButton_OnClick(object? sender, RoutedEventArgs e) => PrimaryWorkspaceTabs.SelectedItem = OperationalLabWorkspaceTab;
    private async void RecoveryNavButton_OnClick(object? sender, RoutedEventArgs e) => await RecoverAsync();
    private async Task RecoverAsync()
    {
        try
        {
            _session.Permissions.Demand(WorkbenchPermission.RecoverWorkspace);
            var snapshot = await _session.Recovery.RecoverAsync();
            if (snapshot is null) { ShowNotification("information", _localization["recovery.none"]); return; }
            var document = _session.Workspace.Restore(snapshot);
            _suppressEditorChange = true; SourceEditor.Text = document.Source; _suppressEditorChange = false;
            WorkspacePathText.Text = document.Path; DirtyStateText.Text = "●"; ShowNotification("verified", _localization["recovery.restored"]); UpdateStateChrome();
        }
        catch (Exception error) { ShowNotification("violation", error.Message); }
    }

    private void RoleSelector_OnSelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (RoleSelector?.SelectedItem is not ComboBoxItem item || !Enum.TryParse<WorkbenchRole>(item.Content?.ToString(), out var role)) return;
        _session.Permissions.SetRole(role); RefreshPalette(); UpdateStateChrome();
    }
    private void DismissNotificationButton_OnClick(object? sender, RoutedEventArgs e) => NotificationBar.IsVisible = false;
    private void ShowNotification(string severity, string message) { _session.Notifications.Publish(severity, message); NotificationText.Text = message; NotificationBar.IsVisible = true; }

    private async void Window_OnKeyDown(object? sender, KeyEventArgs e)
    {
        if ((e.KeyModifiers & KeyModifiers.Control) == 0) return;
        if (e.Key == Key.K) { OpenPalette(); e.Handled = true; }
        else if (e.Key == Key.O) { OpenButton_OnClick(this, new RoutedEventArgs()); e.Handled = true; }
        else if (e.Key == Key.Enter) { await CompileCurrentAsync(); e.Handled = true; }
        else if (e.Key == Key.D1) { await SetLayoutAsync(DockLayoutState.Focused); e.Handled = true; }
        else if (e.Key == Key.D2) { await SetLayoutAsync(DockLayoutState.Operational); e.Handled = true; }
        else if (e.Key == Key.D3) { await SetLayoutAsync(DockLayoutState.Forensic); e.Handled = true; }
    }

    private void UpdateStateChrome()
    {
        if (RoleValueText is null) return;
        RoleValueText.Text = _session.Permissions.Role.ToString();
        NodeStateText.Text = NodeCompileClient.FindNodeExecutable() is null ? _localization["state.unavailable"] : _localization["state.ready"];
        NodeStateText.Foreground = NodeCompileClient.FindNodeExecutable() is null ? Avalonia.Media.Brushes.LightCoral : Avalonia.Media.Brushes.MediumAquamarine;
        LayoutValueText.Text = _localization[$"layout.{_session.Layout.Name}"];
        RecoveryStateText.Text = _session.Recovery.HasSnapshot ? _localization["state.available"] : _localization["state.clear"];
        StatusBarLeftText.Text = _session.Workspace.Current is null ? _localization["workspace.none"] : Path.GetFileName(_session.Workspace.Current.Path);
        DirtyStateText.Text = _session.Workspace.Current?.IsDirty == true ? "●" : string.Empty;
    }
}
