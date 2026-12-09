using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Aipc.Workbench.App;

public enum WorkbenchRole { Viewer, Author, Operator }
public enum WorkbenchPermission { ReadWorkspace, EditSource, CompilePolicy, PersistPolicy, ChangeLayout, RecoverWorkspace }
public enum DockRegion { Navigation, Document, Inspector, Bottom }

public sealed class PermissionService
{
    public WorkbenchRole Role { get; private set; } = WorkbenchRole.Author;
    public void SetRole(WorkbenchRole role) => Role = role;
    public bool Can(WorkbenchPermission permission) => permission switch
    {
        WorkbenchPermission.ReadWorkspace => true,
        WorkbenchPermission.ChangeLayout => true,
        WorkbenchPermission.EditSource or WorkbenchPermission.CompilePolicy => Role is WorkbenchRole.Author or WorkbenchRole.Operator,
        WorkbenchPermission.PersistPolicy or WorkbenchPermission.RecoverWorkspace => Role is WorkbenchRole.Operator or WorkbenchRole.Author,
        _ => false
    };
    public void Demand(WorkbenchPermission permission)
    {
        if (!Can(permission)) throw new UnauthorizedAccessException($"Workbench role {Role} lacks {permission}.");
    }
}

public sealed record WorkbenchCommand(string Id, string LabelKey, string Gesture, WorkbenchPermission Permission, string Group);

public sealed class CommandPaletteService
{
    private static readonly IReadOnlyList<WorkbenchCommand> Commands =
    [
        new("workspace.open", "action.open", "Ctrl+O", WorkbenchPermission.ReadWorkspace, "workspace"),
        new("policy.compile", "action.compile", "Ctrl+Enter", WorkbenchPermission.CompilePolicy, "policy"),
        new("layout.focus", "layout.focus", "Ctrl+1", WorkbenchPermission.ChangeLayout, "layout"),
        new("layout.operational", "layout.operational", "Ctrl+2", WorkbenchPermission.ChangeLayout, "layout"),
        new("layout.forensic", "layout.forensic", "Ctrl+3", WorkbenchPermission.ChangeLayout, "layout"),
        new("dock.inspector", "dock.inspector", "", WorkbenchPermission.ChangeLayout, "dock"),
        new("dock.diagnostics", "dock.diagnostics", "", WorkbenchPermission.ChangeLayout, "dock"),
        new("workspace.recover", "action.recover", "", WorkbenchPermission.RecoverWorkspace, "workspace")
    ];

    public IReadOnlyList<WorkbenchCommand> Search(string? query, PermissionService permissions) => Commands
        .Where(command => permissions.Can(command.Permission))
        .Where(command => string.IsNullOrWhiteSpace(query) || command.Id.Contains(query, StringComparison.OrdinalIgnoreCase) || command.LabelKey.Contains(query, StringComparison.OrdinalIgnoreCase))
        .OrderBy(command => command.Group, StringComparer.Ordinal)
        .ThenBy(command => command.Id, StringComparer.Ordinal)
        .ToArray();
}

public sealed record DockLayoutState(
    string Name,
    bool NavigationVisible,
    bool InspectorVisible,
    bool BottomVisible,
    double NavigationWidth,
    double InspectorWidth,
    double BottomHeight)
{
    public static DockLayoutState Focused => new("focused", true, false, false, 88, 0, 0);
    public static DockLayoutState Operational => new("operational", true, true, true, 88, 340, 220);
    public static DockLayoutState Forensic => new("forensic", true, true, true, 96, 430, 300);
}

public sealed class LayoutStore
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web) { WriteIndented = true };
    private readonly string _path;
    public LayoutStore(string stateRoot) => _path = Path.Combine(stateRoot, "layout.json");
    public async Task SaveAsync(DockLayoutState layout, CancellationToken cancellationToken = default)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        await AtomicWriteAsync(_path, JsonSerializer.Serialize(layout, Options), cancellationToken);
    }
    public async Task<DockLayoutState> LoadAsync(CancellationToken cancellationToken = default)
    {
        if (!File.Exists(_path)) return DockLayoutState.Operational;
        return JsonSerializer.Deserialize<DockLayoutState>(await File.ReadAllTextAsync(_path, cancellationToken), Options) ?? DockLayoutState.Operational;
    }
    internal static async Task AtomicWriteAsync(string path, string content, CancellationToken cancellationToken)
    {
        var temporary = path + ".tmp";
        await File.WriteAllTextAsync(temporary, content, cancellationToken);
        File.Move(temporary, path, true);
    }
}

public sealed class WorkspaceDocument
{
    public required string Path { get; init; }
    public required string Source { get; set; }
    public bool IsDirty { get; set; }
    public string? PersistedFingerprint { get; set; }
    public DateTimeOffset OpenedAt { get; init; } = DateTimeOffset.UtcNow;
}

public sealed class WorkspaceService
{
    public WorkspaceDocument? Current { get; private set; }
    public async Task<WorkspaceDocument> OpenAsync(string path, CancellationToken cancellationToken = default)
    {
        var fullPath = Path.GetFullPath(path);
        if (!string.Equals(Path.GetExtension(fullPath), ".aipl", StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("Workbench opens only .aipl source files in E15.");
        var source = await File.ReadAllTextAsync(fullPath, cancellationToken);
        Current = new WorkspaceDocument { Path = fullPath, Source = source, IsDirty = false };
        return Current;
    }
    public void UpdateSource(string source)
    {
        if (Current is null) throw new InvalidOperationException("No workspace document is open.");
        Current.Source = source;
        Current.IsDirty = true;
    }
    public WorkspaceDocument Restore(CrashRecoverySnapshot snapshot)
    {
        Current = new WorkspaceDocument { Path = Path.GetFullPath(snapshot.SourcePath), Source = snapshot.Source, IsDirty = true };
        return Current;
    }
    public async Task SaveAsync(CancellationToken cancellationToken = default)
    {
        if (Current is null) throw new InvalidOperationException("No workspace document is open.");
        await LayoutStore.AtomicWriteAsync(Current.Path, Current.Source, cancellationToken);
        Current.IsDirty = false;
    }
    public void MarkPersisted(string fingerprint)
    {
        if (Current is null) throw new InvalidOperationException("No workspace document is open.");
        Current.PersistedFingerprint = fingerprint;
    }
}

public sealed record CrashRecoverySnapshot(string SchemaVersion, string SourcePath, string Source, string LayoutName, DateTimeOffset CapturedAt);

public sealed class CrashRecoveryService
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web) { WriteIndented = true };
    private readonly string _path;
    public CrashRecoveryService(string stateRoot) => _path = Path.Combine(stateRoot, "recovery.json");
    public bool HasSnapshot => File.Exists(_path);
    public async Task CheckpointAsync(WorkspaceDocument document, DockLayoutState layout, CancellationToken cancellationToken = default)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        var snapshot = new CrashRecoverySnapshot("aipc.workbench-recovery.v2", document.Path, document.Source, layout.Name, DateTimeOffset.UtcNow);
        await LayoutStore.AtomicWriteAsync(_path, JsonSerializer.Serialize(snapshot, Options), cancellationToken);
    }
    public async Task<CrashRecoverySnapshot?> RecoverAsync(CancellationToken cancellationToken = default) =>
        !File.Exists(_path) ? null : JsonSerializer.Deserialize<CrashRecoverySnapshot>(await File.ReadAllTextAsync(_path, cancellationToken), Options);
    public void Clear() { if (File.Exists(_path)) File.Delete(_path); }
}

public sealed record WorkbenchNotification(string Id, string Severity, string Message, DateTimeOffset CreatedAt);

public sealed class NotificationCenter
{
    private readonly List<WorkbenchNotification> _items = [];
    public IReadOnlyList<WorkbenchNotification> Items => _items;
    public WorkbenchNotification Publish(string severity, string message)
    {
        var item = new WorkbenchNotification($"notification:{Guid.NewGuid():N}", severity, message, DateTimeOffset.UtcNow);
        _items.Add(item);
        return item;
    }
    public void Dismiss(string id) => _items.RemoveAll(item => item.Id == id);
}

public sealed class WorkbenchSession
{
    public WorkspaceService Workspace { get; } = new();
    public PermissionService Permissions { get; } = new();
    public CommandPaletteService Commands { get; } = new();
    public NotificationCenter Notifications { get; } = new();
    public CrashRecoveryService Recovery { get; }
    public LayoutStore Layouts { get; }
    public DockLayoutState Layout { get; private set; } = DockLayoutState.Operational;
    private readonly NodeCompileClient _node;

    public WorkbenchSession(string stateRoot, NodeCompileClient? node = null)
    {
        Recovery = new CrashRecoveryService(stateRoot);
        Layouts = new LayoutStore(stateRoot);
        _node = node ?? new NodeCompileClient();
    }
    public async Task InitializeAsync(CancellationToken cancellationToken = default) => Layout = await Layouts.LoadAsync(cancellationToken);
    public async Task<WorkspaceDocument> OpenAsync(string path, CancellationToken cancellationToken = default)
    {
        Permissions.Demand(WorkbenchPermission.ReadWorkspace);
        var document = await Workspace.OpenAsync(path, cancellationToken);
        await Recovery.CheckpointAsync(document, Layout, cancellationToken);
        Notifications.Publish("information", $"Opened {System.IO.Path.GetFileName(document.Path)}");
        return document;
    }
    public async Task SetLayoutAsync(DockLayoutState layout, CancellationToken cancellationToken = default)
    {
        Permissions.Demand(WorkbenchPermission.ChangeLayout);
        Layout = layout;
        await Layouts.SaveAsync(layout, cancellationToken);
        if (Workspace.Current is not null) await Recovery.CheckpointAsync(Workspace.Current, layout, cancellationToken);
    }
    public async Task CheckpointAsync(CancellationToken cancellationToken = default)
    {
        if (Workspace.Current is not null) await Recovery.CheckpointAsync(Workspace.Current, Layout, cancellationToken);
    }
    public async Task<CompileResult> CompileAndPersistAsync(string nodePath, string locale, CancellationToken cancellationToken = default)
    {
        Permissions.Demand(WorkbenchPermission.CompilePolicy);
        Permissions.Demand(WorkbenchPermission.PersistPolicy);
        var document = Workspace.Current ?? throw new InvalidOperationException("No AIPL document is open.");
        var result = await _node.CompileAndPersistAsync(nodePath, document.Source, locale, System.IO.Path.GetFileName(document.Path), cancellationToken);
        if (result.Ok)
        {
            Workspace.MarkPersisted(result.SourceFingerprint);
            Recovery.Clear();
            Notifications.Publish("verified", $"Persisted {System.IO.Path.GetFileName(document.Path)} through AIPC Node.");
        }
        else
        {
            await Recovery.CheckpointAsync(document, Layout, cancellationToken);
            Notifications.Publish("violation", $"Compilation returned {result.Diagnostics.Count} diagnostic(s).");
        }
        return result;
    }
}

public sealed class NodeCAbiClient : IDisposable
{
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate nint NodeHealth();
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate void StringFree(nint value);
    private readonly nint _library;
    private readonly NodeHealth _health;
    private readonly StringFree _free;
    public NodeCAbiClient(string libraryPath)
    {
        _library = NativeLibrary.Load(libraryPath);
        _health = Marshal.GetDelegateForFunctionPointer<NodeHealth>(NativeLibrary.GetExport(_library, "aipc_node_health_json"));
        _free = Marshal.GetDelegateForFunctionPointer<StringFree>(NativeLibrary.GetExport(_library, "aipc_string_free"));
    }
    public JsonDocument Health()
    {
        var pointer = _health();
        if (pointer == nint.Zero) throw new InvalidOperationException("AIPC C ABI returned a null health pointer.");
        try { return JsonDocument.Parse(Marshal.PtrToStringUTF8(pointer) ?? throw new InvalidOperationException("AIPC C ABI returned empty health JSON.")); }
        finally { _free(pointer); }
    }
    public void Dispose() => NativeLibrary.Free(_library);
}
