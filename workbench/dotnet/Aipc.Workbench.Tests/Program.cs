using System.Text.Json;
using Aipc.Authoring;
using Aipc.Localization;
using Aipc.Workbench.App;

RunExecutableLocatorSecurityTests();
if (args is ["--security-unit"])
{
    Console.WriteLine(JsonSerializer.Serialize(new { schemaVersion = "aipc.lote5.workbench-locator-security.v1", status = "passed" }, new JsonSerializerOptions { WriteIndented = true }));
    return 0;
}

if (args.Length is not (2 or 4))
{
    Console.Error.WriteLine("usage: Aipc.Workbench.Tests <aipc-node-path> <example-directory> [state-root output-json]");
    return 64;
}

var nodePath = Path.GetFullPath(args[0]);
var exampleDirectory = Path.GetFullPath(args[1]);
if (!File.Exists(nodePath)) throw new FileNotFoundException("AIPC Node binary is missing.", nodePath);
var client = new NodeCompileClient();
var validPath = Path.Combine(exampleDirectory, "workbench-foundation.aipl");
var invalidPath = Path.Combine(exampleDirectory, "workbench-missing-effect.aipl");
var validSource = await File.ReadAllTextAsync(validPath);
var invalidSource = await File.ReadAllTextAsync(invalidPath);

var goodPt = await client.CompileAsync(nodePath, validSource, "pt-BR");
var badPt = await client.CompileAsync(nodePath, invalidSource, "pt-BR");
var badEn = await client.CompileAsync(nodePath, invalidSource, "en-US");
Require(goodPt.Ok && goodPt.Policies.Count == 1 && goodPt.Policies[0].Id == "workbench_release_review", "Real PT-BR source must compile through IPC.");
Require(!badPt.Ok && badPt.Diagnostics.Single().Code == "AIPL-E1004" && badPt.Diagnostics.Single().Message.Contains("exige effect", StringComparison.Ordinal), "PT-BR bad source must return localized AIPL-E1004.");
Require(!badEn.Ok && badEn.Diagnostics.Single().Code == "AIPL-E1004" && badEn.Diagnostics.Single().Message.Contains("requires effect", StringComparison.Ordinal), "EN-US bad source must return localized AIPL-E1004.");
Require(badPt.SourceFingerprint == badEn.SourceFingerprint, "Locale must not alter source identity.");

var localization = new LocalizationService();
localization.SetLocale("pt-BR");
Require(localization["action.compile"] == "Compilar e persistir", "E15 PT-BR resource must load.");
localization.SetLocale("en-US");
Require(localization["action.compile"] == "Compile and persist", "E15 EN-US resource must load.");
localization.SetLocale("qps-ploc");
Require(localization["action.compile"].StartsWith("[!! ", StringComparison.Ordinal), "E15 pseudo-locale must visibly expand.");

object? foundationEvidence = null;
if (args.Length == 4)
{
    var stateRoot = Path.GetFullPath(args[2]);
    Directory.CreateDirectory(stateRoot);
    var session = new WorkbenchSession(stateRoot, client);
    await session.InitializeAsync();
    var document = await session.OpenAsync(validPath);
    Require(document.Path == Path.GetFullPath(validPath) && document.Source == validSource && !document.IsDirty, "Workspace must open a real AIPL file without content loss.");

    session.Permissions.SetRole(WorkbenchRole.Viewer);
    Require(!session.Permissions.Can(WorkbenchPermission.CompilePolicy), "Viewer must not compile.");
    Require(session.Commands.Search("compile", session.Permissions).Count == 0, "Command palette must hide denied commands.");
    session.Permissions.SetRole(WorkbenchRole.Author);
    Require(session.Commands.Search("compile", session.Permissions).Single().Id == "policy.compile", "Authorized compile command must be discoverable.");

    await session.SetLayoutAsync(DockLayoutState.Forensic);
    var reloadedLayout = await new LayoutStore(stateRoot).LoadAsync();
    Require(reloadedLayout == DockLayoutState.Forensic, "Named dock layout must persist exactly.");

    session.Workspace.UpdateSource(invalidSource);
    await session.CheckpointAsync();
    var invalid = await session.CompileAndPersistAsync(nodePath, "pt-BR");
    Require(!invalid.Ok && invalid.Diagnostics.Single().Code == "AIPL-E1004", "Workbench session must expose real source-linked diagnostics.");
    var recovered = await new CrashRecoveryService(stateRoot).RecoverAsync();
    Require(recovered is not null && recovered.Source == invalidSource && recovered.SourcePath == validPath, "Crash recovery must preserve unsaved source and source identity.");

    session.Workspace.UpdateSource(validSource);
    var persisted = await session.CompileAndPersistAsync(nodePath, "en-US");
    Require(persisted.Ok && session.Workspace.Current?.PersistedFingerprint == persisted.SourceFingerprint, "Valid source must compile and persist through Node.");
    Require(!session.Recovery.HasSnapshot, "Successful persistence must clear obsolete recovery cache.");
    Require(session.Notifications.Items.Any(item => item.Severity == "verified"), "Persistence must publish a verified notification.");
    Require(typeof(NodeCAbiClient).GetMethod(nameof(NodeCAbiClient.Health)) is not null, "Typed C ABI health client must be present.");

    foundationEvidence = new
    {
        schemaVersion = "aipc.e15.foundation-tests.v1",
        status = "passed",
        realFile = document.Path,
        sourceBytes = System.Text.Encoding.UTF8.GetByteCount(document.Source),
        invalidDiagnostic = invalid.Diagnostics.Single().Code,
        persisted = persisted.Ok,
        persisted.SourceFingerprint,
        permissions = new { viewerCompileDenied = true, authorCompileVisible = true },
        layout = reloadedLayout,
        recovery = new { restored = true, sourceIdentityPreserved = true, clearedAfterPersist = true },
        notifications = session.Notifications.Items.Count,
        clients = new[] { "process-stdio-ipc", "native-c-abi-health" }
    };
}

var report = new
{
    schemaVersion = "aipc.e15.targeted-workbench-tests.v1",
    status = "passed",
    legacyVerticalSlice = new
    {
        validPtBr = goodPt.Ok,
        invalidPtBr = badPt.Diagnostics.Single().Code,
        invalidEnUs = badEn.Diagnostics.Single().Code,
        localeInvariantFingerprint = badPt.SourceFingerprint == badEn.SourceFingerprint
    },
    foundation = foundationEvidence
};
var json = JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true });
if (args.Length == 4)
{
    var output = Path.GetFullPath(args[3]);
    Directory.CreateDirectory(Path.GetDirectoryName(output)!);
    await File.WriteAllTextAsync(output, json);
}
Console.WriteLine(json);
return 0;

static void Require(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}

static void RunExecutableLocatorSecurityTests()
{
    var tempRoot = Path.Combine(Path.GetTempPath(), "aipc-locator-test-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(tempRoot);
    try
    {
        var nodeFileName = OperatingSystem.IsWindows() ? "aipc-node.exe" : "aipc-node";
        var authoringFileName = OperatingSystem.IsWindows() ? "aipc-authoring.exe" : "aipc-authoring";

        // 1. Fake ancestral target/debug/aipc-node.exe must NEVER be loaded by walking parent directories.
        var ancestralNode = Path.Combine(tempRoot, "target", "debug", nodeFileName);
        Directory.CreateDirectory(Path.GetDirectoryName(ancestralNode)!);
        File.WriteAllText(ancestralNode, "fake");
        var ancestralAuthoring = Path.Combine(tempRoot, "target", "debug", authoringFileName);
        File.WriteAllText(ancestralAuthoring, "fake");

        var nestedAppDir = Path.Combine(tempRoot, "nested", "bin", "Debug", "net10.0");
        Directory.CreateDirectory(nestedAppDir);
        Require(NodeCompileClient.FindNodeExecutable(nestedAppDir, _ => null) is null,
            "Workbench must never load an ancestral target/debug/aipc-node binary.");
        Require(ExecutableLocator.FindExecutable("AIPC_AUTHORING_PATH", "aipc-authoring.exe", "node", nestedAppDir, _ => null) is null,
            "Workbench must never load an ancestral target/debug/aipc-authoring binary.");

        // 2. Unrecognized sibling ../node/aipc-node without PACKAGE-LAYOUT.json must fail closed.
        var fakeBundleRoot = Path.Combine(tempRoot, "unrecognized");
        var fakeWorkbenchDir = Path.Combine(fakeBundleRoot, "components", "workbench");
        var fakeNodePath = Path.Combine(fakeBundleRoot, "components", "node", nodeFileName);
        Directory.CreateDirectory(fakeWorkbenchDir);
        Directory.CreateDirectory(Path.GetDirectoryName(fakeNodePath)!);
        File.WriteAllText(fakeNodePath, "fake");
        Require(NodeCompileClient.FindNodeExecutable(fakeWorkbenchDir, _ => null) is null,
            "Sibling ../node/ must be rejected outside a recognized Reference Edition bundle.");

        // 3. Recognized bundle with PACKAGE-LAYOUT.json resolves sibling components/node/.
        var recognizedManifestDir = Path.Combine(fakeBundleRoot, "manifests");
        Directory.CreateDirectory(recognizedManifestDir);
        File.WriteAllText(Path.Combine(recognizedManifestDir, "PACKAGE-LAYOUT.json"), """{"schemaVersion":"aipc.reference-edition.layout.v1"}""");
        var bundleResolved = NodeCompileClient.FindNodeExecutable(fakeWorkbenchDir, _ => null);
        Require(string.Equals(bundleResolved, Path.GetFullPath(fakeNodePath), StringComparison.OrdinalIgnoreCase),
            "Recognized Reference Edition bundle must resolve components/node executable.");

        // 4. Same-directory executable resolves before bundle sibling.
        var appDir = Path.Combine(tempRoot, "installed-app");
        Directory.CreateDirectory(appDir);
        var adjacentNode = Path.Combine(appDir, nodeFileName);
        File.WriteAllText(adjacentNode, "adjacent");
        var adjacentResolved = NodeCompileClient.FindNodeExecutable(appDir, _ => null);
        Require(string.Equals(adjacentResolved, Path.GetFullPath(adjacentNode), StringComparison.OrdinalIgnoreCase),
            "Executable beside current binary must resolve.");

        // 5. Relative AIPC_NODE_PATH must fail closed even when same-dir binary exists.
        Require(NodeCompileClient.FindNodeExecutable(appDir, key => key == "AIPC_NODE_PATH" ? "." + Path.DirectorySeparatorChar + nodeFileName : null) is null,
            "Relative AIPC_NODE_PATH must fail closed.");

        // 6. Explicit fully-qualified AIPC_NODE_PATH overrides adjacent binary.
        var explicitNode = Path.Combine(tempRoot, "explicit", nodeFileName);
        Directory.CreateDirectory(Path.GetDirectoryName(explicitNode)!);
        File.WriteAllText(explicitNode, "explicit");
        var explicitResolved = NodeCompileClient.FindNodeExecutable(appDir, key => key == "AIPC_NODE_PATH" ? explicitNode : null);
        Require(string.Equals(explicitResolved, Path.GetFullPath(explicitNode), StringComparison.OrdinalIgnoreCase),
            "Explicit fully-qualified AIPC_NODE_PATH must resolve.");

        // 7. AIPC_DEV_WORKSPACE_ROOT must require both .git and Cargo.toml.
        var devRoot = Path.Combine(tempRoot, "dev-repo");
        var devNode = Path.Combine(devRoot, "target", "debug", nodeFileName);
        Directory.CreateDirectory(Path.GetDirectoryName(devNode)!);
        File.WriteAllText(devNode, "dev");
        var isolatedDir = Path.Combine(tempRoot, "isolated");
        Directory.CreateDirectory(isolatedDir);
        Require(NodeCompileClient.FindNodeExecutable(isolatedDir, key => key == ExecutableLocator.DevWorkspaceRootVariable ? devRoot : null) is null,
            "AIPC_DEV_WORKSPACE_ROOT without .git and Cargo.toml must fail closed.");
        Directory.CreateDirectory(Path.Combine(devRoot, ".git"));
        File.WriteAllText(Path.Combine(devRoot, "Cargo.toml"), "[workspace]");
        var devResolved = NodeCompileClient.FindNodeExecutable(isolatedDir, key => key == ExecutableLocator.DevWorkspaceRootVariable ? devRoot : null);
        Require(string.Equals(devResolved, Path.GetFullPath(devNode), StringComparison.OrdinalIgnoreCase),
            "Verified git+Cargo AIPC_DEV_WORKSPACE_ROOT must resolve target/debug binary.");

        // 8. Verify AuthoritySigningClient.FindSignerExecutable preserves strict non-parent behavior.
        var prevSigner = Environment.GetEnvironmentVariable(AuthoritySigningClient.SignerPathVariable);
        try
        {
            Environment.SetEnvironmentVariable(AuthoritySigningClient.SignerPathVariable, Path.Combine("relative", AuthoritySigningClient.SignerExecutableName));
            Require(AuthoritySigningClient.FindSignerExecutable() is null,
                "AuthoritySigningClient.FindSignerExecutable must keep rejecting relative signer paths.");
        }
        finally
        {
            Environment.SetEnvironmentVariable(AuthoritySigningClient.SignerPathVariable, prevSigner);
        }
    }
    finally
    {
        try { Directory.Delete(tempRoot, recursive: true); } catch (IOException) { }
    }
}
