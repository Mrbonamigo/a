using System.Diagnostics;
using System.Text.Json;

namespace Aipc.Workbench.App;

public sealed class NodeCompileClient
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    public static string? FindNodeExecutable()
        => ExecutableLocator.FindExecutable("AIPC_NODE_PATH", "aipc-node.exe", bundleRelativeSubdirectory: "node");

    public static string? FindNodeExecutable(string? baseDirectoryOverride, Func<string, string?>? getEnvironmentVariable = null)
        => ExecutableLocator.FindExecutable("AIPC_NODE_PATH", "aipc-node.exe", bundleRelativeSubdirectory: "node", baseDirectoryOverride, getEnvironmentVariable);

    public async Task<CompileResult> CompileAsync(string nodePath, string source, string locale, CancellationToken cancellationToken = default)
        => await ExecuteAsync(nodePath, source, locale, "workbench-buffer.aipl", "compile-json", cancellationToken);

    public async Task<CompileResult> CompileAndPersistAsync(string nodePath, string source, string locale, CancellationToken cancellationToken = default)
        => await ExecuteAsync(nodePath, source, locale, "workbench-buffer.aipl", "compile-persist-json", cancellationToken);

    public async Task<CompileResult> CompileAndPersistAsync(string nodePath, string source, string locale, string sourceName, CancellationToken cancellationToken = default)
        => await ExecuteAsync(nodePath, source, locale, sourceName, "compile-persist-json", cancellationToken);

    private static async Task<CompileResult> ExecuteAsync(string nodePath, string source, string locale, string sourceName, string command, CancellationToken cancellationToken)
    {
        var request = new CompileRequest(
            "aipc.compile.v1",
            $"workbench-{Guid.NewGuid():N}",
            locale,
            sourceName,
            source);
        var startInfo = new ProcessStartInfo(nodePath)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        startInfo.ArgumentList.Add(command);
        using var process = Process.Start(startInfo) ?? throw new InvalidOperationException("AIPC Node could not start.");
        await process.StandardInput.WriteAsync(JsonSerializer.Serialize(request, JsonOptions));
        process.StandardInput.Close();
        var outputTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var errorTask = process.StandardError.ReadToEndAsync(cancellationToken);
        await process.WaitForExitAsync(cancellationToken);
        var output = await outputTask;
        var error = await errorTask;
        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException($"AIPC Node exited with {process.ExitCode}: {error}");
        }
        return JsonSerializer.Deserialize<CompileResult>(output, JsonOptions)
            ?? throw new InvalidOperationException("AIPC Node returned an empty result.");
    }
}
