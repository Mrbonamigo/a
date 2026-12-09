using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace Aipc.AuthorityCanvas;

public sealed class NodeAuthorityGraphClient
{
    public async Task<NodeAuthorityGraph> LoadAsync(string nodeExecutable, CancellationToken cancellationToken = default)
    {
        var path = Path.GetFullPath(nodeExecutable);
        if (!File.Exists(path)) throw new FileNotFoundException("AIPC Node executable is missing.", path);
        var start = new ProcessStartInfo(path)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        start.ArgumentList.Add("authority-graph-json");
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start AIPC Node graph boundary.");
        var stdout = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var stderr = process.StandardError.ReadToEndAsync(cancellationToken);
        await process.WaitForExitAsync(cancellationToken);
        if (process.ExitCode != 0) throw new InvalidOperationException($"AIPC Node graph boundary failed: {(await stderr).Trim()}");
        return JsonSerializer.Deserialize<NodeAuthorityGraph>(await stdout, CanvasJson.Options) ?? throw new InvalidOperationException("AIPC Node returned an empty graph.");
    }
}
