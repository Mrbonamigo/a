using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace Aipc.ProofSpine;

public sealed class NodeProofSpineClient
{
    private readonly string _nodeExecutable;

    public NodeProofSpineClient(string nodeExecutable)
    {
        _nodeExecutable = Path.GetFullPath(nodeExecutable);
        if (!File.Exists(_nodeExecutable)) throw new FileNotFoundException("AIPC Node executable is missing.", _nodeExecutable);
    }

    public Task<JsonElement> DecisionTraceAsync(string decisionId, CancellationToken token = default) => InvokeAsync("decision-trace-json", [decisionId], null, token);
    public Task<JsonElement> EvaluateClaimAsync(string claimId, CancellationToken token = default) => InvokeAsync("claim-evaluate-json", [claimId], null, token);
    public Task<JsonElement> ProofBundleAsync(string claimId, CancellationToken token = default) => InvokeAsync("proof-bundle-json", [claimId], null, token);
    public Task<JsonElement> MeasureReportAsync(string reportId, CancellationToken token = default) => InvokeAsync("measure-report-json", [reportId], null, token);
    public Task<JsonElement> RegisterClaimAsync(object claim, CancellationToken token = default) => InvokeAsync("claim-register-json", [], JsonSerializer.Serialize(claim, ProofSpineJson.Options), token);
    public Task<JsonElement> AppendEvidenceAsync(object evidence, CancellationToken token = default) => InvokeAsync("evidence-append-json", [], JsonSerializer.Serialize(evidence, ProofSpineJson.Options), token);
    public Task<JsonElement> CollectEvidenceAsync(object evidence, CancellationToken token = default) => InvokeAsync("evidence-collect-json", [], JsonSerializer.Serialize(evidence, ProofSpineJson.Options), token);
    public Task<JsonElement> AttestEvidenceAsync(object attestation, CancellationToken token = default) => InvokeAsync("evidence-attest-json", [], JsonSerializer.Serialize(attestation, ProofSpineJson.Options), token);

    private async Task<JsonElement> InvokeAsync(string command, IReadOnlyList<string> arguments, string? stdin, CancellationToken token)
    {
        var start = new ProcessStartInfo(_nodeExecutable)
        {
            RedirectStandardInput = stdin is not null,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        if (stdin is not null) start.StandardInputEncoding = Encoding.UTF8;
        start.ArgumentList.Add(command);
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        using var process = Process.Start(start) ?? throw new InvalidOperationException($"Could not start AIPC Node command {command}.");
        if (stdin is not null) { await process.StandardInput.WriteAsync(stdin.AsMemory(), token); process.StandardInput.Close(); }
        var stdout = process.StandardOutput.ReadToEndAsync(token);
        var stderr = process.StandardError.ReadToEndAsync(token);
        await process.WaitForExitAsync(token);
        if (process.ExitCode != 0) throw new InvalidOperationException($"AIPC Node {command} failed: {(await stderr).Trim()}");
        using var document = JsonDocument.Parse(await stdout);
        return document.RootElement.Clone();
    }
}
