using System.Text.Json.Serialization;

namespace Aipc.Workbench.App;

public sealed record CompileRequest(
    [property: JsonPropertyName("schemaVersion")] string SchemaVersion,
    [property: JsonPropertyName("requestId")] string RequestId,
    [property: JsonPropertyName("locale")] string Locale,
    [property: JsonPropertyName("sourceName")] string SourceName,
    [property: JsonPropertyName("source")] string Source);

public sealed record CompileResult(
    [property: JsonPropertyName("schemaVersion")] string SchemaVersion,
    [property: JsonPropertyName("requestId")] string RequestId,
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("sourceName")] string SourceName,
    [property: JsonPropertyName("sourceFingerprint")] string SourceFingerprint,
    [property: JsonPropertyName("policies")] IReadOnlyList<CompiledPolicy> Policies,
    [property: JsonPropertyName("diagnostics")] IReadOnlyList<Diagnostic> Diagnostics);

public sealed record CompiledPolicy(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("effect")] string Effect,
    [property: JsonPropertyName("sourceLine")] int SourceLine);

public sealed record Diagnostic(
    [property: JsonPropertyName("code")] string Code,
    [property: JsonPropertyName("severity")] string Severity,
    [property: JsonPropertyName("message")] string Message,
    [property: JsonPropertyName("line")] int Line,
    [property: JsonPropertyName("column")] int Column);

