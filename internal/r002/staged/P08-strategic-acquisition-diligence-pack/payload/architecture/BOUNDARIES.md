# AIPC v2 architecture boundaries

## Ownership

- `core/rust`: syntax, types, IR, compilation, runtime, authority, evidence, measurement, conformance, and public protocol implementations. UI cannot own semantic rules.
- `node/rust`: process lifecycle, persistence, APIs, jobs, authentication, adapters, and operational health.
- `adapters`: compatibility and external enforcement boundaries.
- `workbench/dotnet`: Avalonia desktop experience and versioned clients only.
- `observatory/dotnet`: reduced Avalonia Browser/WebAssembly experience and versioned clients only.
- `canon`: bilingual static-first content and generation.
- `protocols`: versioned machine contracts shared by products and third parties.
- `conformance`: black-box cases and runners that do not call private AIPC functions.
- `migrations`: source-preserving v1-to-v2 disposition and compatibility records.
- `private`: isolated diligence, competitive, valuation, and buyer-specific material.

## E01 vertical slice

`valid-policy.aipl` is sent as `aipc.compile.v1` JSON to `aipc-node`. Node delegates semantic work to `aipl-compiler` and returns a versioned result. The Avalonia host only renders policies or diagnostics. It contains no parser or semantic fallback.

## Boundaries

- IPC: UTF-8 JSON request on stdin and one UTF-8 JSON result on stdout for E01. The contract is versioned independently of process transport.
- C ABI: `aipc_compile_json` and `aipc_string_free` exchange the same versioned JSON contract and explicit ownership.
- Generated code: see `GENERATED_CODE_POLICY.md`.
- Versioning: see `VERSIONING.md` and `abi-api-version-manifest.json`.

