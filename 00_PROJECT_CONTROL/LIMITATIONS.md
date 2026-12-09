# Current Limitations

## Preserved baseline limitations

- Existing release records disagree in presentation: README-style readiness claims report 100/100, while `release/final-gate-v2-report.json` reports weighted score 96 and UI operational status 67. Both remain historical; v2 replaces magic scores with evidence-backed claims.
- External identity, KMS, WORM storage, and SIEM binding remain environment-specific adapter integrations.
- The existing security record is diligence-oriented and is not an independent penetration test or certification.
- Third-party compatibility is not claimed without independent validation.
- AIPC is standard-capable, not an already adopted external standard.

## E00 findings

- The received ZIP filename does not match the filename written in R001; identity is pinned by checksum.
- Strict JSON parsing failures are preserved in `e00-integrity-report.json` and classified as quarantine for later semantic adjudication. No baseline file is repaired during E00.
- E00 performs integrity and manifest parsing only. It intentionally executes zero baseline tests and zero builds.

## E08 operational boundary

- The E08 Node is a loopback local-service foundation. Production TLS, external identity, high availability, KMS, WORM storage, and SIEM integration remain environment-specific later-stage work.
- The isolated PostgreSQL 18.1 cluster under `G:\AIPC v2\.runtime` is authoritative for local verification, not a production deployment.
- The built-in HTTP transport intentionally implements only the documented local API surface; internet exposure is outside its threat boundary.

## E09 identity boundary

- The local reference environment verifies deterministic Charter integrity inside the trusted Rust Node boundary. External issuer authentication, federation, key rotation, and OS code-signing remain adapter and supply-chain integrations.
- The OIDC identity adapter is a public contract with explicit required claims and limitations; no external issuer is configured or claimed as tested.

## E10 runtime boundary

- The local reference signs decisions with a Node-held symmetric HMAC key. Asymmetric organizational signing, rotation, and hardware-backed custody remain deployment/self-governance integrations.
- The four reference adapters prove the public gateway contract and fail modes without claiming live third-party MCP, HTTP, Kubernetes, or webhook infrastructure.
- An irreversible external action without acknowledgement remains `failed_uncompensated`; the system does not convert that uncertainty into a successful enforcement claim.

## E11 evidence boundary

- Independent verification uses hybrid asymmetric ECDSA P-384 + NIST FIPS 204 ML-DSA-65 (`["ecdsa-p384-sha384", "ml-dsa-65"]` in AND-logic over `VerifierTrustStore.effective_required_algs()`) issued externally by `aipc-verifier`; `aipc-node` loads only public verifier keys from `AIPC_VERIFIER_TRUST_FILE` and holds no independent verifier private key. External hardware-backed HSM custody and organizational key rotation remain deployment integrations.
- PostgreSQL append-only triggers (covering `UPDATE`, `DELETE`, and `TRUNCATE`) and hash chaining protect the local authoritative ledger under non-owner least-privilege `aipc_node`, and externally signed `aipc.ledger-checkpoint.v2` anchors (`AIPC_LEDGER_ANCHOR_FILE` + `AIPC_CHECKPOINT_TRUST_FILE`) detect full-history rewrites or truncations; external WORM storage replication remains environment-specific.
- The four legacy buyer evidence bundles are preserved byte for byte as compatibility inputs. They do not automatically promote any critical v2 claim to `verified`.

## E12 measurement boundary

- Synthetic and replay datasets prove contracts, formulas, state transitions, and anti-gaming behavior without claiming production observations.
- OpenTelemetry, ECS, and OCSF mappings are transport contracts; no live SIEM ingestion is claimed.
- Exception weights and thresholds are versioned governance parameters. They are not a universal score, and no aggregate Governance Score is used as a default or release gate.

## E13 conformance boundary

- The runner portability profile proves independent black-box execution against a purpose-built external dummy; it is not an AIPC product conformance certification.
- The reference result covers only the two linked public `aipc-node compile-json` cases and does not claim the full AIPL Compiler Conformant profile.
- Public profile definitions require complete linked corpus coverage and an unexpired signed result before a claim may be issued. At E13 closure the High-Assurance profile was definition-only; E14 supersedes that boundary with its completed corpus and signed local reference result.

## E14 High-Assurance boundary

- The High-Assurance local reference result uses deterministic adversarial and scale datasets. It is not a live red-team engagement or a production throughput claim.
- The reference plugin host accepts only verified declarative JSON operations and loads no native plugin code. Local publisher trust uses a distinct symmetric HMAC key; asymmetric signing and hardware-backed custody remain deployment/self-governance work.
- Target equivalence is proved over normalized semantic sets and hashes. External OPA, Cedar, Kubernetes, MCP, or Microsoft engine execution is not claimed.

## E15 Workbench foundation boundary

- E15 establishes the native workstation shell, workspace, docking, commands, permissions, recovery, and Node persistence path. Specialized authoring and operational workspaces remain sequenced in E16-E19.
- The typed C ABI health client is compiled, while the literal file-open/diagnostic/persistence journey uses the public AIPC Node process IPC boundary.
- Accessibility evidence covers localized automation names, explicit tab/focus flow, keyboard gestures, native renders, and representative automation. It is not certification with every external assistive technology.

## E20 Observatory boundary

- `ObservatoryContract` signs `aipc.observatory-snapshot.v3` payloads using hybrid `ecdsa-p384-sha384` + `ml-dsa-65` (AND logic) via managed `BouncyCastle.Cryptography` with canonical UTF-8 JSON digesting (`UnsafeRelaxedJsonEscaping` + sorted keys) and verifies snapshots directly in C# against an embedded public-only `trust-store.json` (no WebCrypto/JS verifier, no P-256).
- Note on static WASM bundle rebuild: while `observatory/dotnet/Aipc.Observatory.Browser` source, `snapshot.json`, `trust-store.json`, and `release/observatory/` static snapshot/trust artifacts were updated and `snapshotVerifier.js` removed, recompiling the `.NET` browser WASM `_framework` binaries locally requires installing the `wasm-tools` .NET workload and `Avalonia.Browser` NuGet package.

## E22 & E24 PQC release signing boundaries

- `Aipc.Canon.Signer`, `Aipc.Release.Signer`, `Aipc.Partner.ConformanceSigner`, and `Aipc.ReferenceEdition.Signer` sign with hybrid stateless/hash-based PQC (`ml-dsa-65` + `slh-dsa-sha2-128s` in AND logic) via `Aipc.Crypto.Pqc` (`BouncyCastle.Cryptography`), use dedicated per-role keys stored outside the repository (`AIPC_SECRETS_DIR`), and require explicit external `--trust-store` verification (fail closed without pinned trust store).
- `Aipc.Release.Signer` separates `sign-release`, `keygen-independent`, and `attest-independent` without silent key auto-generation. Reference build-chain outputs run on the local build host (`sameHostReferenceOnly = true`) and explicitly report `productionCertification = false`; independent multi-party build custody and hardware HSM signing remain release-pipeline deployment integrations.
