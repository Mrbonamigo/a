# Final limitations

- Reference Edition results are evidence-backed conformance statements, not endorsement, valuation, insurance, legal advice, or an unrestricted production certification.
- `High-Assurance` is a conformance profile that requires its declared evidence and cases; the product does not self-attribute that status.
- Observatory is deliberately read-only. Privileged authoring and mutation remain in Workbench/Node boundaries.
- The local Node service still requires an operator-provided PostgreSQL configuration for durable operational use; secrets are never included in the release.
- Signed snapshots and manifests prove integrity and scope, not the truth of facts outside the covered evidence window.
- The packaged .NET runtime is Windows x64 and exists to launch the included Workbench offline. Other platforms require a separately validated distribution.
