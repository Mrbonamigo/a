# Installation, air-gap operation, and handoff

1. Extract `AIPC-Reference-Edition-R001-Windows-x64.zip` to G:.
2. Verify the adjacent ZIP SHA-256 and `manifests/CHECKSUMS.sha256`.
3. Run `install/Install-AIPC-ReferenceEdition.ps1`. The default destination is `G:\AIPC Reference Edition R001`.
4. Launch Workbench with `Launch-Workbench.cmd`. Configure the local Node from `components/node/config/aipc-node.env.example` before durable service operation.
5. Serve `components/observatory` and `components/canon` from any local static HTTP server; neither requires an internet dependency.

The bundle carries its Windows x64 .NET runtime, public web assets, schemas, SDK, manuals, and evidence. Air-gapped operation must use local PostgreSQL for Node and must not introduce secrets into browser assets.

For an upgrade, run the installer against the existing destination. It creates a timestamped sibling rollback directory and preserves `data`. Run `install/Rollback-AIPC-ReferenceEdition.ps1` with the rollback directory to restore the previous version. Use the backup and restore scripts for explicit data snapshots.
