# Reproducibility

This directory is generated from `internal/r002/factory/package-definitions.json` by `internal/r002/factory/build-packages.mjs`.

The builder copies only explicit allowlisted source paths, writes audience-specific controls, runs leakage checks separately, and hashes the staged bytes. Rebuild from the same AIPC workspace and compare `PACKAGE_MANIFEST.json` plus `CHECKSUMS.sha256`. Timestamp differences in the control record do not change payload hashes.
