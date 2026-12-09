#!/usr/bin/env python3
"""Assemble the self-contained E08 local service package without secrets."""

from __future__ import annotations

import hashlib
import json
import shutil
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "release" / "local-service"
ARCHIVE = ROOT / "release" / "aipc-node-local-service-v2-windows-x64.zip"

FILES = {
    ROOT / "target" / "release" / "aipc-node.exe": PACKAGE / "bin" / "aipc-node.exe",
    ROOT / "target" / "release" / "aipc-cli.exe": PACKAGE / "bin" / "aipc-cli.exe",
    ROOT / "config" / "node" / "aipc-node.env.example": PACKAGE / "config" / "aipc-node.env.example",
    ROOT / "protocols" / "node" / "v2" / "openapi.yaml": PACKAGE / "protocols" / "node" / "v2" / "openapi.yaml",
    ROOT / "protocols" / "node" / "v2" / "node-ipc.schema.json": PACKAGE / "protocols" / "node" / "v2" / "node-ipc.schema.json",
    ROOT / "protocols" / "node" / "v2" / "health.schema.json": PACKAGE / "protocols" / "node" / "v2" / "health.schema.json",
    ROOT / "protocols" / "compile" / "v1" / "compile-request.schema.json": PACKAGE / "protocols" / "compile" / "v1" / "compile-request.schema.json",
    ROOT / "protocols" / "compile" / "v1" / "compile-result.schema.json": PACKAGE / "protocols" / "compile" / "v1" / "compile-result.schema.json",
    ROOT / "database" / "postgresql" / "migrations" / "001_node_foundation.sql": PACKAGE / "database" / "migrations" / "001_node_foundation.sql",
    ROOT / "database" / "postgresql" / "migrations" / "002_node_indexes.sql": PACKAGE / "database" / "migrations" / "002_node_indexes.sql",
    ROOT / "database" / "postgresql" / "ARTIFACT_STORE_CONTRACT.md": PACKAGE / "docs" / "ARTIFACT_STORE_CONTRACT.md",
    ROOT / "docs" / "architecture" / "v2" / "NODE_THREAT_BOUNDARY.md": PACKAGE / "docs" / "NODE_THREAT_BOUNDARY.md",
}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    for source, destination in FILES.items():
        if not source.is_file():
            raise FileNotFoundError(source)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)

    inventory = []
    for path in sorted(p for p in PACKAGE.rglob("*") if p.is_file() and p.name != "SERVICE_MANIFEST.json"):
        inventory.append(
            {
                "path": str(path.relative_to(PACKAGE)).replace("\\", "/"),
                "bytes": path.stat().st_size,
                "sha256": digest(path),
            }
        )
    manifest = {
        "schemaVersion": "aipc.local-service-package.v2",
        "runtime": "Rust aipc-node",
        "database": "PostgreSQL",
        "databaseAuthoritative": True,
        "defaultBind": "127.0.0.1:48721",
        "launchers": ["start-aipc-node.cmd", "start-aipc-node.ps1"],
        "requiredExternalRuntime": "PostgreSQL (AIPC_PG_BIN)",
        "forbiddenRuntimes": ["Node.js", "SQLite"],
        "secretMaterialIncluded": False,
        "files": inventory,
    }
    manifest_path = PACKAGE / "SERVICE_MANIFEST.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    if ARCHIVE.exists():
        ARCHIVE.unlink()
    with zipfile.ZipFile(ARCHIVE, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in sorted(p for p in PACKAGE.rglob("*") if p.is_file()):
            archive.write(path, path.relative_to(PACKAGE))
    evidence = {
        "schemaVersion": "aipc.e08.local-service-package.v1",
        "status": "passed",
        "packageDirectory": str(PACKAGE.relative_to(ROOT)).replace("\\", "/"),
        "archive": str(ARCHIVE.relative_to(ROOT)).replace("\\", "/"),
        "archiveBytes": ARCHIVE.stat().st_size,
        "archiveSha256": digest(ARCHIVE),
        "fileCount": len(inventory) + 1,
        "secretMaterialIncluded": False,
    }
    evidence_path = ROOT / "release" / "evidence" / "e08" / "local-service-package-report.json"
    evidence_path.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(evidence))


if __name__ == "__main__":
    main()
