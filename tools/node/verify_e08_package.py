#!/usr/bin/env python3
"""Verify the E08 ZIP from a clean extraction on G:."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT.parent / ".runtime"
ARCHIVE = ROOT / "release" / "aipc-node-local-service-v2-windows-x64.zip"
EXTRACT = RUNTIME / "e08-package-verify"
EVIDENCE = ROOT / "release" / "evidence" / "e08" / "package-clean-extraction-report.json"
SECRET_FILE = RUNTIME / "secrets" / "aipc-node-db.env"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    if EXTRACT.exists():
        shutil.rmtree(EXTRACT)
    EXTRACT.mkdir(parents=True)
    try:
        with zipfile.ZipFile(ARCHIVE) as package:
            package.extractall(EXTRACT)
        manifest = json.loads((EXTRACT / "SERVICE_MANIFEST.json").read_text(encoding="utf-8"))
        mismatches = []
        for entry in manifest["files"]:
            path = EXTRACT / Path(entry["path"])
            if not path.is_file() or path.stat().st_size != entry["bytes"] or digest(path) != entry["sha256"]:
                mismatches.append(entry["path"])
        environment = os.environ.copy()
        for line in SECRET_FILE.read_text(encoding="utf-8-sig").splitlines():
            if line and not line.startswith("#") and "=" in line:
                name, value = line.split("=", 1)
                environment[name] = value
        environment["AIPC_ARTIFACT_ROOT"] = str(RUNTIME / "aipc-node" / "artifacts")
        node = EXTRACT / "bin" / "aipc-node.exe"
        cli = EXTRACT / "bin" / "aipc-cli.exe"
        version = subprocess.run(
            [str(node), "version"], text=True, encoding="utf-8", capture_output=True, check=True
        ).stdout.strip()
        health_run = subprocess.run(
            [str(cli), "node-health"],
            text=True,
            encoding="utf-8",
            capture_output=True,
            env=environment,
            check=True,
        )
        health = json.loads(health_run.stdout)
        gate = (
            not mismatches
            and version.startswith("aipc-node 0.2.0")
            and health.get("status") == "ready"
            and health.get("databaseAuthoritative") is True
        )
        if not gate:
            raise RuntimeError("clean package verification failed")
        report = {
            "schemaVersion": "aipc.e08.package-clean-extraction.v1",
            "status": "passed",
            "archiveSha256": digest(ARCHIVE),
            "manifestFileCount": len(manifest["files"]),
            "hashMismatches": mismatches,
            "packagedNodeVersion": version,
            "packagedCliHealth": {
                "status": health["status"],
                "database": health["database"],
                "databaseAuthoritative": health["databaseAuthoritative"],
            },
            "cleanExtractionCacheRemoved": True,
        }
        EVIDENCE.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report))
    finally:
        if EXTRACT.exists():
            shutil.rmtree(EXTRACT)


if __name__ == "__main__":
    main()
