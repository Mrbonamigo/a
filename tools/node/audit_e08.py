#!/usr/bin/env python3
"""Audit the literal E08 roadmap contract without rerunning green builds."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "release" / "evidence" / "e08"
SECRET_FILE = ROOT.parent / ".runtime" / "secrets" / "aipc-node-db.env"


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def main() -> None:
    required = [
        "node/rust/aipc-node/src/main.rs",
        "node/rust/aipc-node-core/src/lib.rs",
        "database/postgresql/migrations/001_node_foundation.sql",
        "database/postgresql/migrations/002_node_indexes.sql",
        "database/postgresql/ARTIFACT_STORE_CONTRACT.md",
        "protocols/node/v2/openapi.yaml",
        "protocols/node/v2/node-ipc.schema.json",
        "protocols/node/v2/health.schema.json",
        "core/rust/aipc-ffi/include/aipc.h",
        "release/aipc-node-local-service-v2-windows-x64.zip",
    ]
    missing = [item for item in required if not (ROOT / item).is_file()]
    migration = read_json(EVIDENCE / "migration-report.json")
    api = read_json(EVIDENCE / "api-contract-snapshot.json")
    vertical = read_json(EVIDENCE / "vertical-slice-report.json")
    workbench = read_json(EVIDENCE / "workbench-host-report.json")
    backup = read_json(EVIDENCE / "backup-restore-report.json")
    package = read_json(EVIDENCE / "local-service-package-report.json")
    extraction = read_json(EVIDENCE / "package-clean-extraction-report.json")
    openapi = (ROOT / "protocols/node/v2/openapi.yaml").read_text(encoding="utf-8")
    cli_source = (ROOT / "cli/rust/aipc-cli/src/main.rs").read_text(encoding="utf-8")
    ffi_source = (ROOT / "core/rust/aipc-ffi/src/lib.rs").read_text(encoding="utf-8")
    ffi_header = (ROOT / "core/rust/aipc-ffi/include/aipc.h").read_text(encoding="utf-8")
    node_sources = "\n".join(
        path.read_text(encoding="utf-8")
        for path in (ROOT / "node/rust").rglob("*.rs")
    ).lower()
    archive = ROOT / package["archive"]
    archive_hash = hashlib.sha256(archive.read_bytes()).hexdigest()
    secret_values = [
        line.split("=", 1)[1]
        for line in SECRET_FILE.read_text(encoding="utf-8-sig").splitlines()
        if "=" in line
        and line.split("=", 1)[0].endswith("PASSWORD")
        and line.split("=", 1)[1]
    ]
    package_bytes = archive.read_bytes()
    secret_hits = sum(value.encode("utf-8") in package_bytes for value in secret_values)
    checks = {
        "requiredArtifactsPresent": not missing,
        "migrationIdempotence": migration.get("gateSatisfied") is True
        and len(migration.get("skipped", [])) == 2
        and not migration.get("checksumFailures"),
        "postgresqlAuthoritative": vertical.get("databaseAuthoritative") is True,
        "workbenchHostPersisted": workbench.get("postgresPersistenceObserved") is True,
        "apiAuthBoundary": api.get("unauthenticatedCompile", {}).get("statusCode") == 401
        and api.get("authenticatedCompile", {}).get("statusCode") == 200,
        "apiAuthoritativeFetch": api.get("authoritativeFetch", {}).get("fingerprintMatches") is True,
        "jobRunner": api.get("job", {}).get("completedExpectedJob") is True,
        "artifactIntegrity": vertical.get("artifactIntegrity") is True,
        "backupRestore": backup.get("gateSatisfied") is True
        and backup.get("temporaryDatabaseRemoved") is True,
        "cliNodeCommands": all(
            command in cli_source for command in ("node-migrate", "node-health", "node-backup")
        ),
        "cAbiHealth": "aipc_node_health_json" in ffi_source
        and "aipc_node_health_json" in ffi_header,
        "openApiReferencesResolve": "../../compile/v1/compile-request.schema.json" in openapi
        and "../../compile/v1/compile-result.schema.json" in openapi,
        "rustRuntime": "aipc-node 0.2.0" in extraction.get("packagedNodeVersion", ""),
        "noSqliteRuntime": "rusqlite" not in node_sources and "sqlite3" not in node_sources,
        "packageHash": archive_hash == package.get("archiveSha256") == extraction.get("archiveSha256"),
        "packageCleanExtraction": extraction.get("status") == "passed"
        and not extraction.get("hashMismatches"),
        "packageContainsNoConfiguredSecret": secret_hits == 0,
    }
    failed = [name for name, passed in checks.items() if not passed]
    report = {
        "schemaVersion": "aipc.e08.closure-audit.v1",
        "stage": "E08",
        "status": "passed" if not failed else "failed",
        "checks": checks,
        "failedChecks": failed,
        "missingArtifacts": missing,
        "configuredSecretHitsInPackage": secret_hits,
        "greenScopeRebuilds": {
            "E00": 0,
            "E02": 0,
            "E03": 0,
            "E04": 0,
            "E05": 0,
            "E06": 0,
            "E07StandaloneLsp": 0,
        },
        "downloads": 0,
    }
    (EVIDENCE / "e08-closure-audit.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps({"stage": "E08", "status": report["status"], "failedChecks": failed}))
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
