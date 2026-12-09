#!/usr/bin/env python3
"""Build only the affected Workbench host and prove E08 persistence."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT.parent / ".runtime"
SECRET_FILE = RUNTIME / "secrets" / "aipc-node-db.env"
PROJECT = ROOT / "workbench" / "dotnet" / "Aipc.Workbench.Tests" / "Aipc.Workbench.Tests.csproj"
NODE = ROOT / "target" / "debug" / "aipc-node.exe"
EXAMPLES = ROOT / "examples" / "v2" / "e01"
OUTPUT = ROOT / "release" / "evidence" / "e08" / "workbench-host-report.json"


def load_environment() -> dict[str, str]:
    environment = os.environ.copy()
    for line in SECRET_FILE.read_text(encoding="utf-8-sig").splitlines():
        if line and not line.startswith("#") and "=" in line:
            name, value = line.split("=", 1)
            environment[name] = value
    environment.update(
        {
            "AIPC_ARTIFACT_ROOT": str(RUNTIME / "aipc-node" / "artifacts"),
            "AIPC_NODE_PATH": str(NODE),
            "AIPC_E08_TEST": "1",
            "NUGET_PACKAGES": str(ROOT.parent / ".dependency-cache" / "nuget"),
            "DOTNET_CLI_HOME": str(RUNTIME / "dotnet-home"),
            "DOTNET_NOLOGO": "1",
            "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1",
        }
    )
    return environment


def audit_count(environment: dict[str, str]) -> int:
    psql = Path(environment["AIPC_PG_BIN"]) / "psql.exe"
    pg_environment = environment.copy()
    pg_environment["PGPASSWORD"] = environment["AIPC_DB_PASSWORD"]
    completed = subprocess.run(
        [
            str(psql), "-X", "-q", "-t", "-A",
            "-h", environment["AIPC_DB_HOST"],
            "-p", environment["AIPC_DB_PORT"],
            "-U", environment["AIPC_DB_USER"],
            "-d", environment["AIPC_DB_NAME"],
            "-c", "SELECT count(*) FROM aipc.audit_events WHERE event_type='policy.persisted';",
        ],
        text=True,
        encoding="utf-8",
        capture_output=True,
        env=pg_environment,
        check=True,
    )
    return int(completed.stdout.strip())


def main() -> None:
    environment = load_environment()
    before = audit_count(environment)
    skip_build = "--skip-build" in sys.argv[1:]
    if not skip_build:
        build = subprocess.run(
            ["dotnet", "build", str(PROJECT), "--no-restore", "--nologo"],
            text=True,
            encoding="utf-8",
            capture_output=True,
            env=environment,
            check=False,
        )
        if build.returncode != 0:
            raise RuntimeError(build.stdout + build.stderr)
    run = subprocess.run(
        [
            "dotnet", "run", "--project", str(PROJECT), "--no-build", "--",
            str(NODE), str(EXAMPLES),
        ],
        text=True,
        encoding="utf-8",
        capture_output=True,
        env=environment,
        check=False,
    )
    if run.returncode != 0:
        raise RuntimeError(run.stdout + run.stderr)
    result = json.loads(run.stdout)
    after = audit_count(environment)
    persistence = result.get("e08Persistence") or {}
    persisted_ok = persistence.get("ok", persistence.get("Ok"))
    persisted_fingerprint = persistence.get(
        "sourceFingerprint", persistence.get("SourceFingerprint")
    )
    gate = (
        result.get("status") == "passed"
        and persisted_ok is True
        and bool(persisted_fingerprint)
        and after > before
    )
    if not gate:
        raise RuntimeError("Workbench compile-and-persist gate was not demonstrated")
    payload = {
        "schemaVersion": "aipc.e08.workbench-host-report.v1",
        "status": "passed",
        "build": {
            "project": str(PROJECT.relative_to(ROOT)).replace("\\", "/"),
            "noRestore": True,
            "reusedExistingBuild": skip_build,
            "errors": 0,
        },
        "hostResult": result,
        "postgresPolicyPersistAuditBefore": before,
        "postgresPolicyPersistAuditAfter": after,
        "postgresPersistenceObserved": after > before,
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"stage": "E08", "workbenchHost": "passed", "auditBefore": before, "auditAfter": after}))


if __name__ == "__main__":
    main()
