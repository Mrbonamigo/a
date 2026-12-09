#!/usr/bin/env python3
"""Run the E08 PostgreSQL/Node vertical slice and write secret-free evidence."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT.parent / ".runtime"
EVIDENCE = ROOT / "release" / "evidence" / "e08"
NODE = ROOT / "target" / "debug" / "aipc-node.exe"
CLI = ROOT / "target" / "debug" / "aipc-cli.exe"
MIGRATIONS = ROOT / "database" / "postgresql" / "migrations"
SECRET_FILE = RUNTIME / "secrets" / "aipc-node-db.env"
BACKUP = EVIDENCE / "aipc_e08.backup"
BASE_URL = "http://127.0.0.1:48721"


def load_environment() -> None:
    for line in SECRET_FILE.read_text(encoding="utf-8-sig").splitlines():
        if line and not line.startswith("#") and "=" in line:
            name, value = line.split("=", 1)
            os.environ[name] = value
    os.environ["AIPC_ARTIFACT_ROOT"] = str(RUNTIME / "aipc-node" / "artifacts")
    os.environ["AIPC_NODE_BIND"] = "127.0.0.1:48721"
    os.environ["AIPC_NODE_PATH"] = str(NODE)


def run_json(executable: Path, *arguments: str, stdin: dict | None = None) -> dict:
    completed = subprocess.run(
        [str(executable), *arguments],
        input=None if stdin is None else json.dumps(stdin, ensure_ascii=False),
        text=True,
        encoding="utf-8",
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"{executable.name} {' '.join(arguments)} failed with {completed.returncode}: "
            f"{completed.stderr.strip()}"
        )
    return json.loads(completed.stdout)


def write_json(name: str, payload: dict) -> None:
    (EVIDENCE / name).write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def http_json(
    method: str, path: str, payload: dict | None = None, token: str | None = None
) -> tuple[int, dict]:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(BASE_URL + path, data=data, method=method)
    if data is not None:
        request.add_header("Content-Type", "application/json")
    if token is not None:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read().decode("utf-8"))


def database_counts() -> dict[str, int]:
    psql = Path(os.environ["AIPC_PG_BIN"]) / "psql.exe"
    query = (
        "SELECT (SELECT count(*) FROM aipc.policies),"
        "(SELECT count(*) FROM aipc.artifacts),"
        "(SELECT count(*) FROM aipc.jobs WHERE status='completed'),"
        "(SELECT count(*) FROM aipc.audit_events);"
    )
    environment = os.environ.copy()
    environment["PGPASSWORD"] = environment["AIPC_DB_PASSWORD"]
    completed = subprocess.run(
        [
            str(psql),
            "-X",
            "-q",
            "-t",
            "-A",
            "-h",
            environment["AIPC_DB_HOST"],
            "-p",
            environment["AIPC_DB_PORT"],
            "-U",
            environment["AIPC_DB_USER"],
            "-d",
            environment["AIPC_DB_NAME"],
            "-c",
            query,
        ],
        text=True,
        encoding="utf-8",
        capture_output=True,
        env=environment,
        check=True,
    )
    policy, artifact, completed_jobs, audit = map(int, completed.stdout.strip().split("|"))
    return {
        "policies": policy,
        "artifacts": artifact,
        "completedJobs": completed_jobs,
        "auditEvents": audit,
    }


def main() -> None:
    load_environment()
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    if not NODE.is_file() or not CLI.is_file():
        raise FileNotFoundError("Build aipc-node and aipc-cli before generating E08 evidence")

    migration = run_json(CLI, "node-migrate", str(MIGRATIONS))
    if migration["applied"] or migration["checksumFailures"] or not migration["gateSatisfied"]:
        raise RuntimeError(f"migrations are not idempotently green: {migration}")
    write_json(
        "migration-report.json",
        {"schemaVersion": "aipc.e08.migration-report.v1", **migration},
    )

    token = secrets.token_urlsafe(32)
    expires = str(int(time.time()) + 3600)
    session = run_json(NODE, "session-create", "e08-verifier", token, expires)
    source = (ROOT / "examples" / "v2" / "e01" / "valid-policy.aipl").read_text(
        encoding="utf-8-sig"
    )
    request = {
        "schemaVersion": "aipc.compile.v1",
        "requestId": "e08-direct-persist",
        "locale": "pt-BR",
        "sourceName": "examples/v2/e01/valid-policy.aipl",
        "source": source,
    }
    direct = run_json(NODE, "compile-persist-json", stdin=request)
    if not direct["ok"]:
        raise RuntimeError("direct compile-and-persist failed")
    health_before_api = run_json(CLI, "node-health")

    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    server = subprocess.Popen(
        [str(NODE), "serve"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        creationflags=creation_flags,
    )
    try:
        for _ in range(50):
            try:
                status, _ = http_json("GET", "/health")
                if status == 200:
                    break
            except OSError:
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("AIPC Node HTTP service did not become ready")

        public_status, public_health = http_json("GET", "/health")
        denied_status, denied_body = http_json(
            "POST", "/v2/compile/persist", request
        )
        api_request = {**request, "requestId": "e08-api-persist"}
        compile_status, compiled = http_json(
            "POST", "/v2/compile/persist", api_request, token
        )
        fingerprint = compiled["sourceFingerprint"]
        fetch_status, fetched = http_json(
            "GET", "/v2/policies/" + urllib.parse.quote(fingerprint, safe=":"), token=token
        )
        job_id = "e08-api-job-" + secrets.token_hex(6)
        enqueue_status, queued = http_json(
            "POST",
            "/v2/jobs",
            {"id": job_id, "kind": "e08-contract", "payload": {"stage": "E08"}},
            token,
        )
        run_status, completed = http_json("POST", "/v2/jobs/run", {}, token)
        if not (
            public_status == 200
            and denied_status == 401
            and compile_status == 200
            and compiled.get("ok")
            and fetch_status == 200
            and fetched.get("sourceFingerprint") == fingerprint
            and enqueue_status == 202
            and run_status == 200
            and completed.get("completedJobId") == job_id
        ):
            raise RuntimeError("HTTP contract vertical slice failed")
    finally:
        server.terminate()
        try:
            stdout, stderr = server.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
            stdout, stderr = server.communicate(timeout=10)
        (EVIDENCE / "node-service.stdout.log").write_text(stdout, encoding="utf-8")
        (EVIDENCE / "node-service.stderr.log").write_text(stderr, encoding="utf-8")

    backup = run_json(CLI, "node-backup", str(BACKUP))
    if not backup["gateSatisfied"] or not backup["temporaryDatabaseRemoved"]:
        raise RuntimeError(f"backup/restore gate failed: {backup}")
    health = run_json(CLI, "node-health")
    counts = database_counts()
    artifact_root = Path(os.environ["AIPC_ARTIFACT_ROOT"])
    artifact_files = sorted(artifact_root.glob("*.compile-result.json"))
    artifact_integrity = all(
        hashlib.sha256(path.read_bytes()).hexdigest() == path.name.split(".", 1)[0]
        for path in artifact_files
    )
    if not (
        health["status"] == "ready"
        and health["databaseAuthoritative"]
        and health["policyCount"] >= 1
        and health["artifactCount"] >= 1
        and health["brokenArtifactLinks"] == 0
        and counts["auditEvents"] >= 1
        and artifact_integrity
    ):
        raise RuntimeError("PostgreSQL authority or artifact integrity gate failed")

    write_json("health-report.json", {"schemaVersion": "aipc.e08.health.v1", **health})
    write_json(
        "backup-restore-report.json",
        {"schemaVersion": "aipc.e08.backup-restore.v1", **backup},
    )
    write_json(
        "api-contract-snapshot.json",
        {
            "schemaVersion": "aipc.e08.api-contract-snapshot.v1",
            "publicHealth": {"statusCode": public_status, "body": public_health},
            "unauthenticatedCompile": {"statusCode": denied_status, "body": denied_body},
            "authenticatedCompile": {"statusCode": compile_status, "ok": compiled["ok"]},
            "authoritativeFetch": {
                "statusCode": fetch_status,
                "fingerprintMatches": fetched["sourceFingerprint"] == fingerprint,
            },
            "job": {
                "enqueueStatusCode": enqueue_status,
                "runStatusCode": run_status,
                "completedExpectedJob": completed.get("completedJobId") == job_id,
            },
        },
    )
    write_json(
        "vertical-slice-report.json",
        {
            "schemaVersion": "aipc.e08.vertical-slice.v1",
            "status": "passed",
            "database": health["database"],
            "databaseAuthoritative": health["databaseAuthoritative"],
            "directCompilePersist": direct["ok"],
            "sourceFingerprint": direct["sourceFingerprint"],
            "sessionTokenStoredAsSha256Only": len(session["tokenSha256"]) == 64,
            "cliNodeCommands": ["node-migrate", "node-health", "node-backup"],
            "databaseCounts": counts,
            "artifactFiles": len(artifact_files),
            "artifactIntegrity": artifact_integrity,
            "backupRestore": backup["gateSatisfied"],
        },
    )
    print(json.dumps({"stage": "E08", "status": "passed", "databaseCounts": counts}))


if __name__ == "__main__":
    main()
