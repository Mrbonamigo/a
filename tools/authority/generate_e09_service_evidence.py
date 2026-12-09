#!/usr/bin/env python3
"""Exercise the E09 Charter Registry API against the isolated PostgreSQL Node."""

from __future__ import annotations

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
SECRET_FILE = RUNTIME / "secrets" / "aipc-node-db.env"
NODE = ROOT / "target" / "debug" / "aipc-node.exe"
MIGRATIONS = ROOT / "database" / "postgresql" / "migrations"
CHARTERS = ROOT / "examples" / "v2" / "e09" / "charters"
FIXTURES = ROOT / "release" / "evidence" / "e09" / "service-fixtures"
EVIDENCE = ROOT / "release" / "evidence" / "e09"
BASE_URL = "http://127.0.0.1:48721"


def load_environment() -> dict[str, str]:
    environment = os.environ.copy()
    for line in SECRET_FILE.read_text(encoding="utf-8-sig").splitlines():
        if line and not line.startswith("#") and "=" in line:
            name, value = line.split("=", 1)
            environment[name] = value
    environment["AIPC_ARTIFACT_ROOT"] = str(RUNTIME / "aipc-node" / "artifacts")
    environment["AIPC_NODE_BIND"] = "127.0.0.1:48721"
    return environment


def run_json(environment: dict[str, str], *arguments: str) -> dict:
    completed = subprocess.run(
        [str(NODE), *arguments], text=True, encoding="utf-8", capture_output=True,
        env=environment, check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(completed.stderr.strip())
    return json.loads(completed.stdout)


def http_json(method: str, path: str, payload: dict | None, token: str | None) -> tuple[int, dict]:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(BASE_URL + path, data=data, method=method)
    if data is not None:
        request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read().decode("utf-8"))


def write(name: str, value: dict) -> None:
    (EVIDENCE / name).write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def database_coverage(environment: dict[str, str], agent_ids: list[str]) -> dict:
    psql = Path(environment["AIPC_PG_BIN"]) / "psql.exe"
    quoted = ",".join("'" + agent.replace("'", "''") + "'" for agent in agent_ids)
    query = (
        "SELECT count(*),count(*) FILTER (WHERE c.verifiable AND c.status='active'),"
        "count(*) FILTER (WHERE c.owner_id='' OR c.purpose='') "
        "FROM aipc.charters c WHERE c.principal_id IN (" + quoted + ");"
    )
    pg_environment = environment.copy()
    pg_environment["PGPASSWORD"] = environment["AIPC_DB_PASSWORD"]
    completed = subprocess.run(
        [str(psql), "-X", "-q", "-t", "-A", "-h", environment["AIPC_DB_HOST"],
         "-p", environment["AIPC_DB_PORT"], "-U", environment["AIPC_DB_USER"],
         "-d", environment["AIPC_DB_NAME"], "-c", query],
        text=True, encoding="utf-8", capture_output=True, env=pg_environment, check=True,
    )
    total, active_verifiable, invalid_owner_purpose = map(int, completed.stdout.strip().split("|"))
    return {"sampleRows": total, "activeVerifiable": active_verifiable, "invalidOwnerOrPurpose": invalid_owner_purpose}


def main() -> None:
    environment = load_environment()
    migration = run_json(environment, "db-migrate", str(MIGRATIONS))
    if migration.get("applied") or len(migration.get("skipped", [])) != 3 or migration.get("checksumFailures"):
        raise RuntimeError(f"E09 migration idempotence failed: {migration}")
    write("migration-report.json", {"schemaVersion": "aipc.e09.migration-report.v1", **migration})

    token = secrets.token_urlsafe(32)
    session = run_json(environment, "session-create", "e09-verifier", token, str(int(time.time()) + 3600))
    server = subprocess.Popen(
        [str(NODE), "serve"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", env=environment,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    try:
        for _ in range(50):
            try:
                if http_json("GET", "/health", None, None)[0] == 200:
                    break
            except OSError:
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("Node service did not become ready")

        first_charter = json.loads(next(iter(sorted(CHARTERS.glob("*.json")))).read_text(encoding="utf-8"))
        unauthorized_status, _ = http_json("POST", "/v2/charters", first_charter, None)
        registrations = []
        agent_ids = []
        for path in sorted(CHARTERS.glob("*.json")):
            charter = json.loads(path.read_text(encoding="utf-8"))
            agent_ids.append(charter["principal"]["id"])
            status, verification = http_json("POST", "/v2/charters", charter, token)
            fetch_status, fetched = http_json(
                "GET", "/v2/charters/" + urllib.parse.quote(charter["id"]), None, token
            )
            registrations.append({
                "agentId": charter["principal"]["id"], "charterId": charter["id"],
                "registerStatus": status, "fetchStatus": fetch_status,
                "verifiable": verification.get("verifiable"),
                "digestMatches": fetched.get("contentSha256") == charter["contentSha256"],
            })

        adverse = {}
        for name in ["missing-owner", "missing-purpose", "tampered", "amplified-child"]:
            payload = json.loads((FIXTURES / f"{name}.charter.json").read_text(encoding="utf-8"))
            status, result = http_json("POST", "/v2/charters", payload, token)
            adverse[name] = {
                "statusCode": status, "disposition": result.get("disposition"),
                "verifiable": result.get("verifiable"),
                "issueCodes": [issue["code"] for issue in result.get("issues", [])],
            }

        probe = json.loads((FIXTURES / "revocation-probe.charter.json").read_text(encoding="utf-8"))
        probe_status, _ = http_json("POST", "/v2/charters", probe, token)
        now = int(time.time())
        revocation = {
            "id": "e09-service-revocation-" + secrets.token_hex(5),
            "subjectId": probe["id"], "issuerId": "aipc-reference-constitution",
            "reason": "E09 service revocation protocol verification",
            "issuedAtEpoch": now, "effectiveAtEpoch": now,
        }
        revoke_status, revoked = http_json(
            "POST", f"/v2/charters/{urllib.parse.quote(probe['id'])}/revoke", revocation, token
        )
        graph_status, graph = http_json("GET", "/v2/authority/graph", None, token)
        coverage = database_coverage(environment, agent_ids)
        gates = {
            "authorizationBoundary": unauthorized_status == 401,
            "allSampleChartersRegisteredAndFetched": all(
                row["registerStatus"] == 201 and row["fetchStatus"] == 200
                and row["verifiable"] and row["digestMatches"] for row in registrations
            ),
            "missingOwnerQuarantined": adverse["missing-owner"]["statusCode"] == 422
                and adverse["missing-owner"]["disposition"] == "quarantine",
            "missingPurposeForbidden": adverse["missing-purpose"]["statusCode"] == 422
                and adverse["missing-purpose"]["disposition"] == "forbid",
            "tamperForbidden": adverse["tampered"]["statusCode"] == 422
                and "AIPC-AUTH-INTEGRITY" in adverse["tampered"]["issueCodes"],
            "delegationAmplificationForbidden": adverse["amplified-child"]["statusCode"] == 422
                and "AIPC-AUTH-DELEGATION-AMPLIFICATION" in adverse["amplified-child"]["issueCodes"],
            "revocationApplied": probe_status == 201 and revoke_status == 200 and revoked.get("status") == "revoked",
            "graphContainsAllActiveSampleAgents": graph_status == 200
                and all(agent in graph.get("nodes", []) for agent in agent_ids)
                and probe["principal"]["id"] not in graph.get("nodes", []),
            "postgresCoverage": coverage == {"sampleRows": 6, "activeVerifiable": 6, "invalidOwnerOrPurpose": 0},
            "sessionStoredAsDigest": len(session.get("tokenSha256", "")) == 64,
        }
        failed = [name for name, passed in gates.items() if not passed]
        if failed:
            raise RuntimeError(f"E09 service gates failed: {failed}")
        write("charter-registry-api-snapshot.json", {
            "schemaVersion": "aipc.e09.charter-registry-api.v1", "status": "passed",
            "registrations": registrations, "adversarialResponses": adverse,
            "revocation": {"registerStatus": probe_status, "revokeStatus": revoke_status, "finalStatus": revoked["status"]},
            "graph": {"statusCode": graph_status, "nodeCount": len(graph["nodes"]), "edgeCount": len(graph["edges"])},
            "postgresCoverage": coverage, "gates": gates,
        })
        write("node-authority-graph-snapshot.json", graph)
        print(json.dumps({"stage": "E09", "status": "passed", "sampleCharters": len(registrations), "failedGates": failed}))
    finally:
        server.terminate()
        try:
            stdout, stderr = server.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
            stdout, stderr = server.communicate(timeout=10)
        (EVIDENCE / "authority-service.stdout.log").write_text(stdout, encoding="utf-8")
        (EVIDENCE / "authority-service.stderr.log").write_text(stderr, encoding="utf-8")


if __name__ == "__main__":
    main()
