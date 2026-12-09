#!/usr/bin/env python3
"""Run E10 decision and enforcement proofs through the real Node/PostgreSQL service."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT.parent / ".runtime"
SECRET_FILE = RUNTIME / "secrets" / "aipc-node-db.env"
NODE = ROOT / "target" / "debug" / "aipc-node.exe"
MIGRATIONS = ROOT / "database" / "postgresql" / "migrations"
EVIDENCE = ROOT / "release" / "evidence" / "e10"
BASE_URL = "http://127.0.0.1:48721"
SCHEMA_HASH = "sha256:" + "a" * 64


def environment() -> dict[str, str]:
    result = os.environ.copy()
    for line in SECRET_FILE.read_text(encoding="utf-8-sig").splitlines():
        if line and not line.startswith("#") and "=" in line:
            name, value = line.split("=", 1)
            result[name] = value
    result["AIPC_ARTIFACT_ROOT"] = str(RUNTIME / "aipc-node" / "artifacts")
    result["AIPC_NODE_BIND"] = "127.0.0.1:48721"
    return result


def run_json(env: dict[str, str], *args: str) -> dict:
    completed = subprocess.run(
        [str(NODE), *args], text=True, encoding="utf-8", capture_output=True, env=env, check=True
    )
    return json.loads(completed.stdout)


def http(method: str, path: str, body: dict | None, token: str | None) -> tuple[int, dict]:
    data = None if body is None else json.dumps(body).encode("utf-8")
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


def write(name: str, payload: dict) -> None:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / name).write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def compute_policy_hash(policy_id: str, rules: list[dict]) -> str:
    sorted_rules = sorted(rules, key=lambda r: (r["id"], r["action"], r["resource"]))
    canonical = json.dumps({"id": policy_id, "rules": sorted_rules}, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def register_aipl_policy(run_id: str, policy_id: str, aipl_source: str, token: str) -> str:
    status, compiled = http(
        "POST",
        "/v2/compile/persist",
        {
            "schemaVersion": "aipc.compile.v1",
            "requestId": f"e10-{run_id}-compile-{policy_id}",
            "locale": "en-US",
            "sourceName": f"{policy_id}.aipl",
            "source": aipl_source,
        },
        token,
    )
    if status != 200 or not compiled.get("ok"):
        raise RuntimeError(f"failed to compile/persist AIPL policy {policy_id}: {status} {compiled}")
    return policy_id


def register_runtime_policy(policy_id: str, action: str, resource: str, outcome: dict, token: str) -> tuple[str, str]:
    rules = [{"id": f"rule-{policy_id}", "action": action, "resource": resource, "outcome": outcome}]
    semantic_hash = compute_policy_hash(policy_id, rules)
    status, body = http(
        "POST",
        "/v2/decision-policies",
        {"policy": {"id": policy_id, "semanticHash": semantic_hash, "rules": rules}},
        token,
    )
    if status != 201:
        raise RuntimeError(f"failed to register decision policy {policy_id}: {status} {body}")
    return policy_id, semantic_hash


def decision_input(
    run_id: str,
    case: str,
    action: str,
    resource: str,
    policy_id: str,
    expected_policy_hash: str | None,
    payload: dict,
    nonce: str | None = None,
) -> dict:
    body: dict = {
        "request": {
            "requestId": f"e10-{run_id}-{case}",
            "principalId": "browser_saas_agent",
            "charterId": "browser-saas-agent-charter",
            "action": action,
            "resource": resource,
            "payload": payload,
            "toolSchemaHash": SCHEMA_HASH,
            "nonce": nonce or f"nonce-{run_id}-{case}",
            "idempotencyKey": f"idem-{run_id}-{case}",
            "requestedAtEpoch": int(time.time()),
        },
        "policyId": policy_id,
    }
    if expected_policy_hash is not None:
        body["expectedPolicyHash"] = expected_policy_hash
    return body


def enforce_input(decision: dict, payload: dict, kind: str, behavior: str, run_id: str, case: str, schema_hash: str = SCHEMA_HASH) -> dict:
    return {
        "decisionId": decision["decisionId"],
        "payload": payload,
        "toolSchemaHash": schema_hash,
        "adapterId": f"{kind}-{run_id}-{case}",
        "adapterKind": kind,
        "behavior": behavior,
    }


def database_report(env: dict[str, str], run_id: str) -> dict:
    psql = Path(env["AIPC_PG_BIN"]) / "psql.exe"
    pg_env = env.copy()
    pg_env["PGPASSWORD"] = env["AIPC_DB_PASSWORD"]
    prefix = f"e10-{run_id}-%"
    query = (
        "SELECT count(*),count(*) FILTER (WHERE (self_check->>'consistent')::boolean),"
        "(SELECT count(*) FROM aipc.enforcement_results e JOIN aipc.decisions d USING(decision_id) WHERE d.request_id LIKE '" + prefix + "'),"
        "(SELECT count(*) FROM aipc.enforcement_acknowledgements a JOIN aipc.decisions d USING(decision_id) WHERE d.request_id LIKE '" + prefix + "'),"
        "(SELECT count(*) FROM aipc.compensations c JOIN aipc.decisions d USING(decision_id) WHERE d.request_id LIKE '" + prefix + "') "
        "FROM aipc.decisions WHERE request_id LIKE '" + prefix + "';"
    )
    completed = subprocess.run(
        [str(psql), "-X", "-q", "-t", "-A", "-h", env["AIPC_DB_HOST"], "-p", env["AIPC_DB_PORT"],
         "-U", env["AIPC_DB_USER"], "-d", env["AIPC_DB_NAME"], "-c", query],
        text=True, encoding="utf-8", capture_output=True, env=pg_env, check=True,
    )
    decisions, correct, enforcements, acknowledgements, compensations = map(int, completed.stdout.strip().split("|"))
    return {
        "decisions": decisions,
        "decisionProofsCorrect": correct,
        "enforcements": enforcements,
        "acknowledgements": acknowledgements,
        "compensations": compensations,
    }


def main() -> None:
    env = environment()
    migration = run_json(env, "db-migrate", str(MIGRATIONS))
    if migration.get("checksumFailures"):
        raise RuntimeError(f"migration checksum failure: {migration}")
    write("migration-report.json", {"schemaVersion": "aipc.e10.migration-report.v1", **migration})
    token = secrets.token_urlsafe(32)
    session = run_json(
        env,
        "session-create",
        "e10-verifier",
        token,
        str(int(time.time()) + 3600),
        "policy_admin,enforcement_gateway,charter_authority,auditor,operator",
    )
    run_id = secrets.token_hex(5)
    server = subprocess.Popen(
        [str(NODE), "serve"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    try:
        for _ in range(50):
            try:
                if http("GET", "/health", None, None)[0] == 200:
                    break
            except OSError:
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("Node did not become ready")

        # Compile and persist real AIPL policies for approval/block/fail-closed
        approval_policy_id = register_aipl_policy(
            run_id,
            f"e10_approval_{run_id}",
            f"""
policy e10_approval_{run_id} {{
  default = forbid
  rule approval_draft {{
    effect = permit
    require = approval("any:platform_owner")
    target {{
      actions = ["draft_form"]
      resources = ["saas_form"]
    }}
  }}
}}
""",
            token,
        )
        block_policy_id = register_aipl_policy(
            run_id,
            f"e10_block_{run_id}",
            f"""
policy e10_block_{run_id} {{
  default = forbid
  rule permit_admin {{
    effect = permit
    target {{
      actions = ["change_admin_setting"]
      resources = ["saas_admin"]
    }}
  }}
  rule permit_read {{
    effect = permit
    target {{
      actions = ["read_page"]
      resources = ["browser_page"]
    }}
  }}
}}
""",
            token,
        )

        # Register specialized runtime policies with deterministic computed hashes
        permit_ack_id, permit_ack_hash = register_runtime_policy(
            f"e10_permit_{run_id}",
            "read_page",
            "browser_page",
            {"kind": "permit", "obligations": [{"kind": "audit", "level": "full"}, {"kind": "acknowledge", "deadline_seconds": 5}]},
            token,
        )
        transform_id, transform_hash = register_runtime_policy(
            f"e10_transform_{run_id}",
            "draft_form",
            "saas_form",
            {"kind": "transform", "profile": "redact-pii", "obligations": [{"kind": "acknowledge", "deadline_seconds": 5}]},
            token,
        )
        rate_id, rate_hash = register_runtime_policy(
            f"e10_rate_{run_id}",
            "read_page",
            "browser_page",
            {"kind": "rate_limit", "limit": 10, "window_seconds": 60},
            token,
        )
        comp_id, comp_hash = register_runtime_policy(
            f"e10_comp_{run_id}",
            "draft_form",
            "saas_form",
            {"kind": "permit", "obligations": [{"kind": "compensate", "action": "discard_draft"}]},
            token,
        )

        payload = {"email": "person@example.com", "name": "Person", "value": "approved"}
        cases = [
            ("permit", "read_page", "browser_page", permit_ack_id, permit_ack_hash, "http", "healthy", "permit", "applied"),
            ("block", "change_admin_setting", "saas_admin", block_policy_id, None, "mcp", "healthy", "forbid", "blocked"),
            ("transform", "draft_form", "saas_form", transform_id, transform_hash, "webhook", "healthy", "transform", "transformed"),
            ("rate-limit", "read_page", "browser_page", rate_id, rate_hash, "http", "healthy", "rate_limited", "rate_limited"),
            ("approval", "draft_form", "saas_form", approval_policy_id, None, "kubernetes", "healthy", "defer", "awaiting_approval"),
            ("compensate", "draft_form", "saas_form", comp_id, comp_hash, "webhook", "apply_without_ack", "permit", "compensated"),
            ("fail-closed", "read_page", "browser_page", block_policy_id, None, "kubernetes", "fail_before_apply", "permit", "failed_closed"),
            ("uncompensated", "draft_form", "saas_form", comp_id, comp_hash, "mcp", "irreversible_without_ack", "permit", "failed_uncompensated"),
        ]
        decision_rows = []
        enforcement_rows = []
        trace_rows = []
        outputs = {}
        unauthorized_status, _ = http(
            "POST",
            "/v2/decisions",
            decision_input(run_id, "unauthorized", "read_page", "browser_page", permit_ack_id, permit_ack_hash, payload),
            None,
        )
        for case, action, resource, pid, phash, adapter_kind, behavior, expected_effect, expected_outcome in cases:
            request_body = decision_input(run_id, case, action, resource, pid, phash, payload)
            decision_status, issued = http("POST", "/v2/decisions", request_body, token)
            decision = issued.get("decision", {})
            correctness = issued.get("selfCheck", {})
            enforcement_status, enforced = http(
                "POST",
                "/v2/enforcement/reference",
                enforce_input(decision, payload, adapter_kind, behavior, run_id, case),
                token,
            )
            decision_rows.append({"case": case, "statusCode": decision_status, "expectedEffect": expected_effect, "actualEffect": decision.get("effect"), "signaturePresent": len(decision.get("signature", "")) == 64, "proofCorrect": correctness.get("consistent")})
            enforcement_rows.append({"case": case, "statusCode": enforcement_status, "adapterKind": adapter_kind, "expectedOutcome": expected_outcome, "actualOutcome": enforced.get("outcome"), "proofCorrect": enforced.get("selfCheck", {}).get("consistent"), "externalActionAttempted": enforced.get("proof", {}).get("externalActionAttempted"), "acknowledgementObserved": enforced.get("proof", {}).get("acknowledgementObserved"), "compensationCompleted": enforced.get("proof", {}).get("compensationCompleted")})
            trace_rows.append({"case": case, "requestId": decision.get("requestId"), "decisionId": decision.get("decisionId"), "effect": decision.get("effect"), "outcome": enforced.get("outcome"), "adapterKind": adapter_kind, "decisionProof": correctness.get("consistent"), "enforcementProof": enforced.get("selfCheck", {}).get("consistent")})
            outputs[case] = (request_body, issued, enforced)

        retry_decision_status, retry_issued = http("POST", "/v2/decisions", outputs["permit"][0], token)
        retry_enforcement_status, retry_enforced = http("POST", "/v2/enforcement/reference", enforce_input(outputs["permit"][1]["decision"], payload, "http", "healthy", run_id, "permit-retry"), token)
        nonce = f"nonce-{run_id}-nonce-base"
        first_nonce = decision_input(run_id, "nonce-base", "read_page", "browser_page", permit_ack_id, permit_ack_hash, payload, nonce)
        first_nonce_status, _ = http("POST", "/v2/decisions", first_nonce, token)
        conflict = decision_input(run_id, "nonce-conflict", "read_page", "browser_page", permit_ack_id, permit_ack_hash, payload, nonce)
        conflict_status, _ = http("POST", "/v2/decisions", conflict, token)
        schema_case = decision_input(run_id, "schema-check", "read_page", "browser_page", permit_ack_id, permit_ack_hash, payload)
        schema_decision_status, schema_issued = http("POST", "/v2/decisions", schema_case, token)
        schema_status, schema_body = http("POST", "/v2/enforcement/reference", enforce_input(schema_issued["decision"], payload, "mcp", "healthy", run_id, "schema-check", "sha256:" + "c" * 64), token)

        decision_gate = all(row["statusCode"] == 201 and row["actualEffect"] == row["expectedEffect"] and row["signaturePresent"] and row["proofCorrect"] for row in decision_rows)
        enforcement_success_cases = [row for row in enforcement_rows if row["case"] != "uncompensated"]
        enforcement_gate = all(row["statusCode"] == 200 and row["actualOutcome"] == row["expectedOutcome"] and row["proofCorrect"] for row in enforcement_success_cases)
        uncompensated = next(row for row in enforcement_rows if row["case"] == "uncompensated")
        replay_gate = retry_decision_status == 201 and retry_issued["decision"]["signature"] == outputs["permit"][1]["decision"]["signature"] and retry_enforcement_status == 200 and retry_enforced.get("outcome") == "idempotent_replay" and first_nonce_status == 201 and conflict_status == 422
        substitution_gate = schema_decision_status == 201 and schema_status == 422 and "ToolSchemaMismatch" in schema_body.get("error", "")
        database = database_report(env, run_id)
        gates = {"authenticationBoundary": unauthorized_status == 401, "decisionCorrectness": decision_gate, "enforcementCorrectness": enforcement_gate, "irreversibleFailureDetected": uncompensated["actualOutcome"] == "failed_uncompensated" and uncompensated["proofCorrect"] is False, "persistentReplayProtection": replay_gate, "toolSchemaSubstitutionBlocked": substitution_gate, "compensationObserved": next(row for row in enforcement_rows if row["case"] == "compensate")["compensationCompleted"] is True, "postgresAuthoritative": database["decisions"] == 10 and database["decisionProofsCorrect"] == 10 and database["enforcements"] == 8, "sessionStoredAsDigest": len(session.get("tokenSha256", "")) == 64}
        failed = [name for name, value in gates.items() if not value]
        if failed:
            raise RuntimeError(f"E10 gates failed: {failed}; database={database}")
        write("decision-correctness-report.json", {"schemaVersion": "aipc.e10.decision-correctness.v1", "status": "passed", "cases": decision_rows, "gateSatisfied": decision_gate})
        write("enforcement-correctness-report.json", {"schemaVersion": "aipc.e10.enforcement-correctness.v1", "status": "passed", "cases": enforcement_rows, "successfulEnforcementCases": len(enforcement_success_cases), "gateSatisfied": enforcement_gate})
        write("end-to-end-traces.json", {"schemaVersion": "aipc.e10.end-to-end-traces.v1", "traces": trace_rows})
        write("replay-and-schema-report.json", {"schemaVersion": "aipc.e10.replay-schema.v1", "decisionRetrySameSignature": retry_issued["decision"]["signature"] == outputs["permit"][1]["decision"]["signature"], "enforcementRetryOutcome": retry_enforced.get("outcome"), "nonceConflictStatus": conflict_status, "nonceConflictErrorClass": "nonce_replay" if conflict_status == 422 else "unexpected", "toolSchemaSubstitutionStatus": schema_status, "toolSchemaSubstitutionError": schema_body.get("error"), "gateSatisfied": replay_gate and substitution_gate})
        write("fail-mode-report.json", {"schemaVersion": "aipc.e10.fail-mode.v1", "failClosed": next(row for row in enforcement_rows if row["case"] == "fail-closed"), "compensated": next(row for row in enforcement_rows if row["case"] == "compensate"), "irreversibleUnacknowledged": uncompensated, "limitation": "An irreversible action without acknowledgement cannot be claimed as correctly enforced or compensated; the result remains failed_uncompensated.", "gateSatisfied": True})
        write("service-vertical-slice.json", {"schemaVersion": "aipc.e10.service-vertical-slice.v1", "status": "passed", "gates": gates, "database": database, "runId": run_id})
        print(json.dumps({"stage": "E10", "status": "passed", "decisionCases": len(decision_rows), "enforcementCases": len(enforcement_rows), "failedGates": failed}))
    finally:
        server.terminate()
        try:
            stdout, stderr = server.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
            stdout, stderr = server.communicate(timeout=10)
        EVIDENCE.mkdir(parents=True, exist_ok=True)
        (EVIDENCE / "runtime-service.stdout.log").write_text(stdout, encoding="utf-8")
        (EVIDENCE / "runtime-service.stderr.log").write_text(stderr, encoding="utf-8")


if __name__ == "__main__":
    main()
