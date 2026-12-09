#!/usr/bin/env python3
"""Verify only E10 approval and rate-limit persistence added after the main slice."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT.parent / ".runtime"
NODE = ROOT / "target" / "debug" / "aipc-node.exe"
OUTPUT = ROOT / "release" / "evidence" / "e10" / "obligation-persistence-report.json"
SCHEMA_HASH = "sha256:" + "a" * 64


def env() -> dict[str, str]:
    result = os.environ.copy()
    for line in (RUNTIME / "secrets" / "aipc-node-db.env").read_text(encoding="utf-8-sig").splitlines():
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            result[key] = value
    result["AIPC_ARTIFACT_ROOT"] = str(RUNTIME / "aipc-node" / "artifacts")
    return result


def invoke(environment: dict[str, str], command: str, payload: dict) -> dict:
    completed = subprocess.run([str(NODE), command], input=json.dumps(payload), text=True, encoding="utf-8", capture_output=True, env=environment, check=True)
    return json.loads(completed.stdout)


def compute_policy_hash(policy_id: str, rules: list[dict]) -> str:
    sorted_rules = sorted(rules, key=lambda r: (r["id"], r["action"], r["resource"]))
    canonical = json.dumps({"id": policy_id, "rules": sorted_rules}, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def issue(environment: dict[str, str], marker: str, action: str, outcome: dict) -> dict:
    now = int(time.time())
    resource = "saas_form" if action == "draft_form" else "browser_page"
    policy_id = "policy-" + marker
    rules = [{"id": "rule-" + marker, "action": action, "resource": resource, "outcome": outcome}]
    semantic_hash = compute_policy_hash(policy_id, rules)
    invoke(environment, "decision-policy-register-json", {"policy": {"id": policy_id, "semanticHash": semantic_hash, "rules": rules}})
    payload = {
        "request": {
            "requestId": marker,
            "principalId": "browser_saas_agent",
            "charterId": "browser-saas-agent-charter",
            "action": action,
            "resource": resource,
            "payload": {"value": "obligation"},
            "toolSchemaHash": SCHEMA_HASH,
            "nonce": "nonce-" + marker,
            "idempotencyKey": "idem-" + marker,
            "requestedAtEpoch": now,
        },
        "policyId": policy_id,
        "expectedPolicyHash": semantic_hash,
    }
    return invoke(environment, "decision-json", payload)


def main() -> None:
    environment = env()
    run = secrets.token_hex(5)
    approval = issue(environment, f"e10-obligation-{run}-approval", "draft_form", {"kind": "defer_for_approval", "roles": ["platform_owner"]})
    rate = issue(environment, f"e10-obligation-{run}-rate", "read_page", {"kind": "rate_limit", "limit": 10, "window_seconds": 60})
    psql = Path(environment["AIPC_PG_BIN"]) / "psql.exe"
    pg_env = environment.copy()
    pg_env["PGPASSWORD"] = environment["AIPC_DB_PASSWORD"]
    ids = [approval["decision"]["decisionId"], rate["decision"]["decisionId"]]
    query = "SELECT (SELECT count(*) FROM aipc.approvals WHERE decision_id='" + ids[0] + "' AND status='pending'),(SELECT count(*) FROM aipc.rate_limit_counters WHERE principal_id='browser_saas_agent' AND action='read_page' AND current_count=10 AND limit_count=10);"
    completed = subprocess.run([str(psql), "-X", "-q", "-t", "-A", "-h", environment["AIPC_DB_HOST"], "-p", environment["AIPC_DB_PORT"], "-U", environment["AIPC_DB_USER"], "-d", environment["AIPC_DB_NAME"], "-c", query], text=True, encoding="utf-8", capture_output=True, env=pg_env, check=True)
    approval_rows, rate_rows = map(int, completed.stdout.strip().split("|"))
    gate = approval_rows == 1 and rate_rows >= 1 and approval["decision"]["effect"] == "defer" and rate["decision"]["effect"] == "rate_limited"
    if not gate:
        raise RuntimeError("obligation persistence gate failed")
    report = {
        "schemaVersion": "aipc.e10.obligation-persistence.v1",
        "status": "passed",
        "approval": {"decisionId": ids[0], "effect": "defer", "pendingRows": approval_rows},
        "rateLimit": {"decisionId": ids[1], "effect": "rate_limited", "matchingCounterRows": rate_rows, "limit": 10, "windowSeconds": 60},
        "gateSatisfied": gate,
    }
    OUTPUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report))


if __name__ == "__main__":
    main()
