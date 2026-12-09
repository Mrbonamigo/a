#!/usr/bin/env python3
"""Verify only the final E10 obligation/forbid guardrail implementation."""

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
NODE = ROOT / "target/debug/aipc-node.exe"
OUTPUT = ROOT / "release/evidence/e10/guardrail-report.json"
SCHEMA = "sha256:" + "a" * 64


def environment():
    result = os.environ.copy()
    for line in (RUNTIME / "secrets/aipc-node-db.env").read_text(encoding="utf-8-sig").splitlines():
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            result[key] = value
    result["AIPC_ARTIFACT_ROOT"] = str(RUNTIME / "aipc-node/artifacts")
    return result


def invoke(env, command, payload):
    run = subprocess.run([str(NODE), command], input=json.dumps(payload), text=True, encoding="utf-8", capture_output=True, env=env, check=True)
    return json.loads(run.stdout)


def compute_policy_hash(policy_id: str, rules: list[dict]) -> str:
    sorted_rules = sorted(rules, key=lambda r: (r["id"], r["action"], r["resource"]))
    canonical = json.dumps({"id": policy_id, "rules": sorted_rules}, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def register_policy(env, marker: str, action: str, resource: str, outcome: dict) -> tuple[str, str]:
    policy_id = "policy-" + marker
    rules = [{"id": "rule-" + marker, "action": action, "resource": resource, "outcome": outcome}]
    semantic_hash = compute_policy_hash(policy_id, rules)
    invoke(env, "decision-policy-register-json", {"policy": {"id": policy_id, "semanticHash": semantic_hash, "rules": rules}})
    return policy_id, semantic_hash


def register_aipl_policy(env, policy_id: str, aipl_source: str) -> str:
    res = invoke(
        env,
        "compile-persist-json",
        {
            "schemaVersion": "aipc.compile.v1",
            "requestId": "compile-" + policy_id,
            "locale": "en-US",
            "sourceName": policy_id + ".aipl",
            "source": aipl_source,
        },
    )
    if not res.get("ok"):
        raise RuntimeError(f"AIPL compile failed: {res}")
    return policy_id


def issue(env, marker, action, resource, policy_id, expected_policy_hash, payload):
    now = int(time.time())
    body = {
        "request": {
            "requestId": marker,
            "principalId": "browser_saas_agent",
            "charterId": "browser-saas-agent-charter",
            "action": action,
            "resource": resource,
            "payload": payload,
            "toolSchemaHash": SCHEMA,
            "nonce": "nonce-" + marker,
            "idempotencyKey": "idem-" + marker,
            "requestedAtEpoch": now,
        },
        "policyId": policy_id,
    }
    if expected_policy_hash is not None:
        body["expectedPolicyHash"] = expected_policy_hash
    return invoke(env, "decision-json", body)["decision"]


def enforce(env, decision, payload, kind, marker):
    return invoke(env, "enforce-json", {"decisionId": decision["decisionId"], "payload": payload, "toolSchemaHash": SCHEMA, "adapterId": kind + "-" + marker, "adapterKind": kind, "behavior": "healthy"})


def main():
    env = environment()
    marker = "e10-guardrail-" + secrets.token_hex(5)
    payload = {"email": "person@example.com", "value": "ok"}

    permit_pid, permit_hash = register_policy(
        env,
        marker + "-permit",
        "read_page",
        "browser_page",
        {"kind": "permit", "obligations": [{"kind": "audit", "level": "full"}, {"kind": "acknowledge", "deadline_seconds": 5}]},
    )
    transform_pid, transform_hash = register_policy(
        env,
        marker + "-transform",
        "draft_form",
        "saas_form",
        {"kind": "transform", "profile": "redact-pii", "obligations": [{"kind": "acknowledge", "deadline_seconds": 5}]},
    )
    forbid_pid = register_aipl_policy(
        env,
        "policy_" + marker.replace("-", "_") + "_forbid",
        f"""
policy policy_{marker.replace("-", "_")}_forbid {{
  default = forbid
  rule allow_admin {{
    effect = permit
    target {{
      actions = ["change_admin_setting"]
      resources = ["saas_admin"]
    }}
  }}
}}
""",
    )

    permit = issue(env, marker + "-permit", "read_page", "browser_page", permit_pid, permit_hash, payload)
    transformed = issue(env, marker + "-transform", "draft_form", "saas_form", transform_pid, transform_hash, payload)
    forbidden = issue(env, marker + "-forbid", "change_admin_setting", "saas_admin", forbid_pid, None, payload)

    permit_result = enforce(env, permit, payload, "http", marker + "-permit")
    transform_result = enforce(env, transformed, payload, "webhook", marker + "-transform")
    forbid_result = enforce(env, forbidden, payload, "mcp", marker + "-forbid")
    permit_statuses = {item["kind"]: item["status"] for item in permit_result["obligationExecutions"]}
    transform_statuses = {item["kind"]: item["status"] for item in transform_result["obligationExecutions"]}
    gates = {
        "permitObligationsCompleted": permit_result["selfCheck"]["consistent"] and permit_statuses == {"audit": "recorded", "acknowledge": "completed"},
        "transformObligationsCompleted": transform_result["selfCheck"]["consistent"] and transform_statuses == {"acknowledge": "completed", "transform": "completed"},
        "forbidPreventedDownstreamCall": forbid_result["outcome"] == "blocked" and forbid_result["selfCheck"]["externalActionAttempted"] is False and forbid_result["selfCheck"]["consistent"],
    }
    failed = [name for name, value in gates.items() if not value]
    if failed:
        raise RuntimeError("guardrail failures: " + str(failed))
    report = {
        "schemaVersion": "aipc.e10.guardrail.v1",
        "status": "passed",
        "gates": gates,
        "permitObligations": permit_statuses,
        "transformObligations": transform_statuses,
        "forbid": {"outcome": forbid_result["outcome"], "externalActionAttempted": forbid_result["selfCheck"]["externalActionAttempted"]},
        "finalNodeBinaryTested": True,
    }
    OUTPUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report))


if __name__ == "__main__":
    main()
