#!/usr/bin/env python3
"""Audit the literal E10 decision/enforcement contract without broader rebuilds."""

from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "release" / "evidence" / "e10"


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def main() -> None:
    decision = load(EVIDENCE / "decision-correctness-report.json")
    enforcement = load(EVIDENCE / "enforcement-correctness-report.json")
    service = load(EVIDENCE / "service-vertical-slice.json")
    replay = load(EVIDENCE / "replay-and-schema-report.json")
    fail_modes = load(EVIDENCE / "fail-mode-report.json")
    adapter_report = load(EVIDENCE / "adapter-conformance-report.json")
    obligations = load(EVIDENCE / "obligation-execution-report.json")
    obligation_persistence = load(EVIDENCE / "obligation-persistence-report.json")
    guardrail = load(EVIDENCE / "guardrail-report.json")
    records = load(EVIDENCE / "authoritative-runtime-records.json")["records"]
    migration = load(EVIDENCE / "migration-report.json")
    adapters = load(ROOT / "protocols/runtime/v2/adapter-contracts.json")["adapters"]
    runtime_source = (ROOT / "runtime/rust/aipc-decision/src/lib.rs").read_text(encoding="utf-8")
    enforcement_source = (ROOT / "runtime/rust/aipc-enforcement/src/lib.rs").read_text(encoding="utf-8")
    openapi = (ROOT / "protocols/node/v2/openapi.yaml").read_text(encoding="utf-8")
    touched = load(ROOT / "00_PROJECT_CONTROL/touched-scopes/E10.json")
    protocol_files = list((ROOT / "protocols/runtime/v2").glob("*.json"))
    protocol_json_valid = True
    for path in protocol_files:
        try: load(path)
        except (OSError, ValueError): protocol_json_valid = False
    key = next(
        line.split("=", 1)[1]
        for line in (ROOT.parent / ".runtime/secrets/aipc-node-db.env").read_text(encoding="utf-8-sig").splitlines()
        if line.startswith("AIPC_DECISION_SIGNING_KEY=")
    ).encode("utf-8")
    secret_hits = []
    allowed_suffixes = {".rs", ".json", ".yaml", ".md", ".sql", ".py", ".toml", ".example"}
    for path in ROOT.rglob("*"):
        if not path.is_file() or "target" in path.parts or "package-staging" in path.parts or path.suffix.lower() not in allowed_suffixes:
            continue
        if key in path.read_bytes(): secret_hits.append(str(path.relative_to(ROOT)).replace("\\", "/"))
    effects = {row["actualEffect"] for row in decision["cases"]}
    outcomes = {row["actualOutcome"] for row in enforcement["cases"]}
    checks = {
        "decisionCorrectnessSeparateAndGreen": decision.get("gateSatisfied") is True
            and all(row["proofCorrect"] for row in decision["cases"]),
        "enforcementCorrectnessSeparateAndGreen": enforcement.get("gateSatisfied") is True
            and all(row["proofCorrect"] for row in enforcement["cases"] if row["case"] != "uncompensated"),
        "proofTypesAreDistinct": all(record["decisionCorrectness"]["schemaVersion"] == "aipc.decision-correctness-proof.v2" and record["enforcement"]["proof"]["schemaVersion"] == "aipc.enforcement-correctness-proof.v2" for record in records),
        "signedDecisionFormat": all(len(record["decision"]["signature"]) == 64 and record["decision"]["signatureScheme"] == "hmac-sha256-v1" for record in records)
            and "hmac_sha256_matches_rfc_4231_vector" in runtime_source,
        "decisionHashesNonceExpiryBound": all(all(record["decision"].get(field) for field in ["policyHash","charterHash","toolSchemaHash","payloadSha256","nonce","idempotencyKey","expiresAtEpoch"]) for record in records),
        "allRequiredEffectsCovered": {"permit","forbid","defer","transform","rate_limited"}.issubset(effects),
        "obligationsExecuted": obligations.get("gateSatisfied") is True
            and {"audit","acknowledge","transform","rate_limit","approval","compensate"}.issubset(set(obligations.get("kinds", []))),
        "permitObligationsAndForbidBlockGuardrail": guardrail.get("status") == "passed"
            and all(guardrail.get("gates", {}).values()),
        "approvalAndRateLimitPersisted": obligation_persistence.get("gateSatisfied") is True,
        "replayAndIdempotency": replay.get("gateSatisfied") is True
            and replay.get("enforcementRetryOutcome") == "idempotent_replay" and replay.get("nonceConflictStatus") == 422,
        "toolSchemaSubstitutionBlocked": replay.get("toolSchemaSubstitutionStatus") == 422
            and "ToolSchemaMismatch" in replay.get("toolSchemaSubstitutionError", ""),
        "blockTransformCompensateCovered": {"blocked","transformed","compensated"}.issubset(outcomes),
        "failureModesExplicit": fail_modes.get("gateSatisfied") is True
            and fail_modes["irreversibleUnacknowledged"]["actualOutcome"] == "failed_uncompensated"
            and bool(fail_modes.get("limitation")),
        "acknowledgementIsExplicit": "acknowledged" in enforcement_source
            and any(record["enforcement"].get("acknowledgement") for record in records),
        "fourAdapterContracts": {adapter["kind"] for adapter in adapters} == {"mcp","http","kubernetes","webhook"}
            and all(adapter["failMode"] == "fail_closed" and adapter["privilegedCodeInAgent"] is False for adapter in adapters),
        "fourAdapterConformanceShards": adapter_report.get("gateSatisfied") is True
            and set(adapter_report.get("adapters", {})) == {"mcp","http","kubernetes","webhook"},
        "postgresAuthoritative": service.get("gates", {}).get("postgresAuthoritative") is True
            and len(records) == 8,
        "authenticatedRuntimeApi": service.get("gates", {}).get("authenticationBoundary") is True
            and "/v2/decisions" in openapi and "/v2/enforcement/reference" in openapi,
        "migrationIdempotent": migration.get("gateSatisfied") is True
            and len(migration.get("skipped", [])) == 4 and not migration.get("checksumFailures"),
        "runtimeProtocolJsonValid": protocol_json_valid and len(protocol_files) >= 7,
        "signingSecretOutsideRepository": not secret_hits,
        "noWorkbenchBuildInStage": not any(path.startswith("workbench/") for path in touched["files"]),
    }
    failed = [name for name, passed in checks.items() if not passed]
    report = {
        "schemaVersion":"aipc.e10.closure-audit.v1","stage":"E10",
        "status":"passed" if not failed else "failed","checks":checks,
        "failedChecks":failed,"protocolFiles":len(protocol_files),"secretHits":secret_hits,
        "workbenchBuilds":0,"downloads":0,"greenStagesReaudited":[],
    }
    (EVIDENCE / "e10-closure-audit.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    print(json.dumps({"stage":"E10","status":report["status"],"failedChecks":failed}))
    if failed: raise SystemExit(1)


if __name__ == "__main__": main()
