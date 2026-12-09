#!/usr/bin/env python3
"""Audit the literal E09 roadmap contract from current artifacts."""

from __future__ import annotations

import json
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "release" / "evidence" / "e09"


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def main() -> None:
    source_agents = {}
    for path in sorted((ROOT / "examples" / "demo-scenarios").glob("*-v1.aipl")):
        matches = re.findall(r'\bagent\s+"([^"]+)"\s*\{', path.read_text(encoding="utf-8-sig"))
        for agent in matches:
            source_agents[agent] = str(path.relative_to(ROOT)).replace("\\", "/")
    manifest = load(ROOT / "examples" / "v2" / "e09" / "sample-system.json")
    manifest_agents = {
        item["charterDraft"]["principal"]["id"]: item["sourcePolicy"]
        for item in manifest["activeAgents"]
    }
    charters = [load(path) for path in sorted((ROOT / "examples" / "v2" / "e09" / "charters").glob("*.json"))]
    charter_agents = {item["principal"]["id"] for item in charters}
    coverage = load(EVIDENCE / "sample-charter-coverage.json")
    api = load(EVIDENCE / "charter-registry-api-snapshot.json")
    adversarial = load(EVIDENCE / "delegation-adversarial-cases.json")
    paths = load(EVIDENCE / "authority-path-bundle.json")["paths"]
    chain = load(EVIDENCE / "delegation-chain-service-report.json")
    migration = load(EVIDENCE / "migration-report.json")
    adapters = load(ROOT / "protocols" / "authority" / "v2" / "identity-adapters.json")["adapters"]
    required_files = [
        "authority/rust/aipc-authority/src/lib.rs",
        "node/rust/aipc-node/src/main.rs",
        "node/rust/aipc-node-core/src/lib.rs",
        "database/postgresql/migrations/003_authority_charters.sql",
        "protocols/authority/v2/charter.schema.json",
        "protocols/authority/v2/authority-graph.schema.json",
        "protocols/authority/v2/revocation.schema.json",
        "protocols/authority/v2/identity-adapter.schema.json",
    ]
    missing = [item for item in required_files if not (ROOT / item).is_file()]
    all_schema_json_valid = True
    for path in (ROOT / "protocols" / "authority" / "v2").glob("*.json"):
        try:
            load(path)
        except (ValueError, OSError):
            all_schema_json_valid = False
    authority_source = (ROOT / "authority/rust/aipc-authority/src/lib.rs").read_text(encoding="utf-8")
    node_source = (ROOT / "node/rust/aipc-node/src/main.rs").read_text(encoding="utf-8")
    checks = {
        "requiredArtifactsPresent": not missing,
        "sampleAgentsIndependentlyDiscovered": len(source_agents) == 6,
        "sampleManifestExactCoverage": source_agents == manifest_agents,
        "oneCharterPerActiveAgent": charter_agents == set(source_agents),
        "chartersHaveOwnerSponsorPurpose": all(
            item.get("ownerId") and item.get("sponsorId") and item.get("purpose") for item in charters
        ),
        "charterIntegrityAttestationsMatch": all(
            item.get("contentSha256") == item.get("attestation", {}).get("payloadSha256")
            and len(item.get("contentSha256", "")) == 64 for item in charters
        ),
        "machineVerificationCoverage": coverage.get("gateSatisfied") is True
            and coverage.get("activeAgentCount") == coverage.get("verifiableCharterCount") == 6
            and not coverage.get("uncoveredAgents"),
        "postgresAuthoritativeCoverage": api.get("postgresCoverage")
            == {"sampleRows": 6, "activeVerifiable": 6, "invalidOwnerOrPurpose": 0},
        "registryApiGates": api.get("status") == "passed"
            and all(api.get("gates", {}).values()),
        "missingOwnerIsEnforced": api["adversarialResponses"]["missing-owner"]["disposition"] == "quarantine"
            and api["adversarialResponses"]["missing-owner"]["statusCode"] == 422,
        "missingPurposeIsEnforced": api["adversarialResponses"]["missing-purpose"]["disposition"] == "forbid"
            and api["adversarialResponses"]["missing-purpose"]["statusCode"] == 422,
        "nonAmplificationLibraryCorpus": adversarial.get("failed") == 0
            and all(case["actual"] == case["expected"] and case["passed"] for case in adversarial["cases"]),
        "nonAmplificationFinalNode": chain.get("status") == "passed"
            and "AIPC-AUTH-DELEGATION-AMPLIFICATION" in chain.get("issueCodes", []),
        "delegationCycleAndDepthImplemented": "AIPC-AUTH-DELEGATION-CYCLE" in authority_source
            and "max_delegation_depth" in authority_source,
        "revocationProtocolApplied": api.get("revocation", {}).get("finalStatus") == "revoked",
        "consequencePathsForEveryAgent": set(paths) == set(source_agents)
            and all(paths[agent] for agent in source_agents),
        "graphEngineServedByNode": api.get("graph", {}).get("statusCode") == 200
            and "/v2/authority/graph" in node_source,
        "identityAdapterContractsBounded": len(adapters) >= 2
            and all(adapter.get("requiredClaims") and adapter.get("limitations") and adapter.get("trustBoundary") for adapter in adapters),
        "migrationIdempotent": migration.get("gateSatisfied") is True
            and len(migration.get("skipped", [])) == 3 and not migration.get("checksumFailures"),
        "protocolJsonValid": all_schema_json_valid,
    }
    failed = [name for name, value in checks.items() if not value]
    report = {
        "schemaVersion": "aipc.e09.closure-audit.v1", "stage": "E09",
        "status": "passed" if not failed else "failed", "checks": checks,
        "failedChecks": failed, "missingArtifacts": missing,
        "independentlyDiscoveredActiveAgents": source_agents,
        "downloads": 0,
        "greenStagesReaudited": [],
    }
    (EVIDENCE / "e09-closure-audit.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"stage": "E09", "status": report["status"], "failedChecks": failed}))
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
