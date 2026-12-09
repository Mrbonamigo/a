from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import sys
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath


ROOT = Path(__file__).resolve().parents[2]
CONTROL = ROOT / "00_PROJECT_CONTROL"
ZIP_PATH = Path(os.environ.get("AIPC_SOURCE_ZIP_PATH", str(ROOT.parent / "updated_AIPC.zip")))
ROADMAP_PATH = Path(os.environ.get("AIPC_ROADMAP_PATH", str(ROOT.parent / "AIPC_v2_Reference_Edition_Roadmap_R001.docx")))


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def normalized(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def classify(path: str) -> tuple[str, str, str]:
    lower = path.lower()
    private_markers = (
        "private-competitive",
        "valuation",
        "buyer-room",
        "buyer-summary",
        "buyer-specific",
        "legal-buyer",
        "diligence-reporter",
    )
    compatibility_markers = (
        "packages/runtime-js/",
        "packages/runtime-python/",
        "packages/mcp-gateway/",
        "packages/webhook-adapter/",
        "packages/k8s-admission/",
        "packages/cedar-emitter/",
        "packages/rego-emitter/",
        "packages/mcp-policy-export/",
        "packages/agent-runtime-json-export/",
        "packages/microsoft-agt-export/",
        "apps/mcp-gateway/",
    )
    generated_markers = (
        ".aipc-demo-state/",
        ".artifacts/",
        ".registry/",
        ".registry_governance_demo/",
        "apps/web/out/",
        "release/",
    )
    invalid_schema = lower in {
        "docs/language/ast-schema.json",
        "release/package-staging/docs/language/ast-schema.json",
    }

    if any(marker in lower for marker in private_markers):
        return (
            "private-isolated",
            f"private/baseline/{path}",
            "Commercial, buyer-specific, competitive or valuation material must remain isolated.",
        )
    if invalid_schema:
        return (
            "quarantine",
            f"migrations/v1-to-v2/quarantine/{path}",
            "Preserved byte-for-byte; strict JSON parsing fails and requires E05 adjudication.",
        )
    if any(lower.startswith(marker) for marker in generated_markers):
        return (
            "frozen",
            f"migrations/legacy-evidence/{path}",
            "Generated state or historical release evidence is carried forward by checksum.",
        )
    if any(lower.startswith(marker) for marker in compatibility_markers):
        return (
            "compatibility",
            f"adapters/compatibility/v1/{path}",
            "Legacy runtime, target or gateway behavior remains available behind a compatibility boundary.",
        )
    return (
        "migrate",
        f"migrations/v1-to-v2/source/{path}",
        "Functional source or canonical content requires an explicit v2 destination in a later stage.",
    )


def family(path: str) -> str:
    first = PurePosixPath(path).parts[0]
    mapping = {
        "apps": "application-source",
        "packages": "library-source",
        "tests": "test-source",
        "docs": "documentation",
        "release": "release-evidence",
        "examples": "reference-corpus",
        "packs": "policy-packs",
        "scripts": "automation",
        "docker": "deployment",
        "openapi": "protocol",
        "storage": "storage",
        "tools": "tooling",
        "demos": "demonstration",
        ".aipc-demo-state": "runtime-state",
        ".artifacts": "generated-artifact",
        ".registry": "registry-state",
        ".registry_governance_demo": "registry-state",
    }
    return mapping.get(first, "repository-control")


def tree_hash(records: list[dict[str, object]]) -> str:
    digest = hashlib.sha256()
    for record in sorted(records, key=lambda item: str(item["path"])):
        digest.update(f'{record["path"]}\0{record["sha256"]}\n'.encode("utf-8"))
    return digest.hexdigest()


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def build_dependency_graph(files: list[Path]) -> dict[str, object]:
    nodes: dict[str, dict[str, object]] = {}
    edges: set[tuple[str, str]] = set()
    import_pattern = re.compile(r"(?:from\s+|require\s*\()(['\"])([^'\"]+)\1")

    def owner(relative: PurePosixPath) -> str:
        parts = relative.parts
        if len(parts) >= 2 and parts[0] in {"apps", "packages"}:
            return "/".join(parts[:2])
        return parts[0]

    for path in files:
        rel = PurePosixPath(normalized(path))
        node = owner(rel)
        nodes.setdefault(node, {"id": node, "fileCount": 0, "families": Counter()})
        nodes[node]["fileCount"] = int(nodes[node]["fileCount"]) + 1
        nodes[node]["families"][family(rel.as_posix())] += 1
        if path.suffix.lower() not in {".ts", ".tsx", ".js", ".mjs", ".cjs"}:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for match in import_pattern.finditer(text):
            target = match.group(2)
            if not target.startswith("."):
                continue
            candidate = (path.parent / target).resolve()
            try:
                target_rel = PurePosixPath(candidate.relative_to(ROOT).as_posix())
            except ValueError:
                continue
            target_owner = owner(target_rel)
            if target_owner != node:
                edges.add((node, target_owner))

    serialized_nodes = []
    for node in sorted(nodes.values(), key=lambda item: str(item["id"])):
        node["families"] = dict(sorted(node["families"].items()))
        serialized_nodes.append(node)
    return {
        "schemaVersion": "aipc.project-control.dependency-graph.v1",
        "derivation": "Static relative-import scan plus repository ownership boundaries; no build executed.",
        "nodes": serialized_nodes,
        "edges": [
            {"from": source, "to": target, "kind": "relative-source-import"}
            for source, target in sorted(edges)
        ],
        "declaredV2Boundaries": [
            "core/rust",
            "node/rust",
            "adapters",
            "workbench/dotnet",
            "observatory/dotnet",
            "canon",
            "protocols",
            "conformance",
            "reference",
            "migrations",
            "private",
            "release",
        ],
    }


def main() -> int:
    generated_at = datetime.now(timezone.utc).isoformat()
    baseline_files = sorted(
        path
        for path in ROOT.rglob("*")
        if path.is_file()
        and "00_PROJECT_CONTROL" not in path.relative_to(ROOT).parts
        and path.relative_to(ROOT).as_posix() != "tools/project_control/generate_e00.py"
    )
    records: list[dict[str, object]] = []
    matrix_rows: list[dict[str, str]] = []
    json_parse_failures: list[dict[str, str]] = []

    for path in baseline_files:
        rel = normalized(path)
        digest = sha256(path)
        classification, destination, reason = classify(rel)
        record = {
            "path": rel,
            "bytes": path.stat().st_size,
            "sha256": digest,
            "classification": classification,
            "family": family(rel),
        }
        records.append(record)
        matrix_rows.append(
            {
                "source_path": rel,
                "sha256": digest,
                "classification": classification,
                "destination": destination,
                "stage_owner": "E05" if classification == "quarantine" else "unassigned-by-active-stage",
                "status": "preserved-unresolved" if classification in {"migrate", "compatibility", "quarantine"} else "preserved-by-checksum",
                "reason": reason,
            }
        )
        if path.suffix.lower() == ".json":
            try:
                json.loads(path.read_text(encoding="utf-8"))
            except Exception as exc:  # exact parse failure is evidence, not an excuse to mutate baseline
                json_parse_failures.append({"path": rel, "error": str(exc)})

    with zipfile.ZipFile(ZIP_PATH) as archive:
        zip_files = [entry for entry in archive.infolist() if not entry.is_dir()]
        integrity_issues: list[dict[str, object]] = []
        for entry in zip_files:
            parts = PurePosixPath(entry.filename).parts
            rel = PurePosixPath(*parts[1:]).as_posix() if parts and parts[0] == "AIPC" else PurePosixPath(*parts).as_posix()
            extracted = ROOT / Path(*PurePosixPath(rel).parts)
            if not extracted.is_file():
                integrity_issues.append({"path": rel, "issue": "missing-after-extraction"})
            elif extracted.stat().st_size != entry.file_size:
                integrity_issues.append(
                    {
                        "path": rel,
                        "issue": "size-mismatch",
                        "zipBytes": entry.file_size,
                        "extractedBytes": extracted.stat().st_size,
                    }
                )

    counts = Counter(str(item["classification"]) for item in records)
    families = Counter(str(item["family"]) for item in records)
    baseline_hash = tree_hash(records)
    manifest = {
        "schemaVersion": "aipc.project-control.baseline-manifest.v1",
        "generatedAt": generated_at,
        "baselineIdentity": {
            "receivedFilename": ZIP_PATH.name,
            "roadmapExpectedFilename": "updated_AIPC(3).zip",
            "filenameDiscrepancyPreserved": True,
            "zipSha256": sha256(ZIP_PATH),
            "roadmapSha256": sha256(ROADMAP_PATH),
            "extractedTreeSha256": baseline_hash,
        },
        "integrity": {
            "zipFileCount": len(zip_files),
            "extractedBaselineFileCount": len(records),
            "issues": integrity_issues,
            "status": "passed" if not integrity_issues and len(zip_files) == len(records) else "failed",
        },
        "classificationCounts": dict(sorted(counts.items())),
        "familyCounts": dict(sorted(families.items())),
        "files": records,
    }
    write_json(CONTROL / "baseline-manifest.json", manifest)

    with (CONTROL / "SOURCE_DESTINATION_MATRIX.csv").open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(matrix_rows[0]))
        writer.writeheader()
        writer.writerows(matrix_rows)

    test_summary_path = ROOT / "release" / "test-results" / "test-summary.json"
    test_summary = json.loads(test_summary_path.read_text(encoding="utf-8"))
    evidence_scopes = []
    for suite in test_summary["suites"]:
        evidence_scopes.append(
            {
                "id": suite["id"],
                "status": "frozen-green",
                "historicalResult": test_summary["status"],
                "testCount": suite["tests"],
                "scope": suite["purpose"],
                "evidenceArtifact": normalized(test_summary_path),
                "evidenceSha256": sha256(test_summary_path),
                "sourceTreeSha256": baseline_hash,
                "invalidated": False,
                "limitations": [test_summary.get("caveat", "")],
            }
        )
    green_registry = {
        "schemaVersion": "aipc.project-control.green-evidence-registry.v1",
        "generatedAt": generated_at,
        "policy": "Evidence remains green until source hash, contract hash, toolchain boundary or dependency closure changes.",
        "baselineTreeSha256": baseline_hash,
        "historicalTestCount": test_summary["totalTests"],
        "historicalStatus": test_summary["status"],
        "scopes": evidence_scopes,
    }
    write_json(CONTROL / "GREEN_EVIDENCE_REGISTRY.json", green_registry)
    write_json(CONTROL / "dependency-graph.json", build_dependency_graph(baseline_files))

    package_groups: dict[str, list[dict[str, object]]] = defaultdict(list)
    for record in records:
        package_groups[str(record["family"])].append(record)
    package_map = {
        "schemaVersion": "aipc.project-control.package-map.v1",
        "generatedAt": generated_at,
        "packages": [
            {
                "family": name,
                "fileCount": len(items),
                "bytes": sum(int(item["bytes"]) for item in items),
                "treeSha256": tree_hash(items),
                "classificationCounts": dict(Counter(str(item["classification"]) for item in items)),
            }
            for name, items in sorted(package_groups.items())
        ],
    }
    write_json(CONTROL / "package-map.json", package_map)

    private_records = [record for record in records if record["classification"] == "private-isolated"]
    write_json(
        CONTROL / "private-public-boundary.json",
        {
            "schemaVersion": "aipc.project-control.private-public-boundary.v1",
            "generatedAt": generated_at,
            "policy": "Private competitive, valuation and buyer-specific materials cannot enter Workbench, Observatory or public Canon outputs.",
            "privateFileCount": len(private_records),
            "privateTreeSha256": tree_hash(private_records),
            "paths": [record["path"] for record in private_records],
        },
    )
    write_json(
        CONTROL / "e00-integrity-report.json",
        {
            "schemaVersion": "aipc.project-control.e00-integrity-report.v1",
            "generatedAt": generated_at,
            "zipExtraction": manifest["integrity"],
            "jsonFilesParsed": sum(1 for item in records if str(item["path"]).lower().endswith(".json")),
            "jsonParseFailures": json_parse_failures,
            "testsExecuted": 0,
            "buildsExecuted": 0,
            "classificationCounts": dict(sorted(counts.items())),
            "matrixRows": len(matrix_rows),
            "gateSatisfied": (
                manifest["integrity"]["status"] == "passed"
                and len(matrix_rows) == len(records)
                and sum(counts.values()) == len(records)
            ),
        },
    )
    write_json(
        CONTROL / "touched-scopes" / "E00.json",
        {
            "schemaVersion": "aipc.project-control.touched-scope.v1",
            "stage": "E00",
            "createdAt": generated_at,
            "files": ["00_PROJECT_CONTROL/**", "tools/project_control/generate_e00.py"],
            "publicContracts": ["Project control manifests only"],
            "dependents": [],
            "baselineScopesInvalidated": [],
            "validation": ["ZIP extraction integrity", "strict JSON parse inventory", "control-manifest consistency"],
        },
    )

    print(
        json.dumps(
            {
                "baselineFiles": len(records),
                "baselineTreeSha256": baseline_hash,
                "classifications": dict(sorted(counts.items())),
                "zipIntegrityIssues": len(integrity_issues),
                "jsonParseFailures": len(json_parse_failures),
                "gateSatisfied": manifest["integrity"]["status"] == "passed" and sum(counts.values()) == len(records),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
