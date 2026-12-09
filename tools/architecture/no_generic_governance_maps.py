from __future__ import annotations

import json
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCOPES = [ROOT / "core" / "rust" / "aipl-types" / "src", ROOT / "core" / "rust" / "aipl-ir" / "src"]
PATTERNS = {
    "generic-hash-map": re.compile(r"\b(?:HashMap|BTreeMap)\s*<"),
    "generic-json-map": re.compile(r"serde_json::(?:Map|Value)"),
    "typescript-generic-record": re.compile(r"Record\s*<\s*string"),
}
FINDINGS = []
for scope in SCOPES:
    for path in scope.rglob("*.rs"):
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            for rule, pattern in PATTERNS.items():
                if pattern.search(line):
                    FINDINGS.append({"path": path.relative_to(ROOT).as_posix(), "line": line_number, "rule": rule, "text": line.strip()})

report = {
    "schemaVersion": "aipc.e05.no-generic-governance-maps.v1",
    "scope": [path.relative_to(ROOT).as_posix() for path in SCOPES],
    "protectedFields": ["authority", "evidence", "effect"],
    "findings": FINDINGS,
    "gate": len(FINDINGS) == 0,
}
output = ROOT / "release" / "evidence" / "e05" / "no-generic-governance-maps-report.json"
output.parent.mkdir(parents=True, exist_ok=True)
output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(report, ensure_ascii=False, indent=2))
raise SystemExit(0 if report["gate"] else 1)
