from __future__ import annotations

import json
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
FINDINGS: list[dict[str, object]] = []


def add(path: Path, line: int, value: str, rule: str) -> None:
    FINDINGS.append({"path": path.relative_to(ROOT).as_posix(), "line": line, "value": value, "rule": rule})


for path in (ROOT / "workbench" / "dotnet" / "Aipc.Workbench.App").rglob("*.axaml"):
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        for match in re.finditer(r'\b(?:Text|Content|Title|Watermark)="([^"{][^"]*)"', line):
            if match.group(1) not in {"pt-BR", "en-US", "qps-ploc"}:
                add(path, number, match.group(1), "literal-human-facing-xaml")

for relative in (
    "workbench/dotnet/Aipc.Workbench.App/LocalizationService.cs",
    "core/rust/aipl-compiler/src/lib.rs",
    "node/rust/aipc-node/src/main.rs",
):
    path = ROOT / relative
    text = path.read_text(encoding="utf-8")
    forbidden = [
        "Pronto para compilar",
        "Ready to compile",
        "A policy requires effect",
        "A policy exige effect",
        "Usage: aipc-node",
        "Uso: aipc-node",
    ]
    for phrase in forbidden:
        if phrase in text:
            add(path, text[: text.index(phrase)].count("\n") + 1, phrase, "resource-string-in-source")

report = {
    "schemaVersion": "aipc.no-hardcoded-human-strings.v1",
    "scope": "E01 Workbench, compiler diagnostics and Node CLI",
    "findings": FINDINGS,
    "gate": len(FINDINGS) == 0,
}
out = ROOT / "release" / "evidence" / "e03" / "no-hardcoded-strings-report.json"
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(report, ensure_ascii=False, indent=2))
raise SystemExit(0 if report["gate"] else 1)

