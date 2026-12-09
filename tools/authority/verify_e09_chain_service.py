#!/usr/bin/env python3
"""Verify only the final Node delegation-chain change for E09."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT.parent / ".runtime"
NODE = ROOT / "target" / "debug" / "aipc-node.exe"
FIXTURE = ROOT / "release" / "evidence" / "e09" / "service-fixtures" / "amplified-child.charter.json"
OUTPUT = ROOT / "release" / "evidence" / "e09" / "delegation-chain-service-report.json"


def main() -> None:
    environment = os.environ.copy()
    for line in (RUNTIME / "secrets" / "aipc-node-db.env").read_text(encoding="utf-8-sig").splitlines():
        if line and not line.startswith("#") and "=" in line:
            name, value = line.split("=", 1)
            environment[name] = value
    environment["AIPC_ARTIFACT_ROOT"] = str(RUNTIME / "aipc-node" / "artifacts")
    completed = subprocess.run(
        [str(NODE), "charter-register-json"],
        input=FIXTURE.read_text(encoding="utf-8"), text=True, encoding="utf-8",
        capture_output=True, env=environment, check=True,
    )
    result = json.loads(completed.stdout)
    codes = [issue["code"] for issue in result["issues"]]
    gate = (
        result["disposition"] == "forbid" and not result["verifiable"]
        and "AIPC-AUTH-DELEGATION-AMPLIFICATION" in codes
    )
    if not gate:
        raise RuntimeError("final Node delegation-chain enforcement failed")
    report = {
        "schemaVersion": "aipc.e09.delegation-chain-service.v1",
        "status": "passed", "disposition": result["disposition"],
        "verifiable": result["verifiable"], "issueCodes": codes,
        "finalNodeBinaryTested": True,
    }
    OUTPUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report))


if __name__ == "__main__":
    main()
