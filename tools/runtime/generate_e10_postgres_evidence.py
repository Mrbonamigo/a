#!/usr/bin/env python3
"""Export secret-free authoritative E10 runtime records from PostgreSQL."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT.parent / ".runtime"
EVIDENCE = ROOT / "release" / "evidence" / "e10"


def write(name: str, value: dict) -> None:
    (EVIDENCE / name).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    environment = os.environ.copy()
    for line in (RUNTIME / "secrets" / "aipc-node-db.env").read_text(encoding="utf-8-sig").splitlines():
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1); environment[key] = value
    run_id = json.loads((EVIDENCE / "service-vertical-slice.json").read_text(encoding="utf-8"))["runId"]
    psql = Path(environment["AIPC_PG_BIN"]) / "psql.exe"; environment["PGPASSWORD"] = environment["AIPC_DB_PASSWORD"]
    query = (
        "SELECT coalesce(jsonb_agg(jsonb_build_object('decision',d.envelope,'decisionCorrectness',d.self_check,'enforcement',e.result) ORDER BY d.request_id),'[]'::jsonb)::text "
        "FROM aipc.decisions d JOIN aipc.enforcement_results e USING(decision_id) WHERE d.request_id LIKE 'e10-" + run_id + "-%';"
    )
    completed = subprocess.run([str(psql),"-X","-q","-t","-A","-h",environment["AIPC_DB_HOST"],"-p",environment["AIPC_DB_PORT"],"-U",environment["AIPC_DB_USER"],"-d",environment["AIPC_DB_NAME"],"-c",query],text=True,encoding="utf-8",capture_output=True,env=environment,check=True)
    records = json.loads(completed.stdout)
    if len(records) != 8: raise RuntimeError(f"expected 8 authoritative runtime records, got {len(records)}")
    write("authoritative-runtime-records.json", {"schemaVersion":"aipc.e10.authoritative-runtime-records.v1","database":"aipc_e08","records":records})
    by_adapter = {}
    obligation_rows = []
    for record in records:
        enforcement = record["enforcement"]
        kind = enforcement["adapterKind"]
        by_adapter.setdefault(kind, []).append({"decisionId":enforcement["decisionId"],"outcome":enforcement["outcome"],"proofCorrect":enforcement["selfCheck"]["consistent"]})
        for obligation in enforcement["obligationExecutions"]:
            obligation_rows.append({"decisionId":enforcement["decisionId"],**obligation})
    required = {"mcp","http","kubernetes","webhook"}
    adapter_gate = set(by_adapter) == required and all(by_adapter[kind] for kind in required)
    if not adapter_gate: raise RuntimeError("adapter conformance coverage incomplete")
    write("adapter-conformance-report.json", {"schemaVersion":"aipc.e10.adapter-conformance.v1","status":"passed","adapters":by_adapter,"requiredAdapters":sorted(required),"gateSatisfied":adapter_gate})
    write("obligation-execution-report.json", {"schemaVersion":"aipc.e10.obligation-execution.v1","executions":obligation_rows,"executionCount":len(obligation_rows),"kinds":sorted({row["kind"] for row in obligation_rows}),"gateSatisfied":len(obligation_rows)>0})
    selected = [record for record in records if any(label in record["decision"]["requestId"] for label in ("-block","-transform","-compensate"))]
    if len(selected) != 3: raise RuntimeError("block/transform/compensate authoritative traces missing")
    write("block-transform-compensate-bundle.json", {"schemaVersion":"aipc.e10.block-transform-compensate.v1","records":selected,"gateSatisfied":True})
    print(json.dumps({"stage":"E10","status":"passed","authoritativeRecords":len(records),"adapterKinds":sorted(by_adapter)}))


if __name__ == "__main__": main()
