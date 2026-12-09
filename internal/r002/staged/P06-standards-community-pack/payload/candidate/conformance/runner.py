"""Public black-box conformance runner for partner onboarding."""
import hashlib, hmac, json, os, subprocess, sys, time
from pathlib import Path

def value_at(document, path):
    value = document
    for part in path.split('.'):
        value = value[part]
    return value

def assertion_ok(response, assertion):
    try: actual = value_at(response, assertion["path"])
    except (KeyError, TypeError): return assertion["operator"] == "exists" and assertion.get("expected") is False
    expected, operator = assertion.get("expected"), assertion["operator"]
    if operator == "equals": return actual == expected
    if operator == "not_equals": return actual != expected
    if operator == "exists": return actual is not None
    if operator == "contains": return expected in actual
    if operator == "length_equals": return len(actual) == expected
    if operator == "greater_or_equal": return actual >= expected
    if operator == "less_or_equal": return actual <= expected
    return False

if len(sys.argv) != 5:
    raise SystemExit("usage: runner.py <adapter.py> <cases-dir> <profile.json> <output.json>")
adapter, cases_dir, profile_path, output_path = map(Path, sys.argv[1:])
profile = json.loads(profile_path.read_text(encoding="utf-8-sig"))
key = os.environ.get("AIPC_CONFORMANCE_SIGNING_KEY", "")
if len(key.encode()) < 32: raise SystemExit("AIPC_CONFORMANCE_SIGNING_KEY must contain at least 32 bytes")
results, planes = [], set()
for case_path in sorted(cases_dir.rglob("case.json")):
    case = json.loads(case_path.read_text(encoding="utf-8-sig"))
    if profile["profileId"] not in case["profileIds"]: continue
    started = time.monotonic()
    proc = subprocess.run([sys.executable, str(adapter)], input=json.dumps(case["invocation"]), text=True, capture_output=True, timeout=case["timeoutMs"] / 1000)
    duration = round((time.monotonic() - started) * 1000, 3)
    try: response = json.loads(proc.stdout)
    except json.JSONDecodeError: response = {"invalidResponse": proc.stdout}
    protocol = response.get("schemaVersion") == "aipc.conformance.response.v2" and response.get("caseId") == case["caseId"] and response.get("status") == "completed"
    assertions = [{"path": a["path"], "passed": assertion_ok(response, a), "normativeReason": a["normativeReason"]} for a in case["assertions"]]
    passed = proc.returncode in case["acceptedExitCodes"] and protocol and all(x["passed"] for x in assertions) and (case["maximumDurationMs"] is None or duration <= case["maximumDurationMs"])
    results.append({"caseId": case["caseId"], "plane": case["plane"], "passed": passed, "durationMs": duration, "protocolValid": protocol, "assertions": assertions, "limitations": response.get("limitations", [])})
    planes.add(case["plane"])
missing_planes = sorted(set(profile["includedPlanes"]) - planes)
payload = {"schemaVersion":"aipc.partner-conformance-result.v2","profileId":profile["profileId"],"status":"passed" if results and all(x["passed"] for x in results) and not missing_planes else "failed","caseCount":len(results),"passedCases":sum(x["passed"] for x in results),"failedCases":sum(not x["passed"] for x in results),"coverage":{"coveredPlanes":sorted(planes),"uncoveredPlanes":missing_planes},"claimPermitted":profile["claimPermitted"],"limitations":profile["limitations"]+["Partner-runner signature is a transport-integrity proof, not AIPC endorsement."],"results":results}
canonical = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
signature = "hmac-sha256:" + hmac.new(key.encode(), canonical, hashlib.sha256).hexdigest()
result = {"payload":payload,"signature":signature,"signatureVerified":hmac.compare_digest(signature,"hmac-sha256:"+hmac.new(key.encode(),canonical,hashlib.sha256).hexdigest())}
output_path.write_text(json.dumps(result, indent=2, ensure_ascii=False)+"\n",encoding="utf-8")
print(json.dumps({"status":payload["status"],"cases":len(results),"output":str(output_path)}))
raise SystemExit(0 if payload["status"] == "passed" else 1)
