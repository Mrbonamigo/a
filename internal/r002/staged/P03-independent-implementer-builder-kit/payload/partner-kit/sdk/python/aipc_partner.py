"""Public AIPC partner SDK. No AIPC private runtime code."""
import json

INVOCATION_VERSION = "aipc.conformance.invocation.v2"
RESPONSE_VERSION = "aipc.conformance.response.v2"

def read_invocation(stream):
    value = json.load(stream)
    required = {"schemaVersion", "caseId", "operation", "input"}
    if set(value) != required or value["schemaVersion"] != INVOCATION_VERSION:
        raise ValueError("invalid AIPC public conformance invocation")
    return value

def response(invocation, output, limitations=None):
    return {
        "schemaVersion": RESPONSE_VERSION,
        "caseId": invocation["caseId"],
        "status": "completed",
        "output": output,
        "limitations": list(limitations or []),
    }

def write_response(stream, value):
    json.dump(value, stream, separators=(",", ":"), sort_keys=True)
    stream.write("\n")
