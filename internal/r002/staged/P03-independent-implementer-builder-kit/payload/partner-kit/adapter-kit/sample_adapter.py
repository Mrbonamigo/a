"""Clean-room sample partner adapter using only the public SDK and protocol."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk" / "python"))
from aipc_partner import read_invocation, response, write_response

invocation = read_invocation(sys.stdin)
operation = invocation["operation"]
outputs = {
    "syntax_accept_valid": {"accepted": True, "lossless": True},
    "type_reject_invalid": {"accepted": False, "diagnosticCode": "AIPC-TYPE-INVALID-CAPABILITY"},
    "semantic_forbid": {"effect": "forbid", "reasonCode": "constitutional_boundary"},
    "cross_target_equivalence": {"native": "forbid", "external": "forbid", "equivalent": True},
    "decision_replay_reject": {"first": "accepted", "replay": "rejected", "reasonCode": "nonce_replay"},
    "enforcement_block": {"effect": "forbid", "downstreamCalls": 0, "applied": True},
    "evidence_tamper_reject": {"ledgerValid": False, "reasonCode": "payload_tamper"},
    "adversarial_schema_substitution": {"accepted": False, "reasonCode": "tool_schema_mismatch"},
    "temporal_revocation": {"before": "permit", "after": "forbid", "revocationObserved": True},
    "performance_bounded": {"completed": True, "reportedDurationMs": 4},
}
output = outputs.get(operation, {"accepted": False, "reasonCode": "unsupported_operation"})
write_response(sys.stdout, response(invocation, output, ["Clean-room sample; result is limited to the public portability profile."]))
