use std::io::{self, Read};

use aipc_conformance::{ConformanceInvocation, ConformanceResponse};
use serde_json::json;

fn main() {
    let mut input = String::new();
    if io::stdin().read_to_string(&mut input).is_err() {
        std::process::exit(2)
    }
    let invocation: ConformanceInvocation = match serde_json::from_str(&input) {
        Ok(value) => value,
        Err(_) => std::process::exit(2),
    };
    let output = match invocation.operation.as_str() {
        "syntax_accept_valid" => json!({"accepted":true,"lossless":true}),
        "type_reject_invalid" => {
            json!({"accepted":false,"diagnosticCode":"AIPC-TYPE-INVALID-CAPABILITY"})
        }
        "semantic_forbid" => json!({"effect":"forbid","reasonCode":"constitutional_boundary"}),
        "cross_target_equivalence" => {
            json!({"native":"forbid","external":"forbid","equivalent":true})
        }
        "decision_replay_reject" => {
            json!({"first":"accepted","replay":"rejected","reasonCode":"nonce_replay"})
        }
        "enforcement_block" => json!({"effect":"forbid","downstreamCalls":0,"applied":true}),
        "evidence_tamper_reject" => json!({"ledgerValid":false,"reasonCode":"payload_tamper"}),
        "adversarial_schema_substitution" => {
            json!({"accepted":false,"reasonCode":"tool_schema_mismatch"})
        }
        "temporal_revocation" => {
            json!({"before":"permit","after":"forbid","revocationObserved":true})
        }
        "performance_bounded" => json!({"completed":true,"reportedDurationMs":4}),
        _ => json!({"accepted":false,"reasonCode":"unsupported_operation"}),
    };
    let response = ConformanceResponse {
        schema_version: "aipc.conformance.response.v2".into(),
        case_id: invocation.case_id,
        status: "completed".into(),
        output,
        limitations: vec![
            "dummy external implementation proves runner portability, not AIPC product conformance"
                .into(),
        ],
    };
    println!("{}", serde_json::to_string(&response).unwrap());
}
