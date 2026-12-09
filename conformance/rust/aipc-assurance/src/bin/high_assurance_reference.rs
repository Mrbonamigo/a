use std::io::{self, Read};

use aipc_assurance::evaluate_operation;
use aipc_conformance::{ConformanceInvocation, ConformanceResponse};
use serde_json::json;

fn main() {
    if let Err(error) = run() {
        println!(
            "{}",
            serde_json::to_string(&json!({"error":error})).unwrap()
        );
        std::process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .map_err(|error| error.to_string())?;
    let invocation: ConformanceInvocation =
        serde_json::from_str(&input).map_err(|error| error.to_string())?;
    let output = evaluate_operation(&invocation.operation, &invocation.input)?;
    let response = ConformanceResponse {
        schema_version: "aipc.conformance.response.v2".into(), case_id: invocation.case_id, status: "completed".into(), output,
        limitations: vec!["E14 local reference implementation; external integrations and production-scale claims are excluded.".into()],
    };
    println!(
        "{}",
        serde_json::to_string(&response).map_err(|error| error.to_string())?
    );
    Ok(())
}
