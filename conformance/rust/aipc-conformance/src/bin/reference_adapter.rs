use std::{
    env,
    io::{self, Read, Write},
    process::{Command, Stdio},
};

use aipc_conformance::{ConformanceInvocation, ConformanceResponse};
use serde_json::json;

fn main() {
    if let Err(error) = run() {
        println!(
            "{}",
            serde_json::to_string(&json!({"error":error})).unwrap()
        );
        std::process::exit(2)
    }
}
fn run() -> Result<(), String> {
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .map_err(|error| error.to_string())?;
    let invocation: ConformanceInvocation =
        serde_json::from_str(&input).map_err(|error| error.to_string())?;
    let node = env::var("AIPC_NODE_BIN").map_err(|_| "AIPC_NODE_BIN is required".to_owned())?;
    let (command, payload) = match invocation.operation.as_str() {
        "compile_json" => ("compile-json", Some(invocation.input)),
        "measure_catalog" => ("measure-catalog-json", None),
        "health" => ("health-json", None),
        _ => return Err("unsupported reference adapter operation".into()),
    };
    let mut child = Command::new(node)
        .arg(command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| error.to_string())?;
    if let Some(payload) = payload {
        child
            .stdin
            .as_mut()
            .ok_or("node stdin unavailable")?
            .write_all(&serde_json::to_vec(&payload).map_err(|error| error.to_string())?)
            .map_err(|error| error.to_string())?;
    }
    drop(child.stdin.take());
    let output = child
        .wait_with_output()
        .map_err(|error| error.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "public AIPC Node command failed with {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).map_err(|error| error.to_string())?;
    let response = ConformanceResponse {
        schema_version: "aipc.conformance.response.v2".into(),
        case_id: invocation.case_id,
        status: "completed".into(),
        output: value,
        limitations: vec![
            "reference adapter invokes only documented AIPC Node CLI commands".into(),
        ],
    };
    println!(
        "{}",
        serde_json::to_string(&response).map_err(|error| error.to_string())?
    );
    Ok(())
}
