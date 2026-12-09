use std::{env, fs, path::Path};

use aipc_conformance::{
    BlackBoxRunner, ImplementationDescriptor, ProfileDefinition, SignedProfileResult, load_cases,
    sha256_digest,
};
use serde_json::json;

fn main() {
    if let Err(error) = run() {
        println!(
            "{}",
            serde_json::to_string(&json!({"ok":false,"error":error})).unwrap()
        );
        std::process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let arguments: Vec<String> = env::args().skip(1).collect();
    match arguments.first().map(String::as_str) {
        Some("run") => {
            let descriptor: ImplementationDescriptor = read_json(required(&arguments,1,"implementation descriptor")?)?;
            let profile: ProfileDefinition = read_json(required(&arguments,2,"profile")?)?;
            let cases = load_cases(Path::new(required(&arguments,3,"case directory")?)).map_err(|error|error.to_string())?;
            let output = required(&arguments,4,"output")?;
            let runner = runner()?;
            let signed = runner.run(&descriptor,&profile,&cases).map_err(|error|error.to_string())?;
            runner.verify(&signed).map_err(|error|error.to_string())?;
            fs::write(output,serde_json::to_vec_pretty(&signed).map_err(|error|error.to_string())?).map_err(|error|error.to_string())?;
            println!("{}",serde_json::to_string(&json!({"ok":signed.payload.status=="passed","resultId":signed.payload.result_id,"status":signed.payload.status,"output":output})).unwrap());
            if signed.payload.status != "passed" { std::process::exit(1); }
        }
        Some("verify") => {
            let signed: SignedProfileResult = read_json(required(&arguments,1,"signed result")?)?;
            runner()?.verify(&signed).map_err(|error|error.to_string())?;
            println!("{}",serde_json::to_string(&json!({"ok":true,"resultId":signed.payload.result_id})).unwrap());
        }
        Some("hash") => {
            let path=required(&arguments,1,"file")?;
            println!("{}",serde_json::to_string(&json!({"sha256":sha256_digest(&fs::read(path).map_err(|error|error.to_string())?)})).unwrap());
        }
        _ => return Err("usage: aipc-conformance run <implementation.json> <profile.json> <cases-dir> <output.json> | verify <result.json> | hash <file>".into()),
    }
    Ok(())
}

fn runner() -> Result<BlackBoxRunner, String> {
    let key = env::var("AIPC_CONFORMANCE_SIGNING_KEY")
        .map_err(|_| "AIPC_CONFORMANCE_SIGNING_KEY is required".to_owned())?;
    BlackBoxRunner::new(key.into_bytes(), "local-reference-conformance-key")
        .map_err(|error| error.to_string())
}
fn required<'a>(arguments: &'a [String], index: usize, name: &str) -> Result<&'a str, String> {
    arguments
        .get(index)
        .map(String::as_str)
        .ok_or_else(|| format!("{name} is required"))
}
fn read_json<T: serde::de::DeserializeOwned>(path: &str) -> Result<T, String> {
    serde_json::from_slice(&fs::read(path).map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())
}
