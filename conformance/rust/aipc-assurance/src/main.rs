use std::{env, fs};

use aipc_assurance::{
    PluginDescriptor, ScaleDataset, TargetPolicy, TrustRegistry, benchmark, environment_hardware,
    execute_verified_plugin, issue_plugin_descriptor, target_differential, verify_plugin_package,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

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
        Some("benchmark") => {
            let dataset: ScaleDataset=read_json(required(&arguments,1,"dataset")?)?;
            let report=benchmark(&dataset,environment_hardware());
            write_json(required(&arguments,2,"output")?,&report)?;
            println!("{}",serde_json::to_string(&json!({"ok":true,"datasetId":report.dataset_id,"runs":report.runs.len()})).unwrap());
        }
        Some("target-report") => {
            let input: Value=read_json(required(&arguments,1,"input")?)?;
            let policy: TargetPolicy=serde_json::from_value(input.get("policy").cloned().ok_or("policy is required")?).map_err(|error|error.to_string())?;
            let targets: Vec<String>=serde_json::from_value(input.get("targets").cloned().ok_or("targets are required")?).map_err(|error|error.to_string())?;
            let report=target_differential(&policy,&targets);
            write_json(required(&arguments,2,"output")?,&report)?;
            println!("{}",serde_json::to_string(&json!({"ok":!report.silent_semantic_loss,"compiled":report.compilations.iter().filter(|item|item.status=="compiled").count(),"explicitFailures":report.compilations.iter().filter(|item|item.status=="failed").count()})).unwrap());
            if report.silent_semantic_loss { std::process::exit(1); }
        }
        Some("plugin-issue") => {
            let descriptor: PluginDescriptor=read_json(required(&arguments,1,"descriptor")?)?;
            let artifact=fs::read(required(&arguments,2,"artifact")?).map_err(|error|error.to_string())?;
            let sbom=fs::read(required(&arguments,3,"sbom")?).map_err(|error|error.to_string())?;
            let key=plugin_key()?;
            let issued=issue_plugin_descriptor(descriptor,&artifact,&sbom,&key)?;
            write_json(required(&arguments,4,"output")?,&issued)?;
            println!("{}",serde_json::to_string(&json!({"ok":true,"pluginId":issued.plugin_id})).unwrap());
        }
        Some("plugin-verify") => {
            let registry: TrustRegistry=read_json(required(&arguments,1,"registry")?)?;
            let descriptor: PluginDescriptor=read_json(required(&arguments,2,"descriptor")?)?;
            let artifact=fs::read(required(&arguments,3,"artifact")?).map_err(|error|error.to_string())?;
            let sbom=fs::read(required(&arguments,4,"sbom")?).map_err(|error|error.to_string())?;
            let result=verify_plugin_package(&registry,&descriptor,&artifact,&sbom,&plugin_key()?)?;
            write_json(required(&arguments,5,"output")?,&result)?;
            println!("{}",serde_json::to_string(&json!({"ok":result.accepted,"reasonCode":result.reason_code})).unwrap());
            if !result.accepted { std::process::exit(1); }
        }
        Some("plugin-run") => {
            let registry: TrustRegistry=read_json(required(&arguments,1,"registry")?)?;
            let descriptor: PluginDescriptor=read_json(required(&arguments,2,"descriptor")?)?;
            let artifact=fs::read(required(&arguments,3,"artifact")?).map_err(|error|error.to_string())?;
            let sbom=fs::read(required(&arguments,4,"sbom")?).map_err(|error|error.to_string())?;
            let input: Value=read_json(required(&arguments,5,"input")?)?;
            let verification=verify_plugin_package(&registry,&descriptor,&artifact,&sbom,&plugin_key()?)?;
            if !verification.accepted { return Err(format!("plugin rejected: {}",verification.reason_code)); }
            let output=execute_verified_plugin(&artifact,&input)?;
            write_json(required(&arguments,6,"output")?,&json!({"schemaVersion":"aipc.plugin-execution.v2","verification":verification,"result":output}))?;
            println!("{}",serde_json::to_string(&json!({"ok":true,"pluginId":descriptor.plugin_id})).unwrap());
        }
        _ => return Err("usage: aipc-assurance benchmark <dataset> <output> | target-report <input> <output> | plugin-issue <descriptor> <artifact> <sbom> <output> | plugin-verify <registry> <descriptor> <artifact> <sbom> <output> | plugin-run <registry> <descriptor> <artifact> <sbom> <input> <output>".into()),
    }
    Ok(())
}

fn plugin_key() -> Result<Vec<u8>, String> {
    env::var("AIPC_PLUGIN_TRUST_KEY")
        .map(String::into_bytes)
        .map_err(|_| "AIPC_PLUGIN_TRUST_KEY is required".into())
}
fn required<'a>(arguments: &'a [String], index: usize, name: &str) -> Result<&'a str, String> {
    arguments
        .get(index)
        .map(String::as_str)
        .ok_or_else(|| format!("{name} is required"))
}
fn read_json<T: DeserializeOwned>(path: &str) -> Result<T, String> {
    serde_json::from_slice(&fs::read(path).map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())
}
fn write_json<T: serde::Serialize>(path: &str, value: &T) -> Result<(), String> {
    fs::write(
        path,
        serde_json::to_vec_pretty(value).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())
}
