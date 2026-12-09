use std::io::{self, Read};

use aipc_measurement::{MeasurementEngine, MeasurementRequest, core_measure_catalog};
use serde_json::json;

fn main() {
    let command = std::env::args().nth(1).unwrap_or_else(|| "help".into());
    let result = match command.as_str() {
        "catalog-json" => print_value(&core_measure_catalog()),
        "evaluate-json" => evaluate_stdin(),
        _ => Err("usage: aipc-measurement catalog-json | evaluate-json".into()),
    };
    if let Err(error) = result {
        println!(
            "{}",
            serde_json::to_string(&json!({"ok":false,"error":error}))
                .expect("failure response is serializable")
        );
        std::process::exit(2);
    }
}

fn evaluate_stdin() -> Result<(), String> {
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .map_err(|error| error.to_string())?;
    let request: MeasurementRequest = serde_json::from_str(input.trim_start_matches('\u{feff}'))
        .map_err(|error| error.to_string())?;
    let report = MeasurementEngine
        .evaluate(&request)
        .map_err(|error| error.to_string())?;
    print_value(&report)
}

fn print_value(value: &impl serde::Serialize) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string(value).map_err(|error| error.to_string())?
    );
    Ok(())
}
