use std::io::{self, Read};

fn main() {
    let command = std::env::args().nth(1).unwrap_or_else(|| "help".into());
    if command != "compile-json" {
        eprintln!("usage: aipc-authoring compile-json < project.json");
        std::process::exit(64);
    }
    let mut source = String::new();
    if let Err(error) = io::stdin().read_to_string(&mut source) {
        eprintln!("AIPC-AUTHOR-E1610: {error}");
        std::process::exit(65);
    }
    let project: aipc_authoring::AuthoringProject = match serde_json::from_str(&source) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("AIPC-AUTHOR-E1611: {error}");
            std::process::exit(65);
        }
    };
    match aipc_authoring::compile(&project) {
        Ok(bundle) => println!("{}", serde_json::to_string_pretty(&bundle).unwrap()),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}
