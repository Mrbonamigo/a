use std::{env, fs, path::Path};

use aipl_syntax::{SyntaxDiagnostic, parse};
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FixtureResult {
    path: String,
    bytes: usize,
    tokens: usize,
    cst_nodes: usize,
    diagnostics: usize,
    byte_exact_round_trip: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Report {
    schema_version: &'static str,
    status: &'static str,
    fixtures: Vec<FixtureResult>,
    malformed_diagnostics_pt_br: Vec<SyntaxDiagnostic>,
    malformed_diagnostics_en_us: Vec<SyntaxDiagnostic>,
    locale_invariant_codes_and_ranges: bool,
    localized_messages_differ: bool,
    gate_satisfied: bool,
}

fn main() {
    let arguments: Vec<String> = env::args().skip(1).collect();
    if arguments.len() < 2 {
        eprintln!("aipl-syntax-conformance <output.json> <fixture>...");
        std::process::exit(64);
    }
    let output = &arguments[0];
    let mut fixtures = Vec::new();
    for path in &arguments[1..] {
        let source = fs::read_to_string(path).expect("fixture must be readable UTF-8");
        let tree = parse(&source, "en-US");
        fixtures.push(FixtureResult {
            path: path.replace('\\', "/"),
            bytes: source.len(),
            tokens: tree.tokens.len(),
            cst_nodes: tree.nodes.len(),
            diagnostics: tree.diagnostics.len(),
            byte_exact_round_trip: tree.print_lossless().as_bytes() == source.as_bytes(),
        });
    }
    let malformed = "policy broken { effect = \"permit\n]";
    let pt = parse(malformed, "pt-BR");
    let en = parse(malformed, "en-US");
    let invariant = pt
        .diagnostics
        .iter()
        .map(|item| (&item.code, item.range))
        .eq(en.diagnostics.iter().map(|item| (&item.code, item.range)));
    let localized = pt
        .diagnostics
        .iter()
        .zip(&en.diagnostics)
        .all(|(left, right)| left.message != right.message);
    let gate = fixtures
        .iter()
        .all(|item| item.byte_exact_round_trip && item.diagnostics == 0)
        && invariant
        && localized
        && !pt.diagnostics.is_empty();
    let report = Report {
        schema_version: "aipc.e04.syntax-conformance.v1",
        status: if gate { "passed" } else { "failed" },
        fixtures,
        malformed_diagnostics_pt_br: pt.diagnostics,
        malformed_diagnostics_en_us: en.diagnostics,
        locale_invariant_codes_and_ranges: invariant,
        localized_messages_differ: localized,
        gate_satisfied: gate,
    };
    if let Some(parent) = Path::new(output).parent() {
        fs::create_dir_all(parent).expect("evidence directory");
    }
    fs::write(
        output,
        serde_json::to_string_pretty(&report).unwrap() + "\n",
    )
    .expect("write evidence");
    if !gate {
        std::process::exit(1);
    }
}
