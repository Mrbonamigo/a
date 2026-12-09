use std::{env, fs, path::Path};

use aipl_ir::{DispositionStatus, GovernanceIr, MigrationAmbiguity, NodeDisposition};
use aipl_migrator::{MigrationOutcome, QuarantineEntry, migrate_source};
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FileReport {
    source_path: String,
    status: &'static str,
    source_nodes: usize,
    disposed_nodes: usize,
    typed_destinations: usize,
    compatibility_destinations: usize,
    quarantined_nodes: usize,
    semantic_hash: Option<String>,
    ir_artifact: Option<String>,
    canonical_artifact: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CorpusReport {
    schema_version: &'static str,
    status: &'static str,
    source_files: usize,
    source_nodes: usize,
    disposed_nodes: usize,
    undisposed_nodes: usize,
    typed_destinations: usize,
    compatibility_destinations: usize,
    quarantined_nodes: usize,
    files: Vec<FileReport>,
    gate_satisfied: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct QuarantineReport {
    schema_version: &'static str,
    entries: Vec<QuarantineEntry>,
    every_entry_preserves_source: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HashResult {
    source_path: String,
    semantic_hash: String,
    stable_after_compatibility_mutation: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HashReport {
    schema_version: &'static str,
    algorithm: &'static str,
    files: Vec<HashResult>,
    failures: usize,
    gate_satisfied: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DispositionMatrix {
    schema_version: &'static str,
    source_nodes: usize,
    rows: Vec<NodeDisposition>,
    quarantined_file_rows: Vec<QuarantineEntry>,
    row_count: usize,
    gate_satisfied: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AmbiguityRecord {
    source_path: String,
    ambiguity: MigrationAmbiguity,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AmbiguityReport {
    schema_version: &'static str,
    entries: Vec<AmbiguityRecord>,
    every_entry_preserves_source: bool,
}

fn main() {
    let arguments: Vec<String> = env::args().skip(1).collect();
    if arguments.len() < 3 {
        eprintln!("aipl-migrate-corpus <ir-output-directory> <evidence-directory> <source>...");
        std::process::exit(64);
    }
    let output_directory = Path::new(&arguments[0]);
    let evidence_directory = Path::new(&arguments[1]);
    fs::create_dir_all(output_directory).expect("IR output directory");
    fs::create_dir_all(evidence_directory).expect("evidence directory");

    let mut file_reports = Vec::new();
    let mut quarantine = Vec::new();
    let mut hashes = Vec::new();
    let mut disposition_rows = Vec::new();
    let mut ambiguity_rows = Vec::new();
    let mut total_source_nodes = 0;
    let mut total_disposed_nodes = 0;
    let mut total_typed = 0;
    let mut total_compatibility = 0;
    let mut total_quarantined = 0;

    for source_path in &arguments[2..] {
        let source = fs::read_to_string(source_path).expect("v1 source must be readable UTF-8");
        let outcome = migrate_source(source_path, &source);
        let (typed, compatibility) = disposition_counts(&outcome);
        let quarantined = outcome.quarantine.len();
        let artifact_stem = source_path.replace(['\\', '/', ':'], "__");
        let mut semantic_hash = None;
        let mut ir_artifact = None;
        let mut canonical_artifact = None;
        if let Some(ir) = &outcome.ir {
            if let Some(namespace) = &ir.compatibility {
                disposition_rows.extend(namespace.dispositions.clone());
                ambiguity_rows.extend(namespace.ambiguities.iter().cloned().map(|ambiguity| {
                    AmbiguityRecord {
                        source_path: source_path.replace('\\', "/"),
                        ambiguity,
                    }
                }));
            }
            let ir_path = output_directory.join(format!("{artifact_stem}.ir.json"));
            let canonical_path = output_directory.join(format!("{artifact_stem}.canonical.json"));
            fs::write(&ir_path, serde_json::to_string_pretty(ir).unwrap() + "\n")
                .expect("write IR");
            fs::write(&canonical_path, ir.canonical_pretty_json()).expect("write canonical IR");
            let hash = ir.semantic_hash();
            let mut compatibility_mutation = ir.clone();
            if let Some(namespace) = &mut compatibility_mutation.compatibility {
                namespace
                    .preserved_source
                    .push_str("\n# compatibility-only mutation");
                namespace.source_sha256 = "compatibility-only-mutation".into();
            }
            let stable = hash == compatibility_mutation.semantic_hash();
            hashes.push(HashResult {
                source_path: source_path.replace('\\', "/"),
                semantic_hash: hash.clone(),
                stable_after_compatibility_mutation: stable,
            });
            semantic_hash = Some(hash);
            ir_artifact = Some(ir_path.to_string_lossy().replace('\\', "/"));
            canonical_artifact = Some(canonical_path.to_string_lossy().replace('\\', "/"));
        }
        total_source_nodes += outcome.source_nodes;
        total_disposed_nodes += outcome.disposed_nodes;
        total_typed += typed;
        total_compatibility += compatibility;
        total_quarantined += quarantined;
        quarantine.extend(outcome.quarantine.clone());
        file_reports.push(FileReport {
            source_path: source_path.replace('\\', "/"),
            status: if outcome.ir.is_some() && quarantined == 0 {
                "migrated"
            } else if outcome.ir.is_some() {
                "migrated-with-quarantine"
            } else {
                "quarantined"
            },
            source_nodes: outcome.source_nodes,
            disposed_nodes: outcome.disposed_nodes,
            typed_destinations: typed,
            compatibility_destinations: compatibility,
            quarantined_nodes: quarantined,
            semantic_hash,
            ir_artifact,
            canonical_artifact,
        });
    }
    let undisposed = total_source_nodes.saturating_sub(total_disposed_nodes);
    let gate = undisposed == 0
        && file_reports
            .iter()
            .all(|file| file.source_nodes == file.disposed_nodes);
    let report = CorpusReport {
        schema_version: "aipc.e05.migration-corpus.v1",
        status: if gate { "passed" } else { "failed" },
        source_files: file_reports.len(),
        source_nodes: total_source_nodes,
        disposed_nodes: total_disposed_nodes,
        undisposed_nodes: undisposed,
        typed_destinations: total_typed,
        compatibility_destinations: total_compatibility,
        quarantined_nodes: total_quarantined,
        files: file_reports,
        gate_satisfied: gate,
    };
    let quarantine_report = QuarantineReport {
        schema_version: "aipc.e05.migration-quarantine.v1",
        every_entry_preserves_source: quarantine
            .iter()
            .all(|item| !item.preserved_source.is_empty()),
        entries: quarantine,
    };
    let quarantined_file_rows = quarantine_report.entries.clone();
    let matrix_row_count = disposition_rows.len() + quarantined_file_rows.len();
    let disposition_matrix = DispositionMatrix {
        schema_version: "aipc.e05.v1-node-disposition-matrix.v1",
        source_nodes: total_source_nodes,
        rows: disposition_rows,
        quarantined_file_rows,
        row_count: matrix_row_count,
        gate_satisfied: matrix_row_count == total_source_nodes,
    };
    let ambiguity_report = AmbiguityReport {
        schema_version: "aipc.e05.migration-ambiguity.v1",
        every_entry_preserves_source: ambiguity_rows
            .iter()
            .all(|item| !item.ambiguity.preserved_source.is_empty()),
        entries: ambiguity_rows,
    };
    let hash_failures = hashes
        .iter()
        .filter(|item| !item.stable_after_compatibility_mutation)
        .count();
    let hash_report = HashReport {
        schema_version: "aipc.e05.semantic-hash-stability.v1",
        algorithm: "SHA-256 over normalized typed IR without source maps or compatibility namespace",
        failures: hash_failures,
        gate_satisfied: hash_failures == 0,
        files: hashes,
    };
    write_json(
        &evidence_directory.join("migration-corpus-report.json"),
        &report,
    );
    write_json(
        &evidence_directory.join("migration-quarantine-report.json"),
        &quarantine_report,
    );
    write_json(
        &evidence_directory.join("v1-node-disposition-matrix.json"),
        &disposition_matrix,
    );
    write_json(
        &evidence_directory.join("migration-ambiguity-report.json"),
        &ambiguity_report,
    );
    write_json(
        &evidence_directory.join("semantic-hash-stability-report.json"),
        &hash_report,
    );
    if !gate || hash_failures != 0 || !disposition_matrix.gate_satisfied {
        std::process::exit(1);
    }
}

fn disposition_counts(outcome: &MigrationOutcome) -> (usize, usize) {
    let Some(ir) = &outcome.ir else { return (0, 0) };
    let Some(namespace) = &ir.compatibility else {
        return (0, 0);
    };
    namespace
        .dispositions
        .iter()
        .fold((0, 0), |(typed, compatibility), item| match item.status {
            DispositionStatus::TypedDestination => (typed + 1, compatibility),
            DispositionStatus::CompatibilityDestination => (typed, compatibility + 1),
            DispositionStatus::Quarantine => (typed, compatibility),
        })
}

fn write_json(path: &Path, value: &impl Serialize) {
    fs::write(path, serde_json::to_string_pretty(value).unwrap() + "\n")
        .expect("write evidence JSON");
}

#[allow(dead_code)]
fn _assert_ir_type(_: &GovernanceIr) {}
