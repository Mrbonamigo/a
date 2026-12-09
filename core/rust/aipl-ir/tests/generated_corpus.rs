use std::{fs, path::Path};

use aipl_ir::GovernanceIr;
use serde::Deserialize;

#[derive(Deserialize)]
struct SchemaCatalogProbe {
    #[serde(rename = "x-aipc-declaration-types")]
    declaration_types: Vec<String>,
    #[serde(rename = "$defs")]
    definitions: std::collections::BTreeMap<String, serde_json::Value>,
}

#[test]
fn generated_migration_ir_deserializes_through_typed_contract() {
    let directory =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../examples/v2/e05/migrated-ir");
    let mut count = 0;
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if !path.to_string_lossy().ends_with(".ir.json") {
            continue;
        }
        let source = fs::read_to_string(&path).unwrap();
        let ir: GovernanceIr = serde_json::from_str(&source)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert_eq!(ir.schema_version, aipl_ir::GOVERNANCE_IR_VERSION);
        count += 1;
    }
    assert_eq!(count, 25);
}

#[test]
fn schema_catalog_names_all_closed_declaration_types() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../protocols/ir/v2/governance-ir.schema.json");
    let schema: SchemaCatalogProbe =
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(schema.declaration_types.len(), 9);
    for name in [
        "constitution",
        "charter",
        "policy",
        "exception",
        "claim",
        "assurance",
        "scenario",
        "decision",
        "attestation",
    ] {
        assert!(schema.declaration_types.iter().any(|value| value == name));
        assert!(schema.definitions.contains_key(name));
    }
}

#[test]
fn canonical_catalog_serializes_all_nine_declarations() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../examples/v2/e05/canonical-governance-catalog.json");
    let ir: GovernanceIr = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(ir.declarations.len(), 9);
    assert_eq!(ir.semantic_hash().len(), "sha256:".len() + 64);
}
