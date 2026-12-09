use aipc_localization::message;
use aipl_analyzer::{
    ANALYSIS_PROTOCOL_VERSION, AuthorityLayer, LayeredRule, Obligation, ObligationKind, Predicate,
    RuleScope, SemanticProgram, semantic_diff, witnesses,
};
use aipl_ir::{Declaration, GovernanceIr};
use aipl_migrator::{MigrationOutcome, migrate_source};
use aipl_syntax::parse;
use aipl_types::Requirement;
use serde::Serialize;
use serde_json::json;

pub const COMMANDS: [&str; 12] = [
    "fmt",
    "lint",
    "check",
    "expand",
    "normalize",
    "explain",
    "witness",
    "graph",
    "diff",
    "migrate",
    "verify",
    "conformance",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    fn success(stdout: String) -> Self {
        Self {
            exit_code: 0,
            stdout,
            stderr: String::new(),
        }
    }

    fn failure(stderr: String) -> Self {
        Self {
            exit_code: 1,
            stdout: String::new(),
            stderr,
        }
    }
}

pub fn localized_help(locale: &str) -> String {
    let mut lines = vec![message(locale, "cli", "aipc-cli.usage", &[])];
    for command in COMMANDS {
        lines.push(format!(
            "  {command:<12} {}",
            message(locale, "cli", &format!("command.{command}"), &[])
        ));
    }
    lines.join("\n") + "\n"
}

pub fn execute(command: &str, locale: &str, inputs: &[(&str, &str)]) -> CommandOutput {
    if command == "help" {
        return CommandOutput::success(localized_help(locale));
    }
    if !COMMANDS.contains(&command) {
        return CommandOutput::failure(localized_help(locale));
    }
    if inputs.is_empty() {
        return CommandOutput::failure(message(locale, "cli", "error.missing-file", &[]));
    }
    if command == "diff" && inputs.len() < 2 {
        return CommandOutput::failure(message(locale, "cli", "error.missing-file", &[]));
    }
    let (source_id, source) = inputs[0];
    let syntax = parse(source, locale);
    let migration = migrate_source(source_id, source);
    match command {
        "fmt" => CommandOutput::success(format_source(source)),
        "lint" => CommandOutput::success(pretty(&json!({
            "schemaVersion": "aipc.cli.lint.v1",
            "syntaxDiagnostics": syntax.diagnostics,
            "migrationQuarantine": migration.quarantine,
            "ok": syntax.is_well_formed() && migration.ir.is_some()
        }))),
        "check" => check_output(&syntax, &migration),
        "expand" | "migrate" => match migration.ir {
            Some(ir) => CommandOutput::success(pretty(&ir)),
            None => CommandOutput::failure(pretty(&migration.quarantine)),
        },
        "normalize" => match migration.ir {
            Some(ir) => CommandOutput::success(ir.canonical_pretty_json()),
            None => CommandOutput::failure(pretty(&migration.quarantine)),
        },
        "explain" => explain(migration),
        "witness" => semantic_output(migration, |program| pretty(&witnesses(&program))),
        "graph" => graph(migration),
        "diff" => diff(inputs[0], inputs[1]),
        "verify" => verify(syntax.is_well_formed(), migration),
        "conformance" => conformance(source, syntax.print_lossless() == source, migration),
        _ => unreachable!(),
    }
}

fn check_output(syntax: &aipl_syntax::SyntaxTree, migration: &MigrationOutcome) -> CommandOutput {
    let ok = syntax.is_well_formed() && migration.ir.is_some() && migration.all_nodes_disposed;
    let value = pretty(&json!({
        "schemaVersion": "aipc.cli.check.v1",
        "ok": ok,
        "syntaxDiagnosticCount": syntax.diagnostics.len(),
        "allNodesDisposed": migration.all_nodes_disposed,
        "quarantineCount": migration.quarantine.len()
    }));
    if ok {
        CommandOutput::success(value)
    } else {
        CommandOutput::failure(value)
    }
}

fn explain(migration: MigrationOutcome) -> CommandOutput {
    let Some(ir) = migration.ir else {
        return CommandOutput::failure(pretty(&migration.quarantine));
    };
    let policies: Vec<_> = ir
        .declarations
        .iter()
        .filter_map(|declaration| match declaration {
            Declaration::Policy(policy) => Some(json!({
                "id": policy.id,
                "defaultEffect": policy.default_effect,
                "authority": policy.authority,
                "rules": policy.rules.iter().map(|rule| json!({
                    "id": rule.id,
                    "effect": rule.effect,
                    "actions": rule.target.actions,
                    "resources": rule.target.resources,
                    "requirements": rule.requirements
                })).collect::<Vec<_>>()
            })),
            _ => None,
        })
        .collect();
    CommandOutput::success(pretty(&json!({
        "schemaVersion": "aipc.cli.explain.v1",
        "module": ir.module,
        "semanticHash": ir.semantic_hash(),
        "policies": policies
    })))
}

fn graph(migration: MigrationOutcome) -> CommandOutput {
    let Some(ir) = migration.ir else {
        return CommandOutput::failure(pretty(&migration.quarantine));
    };
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    for declaration in &ir.declarations {
        if let Declaration::Policy(policy) = declaration {
            nodes.push(json!({"id": policy.id, "kind": "policy"}));
            for rule in &policy.rules {
                nodes.push(json!({"id": rule.id, "kind": "rule"}));
                edges.push(json!({"from": policy.id, "to": rule.id, "kind": "contains"}));
                for action in &rule.target.actions {
                    let id = format!("action:{action}");
                    nodes.push(json!({"id": id, "kind": "action"}));
                    edges.push(json!({"from": rule.id, "to": id, "kind": "targets"}));
                }
                for resource in &rule.target.resources {
                    let id = format!("resource:{resource}");
                    nodes.push(json!({"id": id, "kind": "resource"}));
                    edges.push(json!({"from": rule.id, "to": id, "kind": "targets"}));
                }
            }
        }
    }
    CommandOutput::success(pretty(
        &json!({"schemaVersion": "aipc.cli.graph.v1", "nodes": nodes, "edges": edges}),
    ))
}

fn diff(left: (&str, &str), right: (&str, &str)) -> CommandOutput {
    let first = migrate_source(left.0, left.1).ir;
    let second = migrate_source(right.0, right.1).ir;
    match (first, second) {
        (Some(first), Some(second)) => {
            let changes = semantic_diff(&program_from_ir(&first), &program_from_ir(&second));
            CommandOutput::success(pretty(
                &json!({"schemaVersion": "aipc.semantic-diff.v2", "changes": changes}),
            ))
        }
        _ => CommandOutput::failure("migration failed".into()),
    }
}

fn verify(syntax_ok: bool, migration: MigrationOutcome) -> CommandOutput {
    let Some(ir) = migration.ir else {
        return CommandOutput::failure(pretty(&migration.quarantine));
    };
    let compatibility = ir.compatibility.as_ref();
    let ok = syntax_ok && migration.all_nodes_disposed && compatibility.is_some();
    let value = pretty(&json!({
        "schemaVersion": "aipc.cli.verify.v1",
        "ok": ok,
        "semanticHash": ir.semantic_hash(),
        "sourceNodes": migration.source_nodes,
        "disposedNodes": migration.disposed_nodes,
        "preservedSource": compatibility.is_some_and(|item| !item.preserved_source.is_empty()),
        "ambiguityCount": compatibility.map_or(0, |item| item.ambiguities.len())
    }));
    if ok {
        CommandOutput::success(value)
    } else {
        CommandOutput::failure(value)
    }
}

fn conformance(source: &str, round_trip: bool, migration: MigrationOutcome) -> CommandOutput {
    let semantic = migration.ir.as_ref().map(program_from_ir);
    let witness_count = semantic
        .as_ref()
        .map_or(0, |program| witnesses(program).len());
    let ok = round_trip
        && migration.all_nodes_disposed
        && migration.ir.is_some()
        && migration.quarantine.is_empty();
    let value = pretty(&json!({
        "schemaVersion": "aipc.cli.conformance.v1",
        "ok": ok,
        "sourceBytes": source.len(),
        "losslessRoundTrip": round_trip,
        "allNodesDisposed": migration.all_nodes_disposed,
        "witnessCount": witness_count
    }));
    if ok {
        CommandOutput::success(value)
    } else {
        CommandOutput::failure(value)
    }
}

fn semantic_output(
    migration: MigrationOutcome,
    render: impl FnOnce(SemanticProgram) -> String,
) -> CommandOutput {
    match migration.ir {
        Some(ir) => CommandOutput::success(render(program_from_ir(&ir))),
        None => CommandOutput::failure(pretty(&migration.quarantine)),
    }
}

pub fn program_from_ir(ir: &GovernanceIr) -> SemanticProgram {
    let mut rules = Vec::new();
    for declaration in &ir.declarations {
        let Declaration::Policy(policy) = declaration else {
            continue;
        };
        for rule in &policy.rules {
            rules.push(LayeredRule {
                id: rule.id.clone(),
                layer: AuthorityLayer::Policy,
                authority_id: policy.authority.as_ref().map_or_else(
                    || "compatibility.aipl.v1".into(),
                    |value| value.principal_id.clone(),
                ),
                delegation_id: None,
                effect: rule.effect,
                scope: RuleScope {
                    actions: rule.target.actions.clone(),
                    resources: rule.target.resources.clone(),
                },
                predicates: vec![Predicate::Always],
                obligations: rule
                    .requirements
                    .iter()
                    .map(requirement_obligation)
                    .collect(),
                valid_from: None,
                valid_until: None,
                critical: true,
            });
        }
    }
    SemanticProgram {
        schema_version: ANALYSIS_PROTOCOL_VERSION.into(),
        rules,
        delegations: vec![],
        compensation_routes: vec![],
        redress_routes: vec![],
    }
}

fn requirement_obligation(requirement: &Requirement) -> Obligation {
    match requirement {
        Requirement::Approval { mode, .. } => Obligation {
            id: format!("approval:{mode}"),
            kind: ObligationKind::Approval,
        },
        Requirement::Audit { level } => Obligation {
            id: format!("audit:{level}"),
            kind: ObligationKind::Audit,
        },
        Requirement::MaximumRisk { level } => Obligation {
            id: format!("max_risk:{level}"),
            kind: ObligationKind::Evidence,
        },
        Requirement::Evidence { requirement } => Obligation {
            id: format!("evidence:{:?}", requirement.kind),
            kind: ObligationKind::Evidence,
        },
    }
}

fn format_source(source: &str) -> String {
    let newline = if source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let had_final_newline = source.ends_with('\n');
    let normalized = source
        .lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join(newline);
    if had_final_newline {
        normalized + newline
    } else {
        normalized
    }
}

fn pretty(value: &impl Serialize) -> String {
    serde_json::to_string_pretty(value).unwrap() + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &str = include_str!("../../../../examples/v2/e07/standalone-policy.aipl");

    #[test]
    fn all_language_commands_execute_without_workbench() {
        for command in COMMANDS {
            let inputs = if command == "diff" {
                vec![("left.aipl", SOURCE), ("right.aipl", SOURCE)]
            } else {
                vec![("standalone.aipl", SOURCE)]
            };
            let output = execute(command, "en-US", &inputs);
            assert_eq!(output.exit_code, 0, "{command}: {}", output.stderr);
            assert!(!output.stdout.is_empty(), "{command}");
        }
    }

    #[test]
    fn help_is_bilingual_and_keeps_command_names() {
        let pt = localized_help("pt-BR");
        let en = localized_help("en-US");
        assert!(pt.contains("Formatar source AIPL"));
        assert!(en.contains("Format AIPL source"));
        for command in COMMANDS {
            assert!(pt.contains(command));
            assert!(en.contains(command));
        }
    }

    #[test]
    fn malformed_source_fails_check_with_localized_diagnostic() {
        let pt = execute("check", "pt-BR", &[("broken.aipl", "policy broken {")]);
        assert_ne!(pt.exit_code, 0);
        assert!(pt.stderr.contains("syntaxDiagnosticCount"));
    }
}
