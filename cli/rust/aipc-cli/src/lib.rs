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

pub const COMMANDS: [&str; 14] = [
    "test",
    "decide",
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
    if aipl_compiler::v3::is_aipl3(source) {
        return aipl3_command(command, locale, inputs);
    }
    if matches!(command, "test" | "decide") {
        return CommandOutput::failure(format!(
            "{source_id}: `{command}` needs an AIPL 3 source (first statement `aipl 3;`)"
        ));
    }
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
        // `test` and `decide` are AIPL 3 commands, covered by tests/aipl3_examples.rs.
        for command in COMMANDS
            .into_iter()
            .filter(|c| !matches!(*c, "test" | "decide"))
        {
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

/// Request accepted by `aipc decide <file.aipl> <request.json>`.
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct CliDecisionRequest {
    policy: Option<String>,
    charter: Option<String>,
    #[serde(default)]
    principal: Option<String>,
    action: String,
    #[serde(default = "default_resource")]
    resource: String,
    #[serde(default)]
    context: serde_json::Value,
    #[serde(default)]
    payload: serde_json::Value,
    #[serde(default)]
    resource_attributes: serde_json::Value,
}

fn default_resource() -> String {
    "*".into()
}

fn aipl3_command(command: &str, locale: &str, inputs: &[(&str, &str)]) -> CommandOutput {
    use aipl_compiler::v3::{ScenarioCase, compile_module};
    let (source_id, source) = inputs[0];
    let module = match compile_module(source_id, source) {
        Ok(module) => module,
        Err(errors) => {
            let lines: Vec<String> = errors
                .iter()
                .map(|error| format!("{source_id}:{error}"))
                .collect();
            return CommandOutput::failure(lines.join("\n"));
        }
    };
    match command {
        "check" | "lint" | "verify" => CommandOutput::success(pretty(&json!({
            "schemaVersion": "aipc.cli.check.v3",
            "ok": true,
            "language": "aipl 3",
            "module": module.ir.module,
            "semanticHash": module.ir.semantic_hash(),
            "declarations": module.ir.declarations.len(),
            "scenarios": module.scenarios.len(),
        }))),
        "expand" | "migrate" => CommandOutput::success(pretty(&module.ir)),
        "normalize" => CommandOutput::success(module.ir.canonical_pretty_json()),
        "explain" => explain(MigrationOutcome {
            source_path: source_id.to_owned(),
            ir: Some(module.ir),
            quarantine: Vec::new(),
            source_nodes: 0,
            disposed_nodes: 0,
            all_nodes_disposed: true,
        }),
        "test" => match aipc_decision::scenario::run_scenarios(&module) {
            Err(error) => CommandOutput::failure(error),
            Ok(results) => {
                let failed = results.iter().filter(|result| !result.passed).count();
                let mut lines = Vec::new();
                for result in &results {
                    let mark = if result.passed { "ok  " } else { "FAIL" };
                    let detail = result.detail.clone().unwrap_or_default();
                    lines.push(
                        format!("{mark} {} (line {}) {detail}", result.id, result.line)
                            .trim_end()
                            .to_owned(),
                    );
                }
                lines.push(format!(
                    "{} scenarios, {} passed, {failed} failed",
                    results.len(),
                    results.len() - failed
                ));
                let text = lines.join("\n") + "\n";
                if failed == 0 && !results.is_empty() {
                    CommandOutput::success(text)
                } else if results.is_empty() {
                    CommandOutput::failure(format!("{source_id}: no scenarios declared\n"))
                } else {
                    CommandOutput {
                        exit_code: 1,
                        stdout: text,
                        stderr: String::new(),
                    }
                }
            }
        },
        "decide" => {
            let Some((_, raw)) = inputs.get(1) else {
                return CommandOutput::failure(message(locale, "cli", "error.missing-file", &[]));
            };
            let request: CliDecisionRequest = match serde_json::from_str(raw) {
                Ok(request) => request,
                Err(error) => {
                    return CommandOutput::failure(format!("invalid request JSON: {error}"));
                }
            };
            let policy_id = request.policy.clone().or_else(|| {
                let ids: Vec<_> = module
                    .ir
                    .declarations
                    .iter()
                    .filter_map(|d| match d {
                        Declaration::Policy(p) => Some(p.id.clone()),
                        _ => None,
                    })
                    .collect();
                (ids.len() == 1).then(|| ids[0].clone())
            });
            let Some(policy_id) = policy_id else {
                return CommandOutput::failure(
                    "request must name `policy` (the module has several)".into(),
                );
            };
            let mut module = module;
            module.scenarios = vec![ScenarioCase {
                id: "cli".into(),
                policy_id,
                charter_id: request.charter.clone(),
                principal_id: request.principal.clone().unwrap_or_else(|| {
                    request
                        .charter
                        .as_ref()
                        .and_then(|id| module.charters.iter().find(|c| &c.id == id))
                        .map(|c| c.principal_id.clone())
                        .unwrap_or_else(|| "cli:principal".into())
                }),
                action: request.action,
                resource: request.resource,
                context: request.context,
                payload: if request.payload.is_null() {
                    json!({})
                } else {
                    request.payload
                },
                resource_attributes: request.resource_attributes,
                expected_effect: "permit".into(),
                expected_approval_roles: None,
                line: 0,
            }];
            match aipc_decision::scenario::run_scenarios(&module) {
                Ok(mut results) => CommandOutput::success(pretty(&results.remove(0).actual)),
                Err(error) => CommandOutput::failure(error),
            }
        }
        "witness" => match aipc_decision::DecisionPolicy::from_governance_ir(&module.ir) {
            Err(error) => CommandOutput::failure(format!("{source_id}: {error:?}")),
            Ok(policies) => {
                let analyses: Vec<_> = policies
                    .iter()
                    .map(aipc_decision::analysis::analyze)
                    .collect();
                let unwitnessed: usize = analyses.iter().map(|a| a.unwitnessed_rules.len()).sum();
                let text = pretty(&json!({
                    "schemaVersion": "aipc.cli.witness.v3",
                    "ok": unwitnessed == 0,
                    "policies": analyses,
                }));
                if unwitnessed == 0 {
                    CommandOutput::success(text)
                } else {
                    CommandOutput {
                        exit_code: 1,
                        stdout: text,
                        stderr: String::new(),
                    }
                }
            }
        },
        "diff" => {
            let (other_id, other_source) = inputs[1];
            if !aipl_compiler::v3::is_aipl3(other_source) {
                return CommandOutput::failure(format!(
                    "{other_id}: `diff` compares two AIPL 3 sources (first statement `aipl 3;`)"
                ));
            }
            let other = match compile_module(other_id, other_source) {
                Ok(module) => module,
                Err(errors) => {
                    let lines: Vec<String> = errors
                        .iter()
                        .map(|error| format!("{other_id}:{error}"))
                        .collect();
                    return CommandOutput::failure(lines.join("\n"));
                }
            };
            let lower = |id: &str, ir| {
                aipc_decision::DecisionPolicy::from_governance_ir(ir)
                    .map_err(|error| format!("{id}: {error:?}"))
            };
            let (before, after) = match (lower(source_id, &module.ir), lower(other_id, &other.ir)) {
                (Ok(before), Ok(after)) => (before, after),
                (Err(error), _) | (_, Err(error)) => return CommandOutput::failure(error),
            };
            let mut policies = Vec::new();
            let mut removed = Vec::new();
            for policy in &before {
                match after.iter().find(|p| p.id == policy.id) {
                    Some(next) => policies.push(json!({
                        "policyId": policy.id,
                        "diff": aipc_decision::analysis::diff(policy, next),
                    })),
                    None => removed.push(policy.id.clone()),
                }
            }
            let added: Vec<_> = after
                .iter()
                .filter(|p| !before.iter().any(|b| b.id == p.id))
                .map(|p| p.id.clone())
                .collect();
            CommandOutput::success(pretty(&json!({
                "schemaVersion": "aipc.cli.diff.v3",
                "policies": policies,
                "addedPolicies": added,
                "removedPolicies": removed,
            })))
        }
        other => {
            CommandOutput::failure(format!("`{other}` is not available for AIPL 3 sources yet"))
        }
    }
}
