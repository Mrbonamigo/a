use std::collections::{BTreeMap, BTreeSet};

use aipc_localization::message;
use aipc_protocol::{
    COMPILE_PROTOCOL_VERSION, CompileRequest, CompileResult, CompiledPolicy, Diagnostic,
};
use aipl_ir::{Declaration, GOVERNANCE_IR_VERSION, GovernanceIr};
use aipl_types::{
    AuthorityRef, Charter, Constitution, Effect, Policy, PolicyRule, Requirement, RuleTarget,
    SourceMap,
};

pub use aipl_analyzer::*;

pub mod v3;

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    Word,
    LeftBrace,
    RightBrace,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    text: String,
    line: usize,
    column: usize,
}

pub fn compile(request: &CompileRequest) -> CompileResult {
    let mut diagnostics = Vec::new();
    if let Err(error) = request.validate() {
        diagnostics.push(Diagnostic {
            code: error.code().into(),
            severity: "error".into(),
            message: message(
                &request.locale,
                "compiler",
                error.code(),
                &[("value", error.value())],
            ),
            line: 1,
            column: 1,
        });
        return result(request, Vec::new(), diagnostics);
    }

    if v3::is_aipl3(&request.source) {
        return match v3::compile_module(&request.source_name, &request.source) {
            Ok(module) => {
                let policies = module
                    .ir
                    .declarations
                    .iter()
                    .filter_map(|decl| match decl {
                        Declaration::Policy(policy) => Some(CompiledPolicy {
                            id: policy.id.clone(),
                            effect: "forbid".into(),
                            source_line: policy.source_map.start.line.max(1),
                        }),
                        _ => None,
                    })
                    .collect();
                result(request, policies, diagnostics)
            }
            Err(errors) => {
                diagnostics.extend(errors.into_iter().map(|error| Diagnostic {
                    code: error.code,
                    severity: "error".into(),
                    message: error.message,
                    line: error.line,
                    column: error.column,
                }));
                result(request, Vec::new(), diagnostics)
            }
        };
    }

    let tokens = tokenize(&request.source);
    if tokens.is_empty() {
        diagnostics.push(diagnostic("AIPL-E1000", &request.locale, &[], 1, 1));
        return result(request, Vec::new(), diagnostics);
    }

    if tokens[0].text == "module" {
        return match compile_to_governance_ir(&request.source_name, &request.source) {
            Ok(ir) => {
                let policies = ir
                    .declarations
                    .iter()
                    .filter_map(|decl| match decl {
                        Declaration::Policy(policy) => Some(CompiledPolicy {
                            id: policy.id.clone(),
                            effect: match policy.default_effect {
                                Effect::Permit => "permit",
                                Effect::Forbid => "forbid",
                                Effect::Defer => "defer",
                                Effect::Quarantine => "quarantine",
                            }
                            .into(),
                            source_line: 1,
                        }),
                        _ => None,
                    })
                    .collect();
                result(request, policies, diagnostics)
            }
            Err(detail) => {
                diagnostics.push(diagnostic(
                    "AIPL-E1005",
                    &request.locale,
                    &[("value", detail.as_str())],
                    1,
                    1,
                ));
                result(request, Vec::new(), diagnostics)
            }
        };
    }

    let mut policies = Vec::new();
    let mut cursor = 0;
    while cursor < tokens.len() {
        if tokens[cursor].text != "policy" {
            cursor += 1;
            continue;
        }
        let policy_token = &tokens[cursor];
        let Some(name) = tokens
            .get(cursor + 1)
            .filter(|token| token.kind == TokenKind::Word)
        else {
            diagnostics.push(diagnostic(
                "AIPL-E1001",
                &request.locale,
                &[],
                policy_token.line,
                policy_token.column,
            ));
            break;
        };
        let Some(open) = tokens
            .get(cursor + 2)
            .filter(|token| token.kind == TokenKind::LeftBrace)
        else {
            diagnostics.push(diagnostic(
                "AIPL-E1002",
                &request.locale,
                &[],
                name.line,
                name.column,
            ));
            break;
        };

        let mut depth = 1usize;
        let mut body_cursor = cursor + 3;
        let mut effect: Option<String> = None;
        let mut default_effect: Option<String> = None;
        while body_cursor < tokens.len() && depth > 0 {
            match tokens[body_cursor].kind {
                TokenKind::LeftBrace => depth += 1,
                TokenKind::RightBrace => depth -= 1,
                TokenKind::Word if depth == 1 && tokens[body_cursor].text == "effect" => {
                    if let Some(value) = tokens.get(body_cursor + 1) {
                        effect = Some(value.text.clone());
                    }
                }
                TokenKind::Word if depth == 1 && tokens[body_cursor].text == "default" => {
                    let candidate = tokens
                        .get(body_cursor + 1)
                        .filter(|token| token.text != "=")
                        .or_else(|| {
                            tokens
                                .get(body_cursor + 1)
                                .filter(|token| token.text == "=")
                                .and_then(|_| tokens.get(body_cursor + 2))
                        });
                    if let Some(value) = candidate {
                        default_effect = Some(value.text.clone());
                    }
                }
                _ => {}
            }
            body_cursor += 1;
        }
        if depth != 0 {
            diagnostics.push(diagnostic(
                "AIPL-E1003",
                &request.locale,
                &[],
                open.line,
                open.column,
            ));
            break;
        }
        match effect.or(default_effect) {
            Some(value)
                if matches!(value.as_str(), "permit" | "forbid" | "defer" | "quarantine") =>
            {
                policies.push(CompiledPolicy {
                    id: name.text.clone(),
                    effect: value,
                    source_line: policy_token.line,
                });
            }
            Some(value) if matches!(value.as_str(), "allow" | "deny") => {
                let normalized = if value == "allow" { "permit" } else { "forbid" };
                policies.push(CompiledPolicy {
                    id: name.text.clone(),
                    effect: normalized.into(),
                    source_line: policy_token.line,
                });
            }
            Some(value) => diagnostics.push(diagnostic(
                "AIPL-E1005",
                &request.locale,
                &[("value", value.as_str())],
                policy_token.line,
                policy_token.column,
            )),
            None => diagnostics.push(diagnostic(
                "AIPL-E1004",
                &request.locale,
                &[],
                policy_token.line,
                policy_token.column,
            )),
        }
        cursor = body_cursor;
    }

    if policies.is_empty() && diagnostics.is_empty() {
        diagnostics.push(diagnostic("AIPL-E1006", &request.locale, &[], 1, 1));
    }
    result(request, policies, diagnostics)
}

fn result(
    request: &CompileRequest,
    policies: Vec<CompiledPolicy>,
    diagnostics: Vec<Diagnostic>,
) -> CompileResult {
    CompileResult {
        schema_version: COMPILE_PROTOCOL_VERSION.into(),
        request_id: request.request_id.clone(),
        ok: diagnostics.iter().all(|item| item.severity != "error"),
        source_name: request.source_name.clone(),
        source_fingerprint: source_fingerprint(&request.source),
        policies,
        diagnostics,
    }
}

fn diagnostic(
    code: &str,
    locale: &str,
    arguments: &[(&str, &str)],
    line: usize,
    column: usize,
) -> Diagnostic {
    Diagnostic {
        code: code.into(),
        severity: "error".into(),
        message: message(locale, "compiler", code, arguments),
        line,
        column,
    }
}

/// Content address of a source text. v2 used FNV-1a/64, which is not collision resistant:
/// two different sources could be crafted to share one fingerprint, and the fingerprint is the
/// unique key of the policy system of record.
fn source_fingerprint(source: &str) -> String {
    format!("sha256:{}", aipl_ir::sha256_digest(source.as_bytes()))
}

fn tokenize(source: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    for (line_index, line) in source.lines().enumerate() {
        let chars: Vec<char> = line.chars().collect();
        let mut column = 0;
        while column < chars.len() {
            if chars[column].is_whitespace() {
                column += 1;
                continue;
            }
            if chars[column] == '#' || (chars[column] == '/' && chars.get(column + 1) == Some(&'/'))
            {
                break;
            }
            if chars[column] == '{' || chars[column] == '}' {
                tokens.push(Token {
                    kind: if chars[column] == '{' {
                        TokenKind::LeftBrace
                    } else {
                        TokenKind::RightBrace
                    },
                    text: chars[column].to_string(),
                    line: line_index + 1,
                    column: column + 1,
                });
                column += 1;
                continue;
            }
            if chars[column] == '"' {
                let start = column;
                column += 1;
                while column < chars.len() && chars[column] != '"' {
                    column += 1;
                }
                column = (column + 1).min(chars.len());
                tokens.push(Token {
                    kind: TokenKind::Word,
                    text: chars[start..column].iter().collect(),
                    line: line_index + 1,
                    column: start + 1,
                });
                continue;
            }
            let start = column;
            while column < chars.len()
                && !chars[column].is_whitespace()
                && !matches!(chars[column], '{' | '}')
            {
                column += 1;
            }
            tokens.push(Token {
                kind: TokenKind::Word,
                text: chars[start..column].iter().collect(),
                line: line_index + 1,
                column: start + 1,
            });
        }
    }
    tokens
}

/// Returns `true` when `source` is AIPL 3, uses AIPL v2 `module` syntax, or is v1 `policy` with explicit `rule` blocks.
pub fn supports_decision_lowering(source: &str) -> bool {
    if v3::is_aipl3(source) {
        return true;
    }
    let first_word = source
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with("//"));
    if first_word.is_some_and(|line| line.starts_with("module ")) {
        return true;
    }
    tokenize(source)
        .iter()
        .any(|token| token.kind == TokenKind::Word && token.text == "rule")
}

/// Compiles an AIPL source (v2 `module` syntax, v1 `policy` with `rule` blocks, or minimal `policy`)
/// into a canonical `GovernanceIr`. Fails closed on syntax errors, ambiguities, or quarantined rules.
pub fn compile_to_governance_ir(source_name: &str, source: &str) -> Result<GovernanceIr, String> {
    let trimmed_lines: Vec<(usize, &str)> = source
        .lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line.trim()))
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#') && !line.starts_with("//"))
        .collect();
    if trimmed_lines.is_empty() {
        return Err("AIPL source is empty".into());
    }
    if v3::is_aipl3(source) {
        return v3::compile_module(source_name, source)
            .map(|module| module.ir)
            .map_err(|errors| {
                errors
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ")
            });
    }
    if trimmed_lines[0].1.starts_with("module ") {
        return compile_v2_module_to_ir(source_name, &trimmed_lines);
    }

    if supports_decision_lowering(source) {
        let outcome = aipl_migrator::migrate_source(source_name, source);
        if !outcome.quarantine.is_empty() {
            let codes: Vec<_> = outcome
                .quarantine
                .iter()
                .map(|q| format!("{}: {}", q.reason_code, q.detail))
                .collect();
            return Err(format!(
                "AIPL migration quarantined constructs: {}",
                codes.join("; ")
            ));
        }
        let ir = outcome
            .ir
            .ok_or_else(|| "AIPL migration produced no GovernanceIr".to_owned())?;
        if let Some(compat) = &ir.compatibility {
            if !compat.ambiguities.is_empty() {
                return Err(format!(
                    "AIPL migration reported {} ambiguities",
                    compat.ambiguities.len()
                ));
            }
        }
        return Ok(ir);
    }

    let compiled = compile(&CompileRequest {
        schema_version: COMPILE_PROTOCOL_VERSION.into(),
        request_id: "compile-ir".into(),
        locale: "en-US".into(),
        source_name: source_name.into(),
        source: source.into(),
    });
    if !compiled.ok {
        let messages: Vec<_> = compiled
            .diagnostics
            .iter()
            .map(|d| format!("{}: {}", d.code, d.message))
            .collect();
        return Err(messages.join("; "));
    }
    let declarations = compiled
        .policies
        .into_iter()
        .map(|policy| {
            let default_effect = match policy.effect.as_str() {
                "permit" => Effect::Permit,
                "forbid" => Effect::Forbid,
                "defer" => Effect::Defer,
                "quarantine" => Effect::Quarantine,
                other => return Err(format!("unsupported policy effect {other}")),
            };
            Ok(Declaration::Policy(Policy {
                data_classes: Vec::new(),
                id: policy.id,
                version: "1.0.0".into(),
                default_effect,
                authority: None,
                rules: Vec::new(),
                evidence: Vec::new(),
                source_map: SourceMap::detached(),
            }))
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(GovernanceIr {
        schema_version: GOVERNANCE_IR_VERSION.into(),
        module: source_name.replace('\\', "/"),
        declarations,
        compatibility: None,
    })
}

fn compile_v2_module_to_ir(
    source_name: &str,
    lines: &[(usize, &str)],
) -> Result<GovernanceIr, String> {
    // v2 kept trailing comments inside directive values (`permit read # note` permitted the
    // action "read # note"). Strip them before interpreting the line.
    let stripped: Vec<(usize, String)> = lines
        .iter()
        .map(|(line_no, line)| (*line_no, strip_trailing_comment(line).to_owned()))
        .collect();
    let lines: Vec<(usize, &str)> = stripped
        .iter()
        .map(|(line_no, line)| (*line_no, line.as_str()))
        .collect();
    let lines = lines.as_slice();
    let header = lines[0].1;
    let rest = header
        .strip_prefix("module ")
        .ok_or("expected module header")?;
    let mut parts = rest.split_whitespace();
    let module_name = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or("missing module name")?
        .to_owned();
    let version = if parts.next() == Some("version") {
        let raw_ver = parts.next().ok_or("missing module version")?;
        raw_ver
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("invalid module version literal {raw_ver}"))?
            .to_owned()
    } else {
        "1.0.0".to_owned()
    };

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum BlockKind {
        Constitution,
        Charter,
        Policy,
    }

    let mut declarations: Vec<Declaration> = Vec::new();
    let mut constitution_authority: Option<String> = None;
    let mut constitution_forbids: BTreeSet<String> = BTreeSet::new();
    let mut constitution_permits: BTreeSet<String> = BTreeSet::new();
    let mut constitution_requires: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut charter_permits: BTreeSet<String> = BTreeSet::new();
    let mut charter_forbids: BTreeSet<String> = BTreeSet::new();
    let mut policy_rules: Vec<PolicyRule> = Vec::new();
    let mut policy_ids: Vec<String> = vec![module_name.clone()];

    let mut index = 1usize;
    while index < lines.len() {
        let (line_no, line) = lines[index];
        let (kind, rest) = if let Some(r) = line.strip_prefix("constitution ") {
            (BlockKind::Constitution, r)
        } else if let Some(r) = line.strip_prefix("charter ") {
            (BlockKind::Charter, r)
        } else if let Some(r) = line.strip_prefix("policy ") {
            (BlockKind::Policy, r)
        } else {
            return Err(format!(
                "unexpected top-level declaration at line {line_no}: {line}"
            ));
        };
        let block_id = rest
            .strip_suffix('{')
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| format!("expected `{{` at line {line_no}"))?
            .to_owned();
        index += 1;

        let mut closed = false;
        let mut charter_principal: Option<String> = None;
        let mut local_charter_permits: Vec<String> = Vec::new();
        let mut local_charter_forbids: Vec<String> = Vec::new();
        let mut local_policy_requires: Vec<String> = Vec::new();
        let mut local_policy_permits: Vec<String> = Vec::new();
        let mut local_policy_forbids: Vec<String> = Vec::new();

        while index < lines.len() {
            let (inner_line_no, inner) = lines[index];
            index += 1;
            if inner == "}" {
                closed = true;
                break;
            }
            match kind {
                BlockKind::Constitution => {
                    if let Some(auth) = inner.strip_prefix("authority ") {
                        constitution_authority = Some(auth.trim().to_owned());
                    } else if let Some(action) = inner.strip_prefix("forbid ") {
                        let action = action.trim().to_owned();
                        if action.is_empty() {
                            return Err(format!("empty forbid action at line {inner_line_no}"));
                        }
                        constitution_forbids.insert(action);
                    } else if let Some(action) = inner.strip_prefix("permit ") {
                        let action = action.trim().to_owned();
                        if action.is_empty() {
                            return Err(format!("empty permit action at line {inner_line_no}"));
                        }
                        constitution_permits.insert(action);
                    } else if let Some(req_rest) = inner.strip_prefix("require ") {
                        let (req, action) = req_rest.split_once(" for ").ok_or_else(|| {
                            format!("expected `require <req> for <action>` at line {inner_line_no}")
                        })?;
                        constitution_requires
                            .entry(action.trim().to_owned())
                            .or_default()
                            .push(req.trim().to_owned());
                    } else {
                        return Err(format!(
                            "unsupported constitution directive at line {inner_line_no}: {inner}"
                        ));
                    }
                }
                BlockKind::Charter => {
                    if let Some(principal) = inner.strip_prefix("principal ") {
                        charter_principal = Some(principal.trim().to_owned());
                    } else if let Some(action) = inner.strip_prefix("permit ") {
                        let action = action.trim().to_owned();
                        charter_permits.insert(action.clone());
                        local_charter_permits.push(action);
                    } else if let Some(action) = inner.strip_prefix("forbid ") {
                        let action = action.trim().to_owned();
                        charter_forbids.insert(action.clone());
                        local_charter_forbids.push(action);
                    } else {
                        return Err(format!(
                            "unsupported charter directive at line {inner_line_no}: {inner}"
                        ));
                    }
                }
                BlockKind::Policy => {
                    if let Some(req) = inner.strip_prefix("require ") {
                        local_policy_requires.push(req.trim().to_owned());
                    } else if let Some(action) = inner.strip_prefix("permit ") {
                        local_policy_permits.push(action.trim().to_owned());
                    } else if let Some(action) = inner.strip_prefix("forbid ") {
                        local_policy_forbids.push(action.trim().to_owned());
                    } else {
                        return Err(format!(
                            "unsupported policy directive at line {inner_line_no}: {inner}"
                        ));
                    }
                }
            }
        }
        if !closed {
            return Err(format!(
                "unclosed block {block_id} starting at line {line_no}"
            ));
        }

        match kind {
            BlockKind::Constitution => {
                let auth = constitution_authority
                    .clone()
                    .ok_or_else(|| format!("constitution {block_id} is missing authority"))?;
                declarations.push(Declaration::Constitution(Constitution {
                    id: block_id,
                    version: version.clone(),
                    authority: AuthorityRef {
                        principal_id: auth,
                        charter_id: None,
                        delegation_chain: Vec::new(),
                    },
                    policy_ids: policy_ids.clone(),
                    evidence: Vec::new(),
                    source_map: SourceMap::detached(),
                }));
            }
            BlockKind::Charter => {
                let principal = charter_principal
                    .ok_or_else(|| format!("charter {block_id} is missing principal"))?;
                declarations.push(Declaration::Charter(Charter {
                    id: block_id,
                    owner: AuthorityRef {
                        principal_id: principal,
                        charter_id: None,
                        delegation_chain: Vec::new(),
                    },
                    purpose: format!("Governed charter for {module_name}"),
                    allowed_actions: local_charter_permits,
                    forbidden_actions: local_charter_forbids,
                    budgets: Vec::new(),
                    evidence: Vec::new(),
                    source_map: SourceMap::detached(),
                }));
            }
            BlockKind::Policy => {
                let action_name = pascal_to_snake(&block_id);
                policy_ids.push(block_id.clone());
                for action in local_policy_forbids {
                    policy_rules.push(PolicyRule {
                        id: format!("policy:{block_id}:forbid:{action}"),
                        effect: Effect::Forbid,
                        target: RuleTarget {
                            actions: vec![action],
                            resources: vec!["*".into()],
                        },
                        condition: None,
                        requirements: Vec::new(),
                        reason: Some(format!("forbidden by policy {block_id}")),
                        tags: vec![block_id.clone()],
                        source_map: SourceMap::detached(),
                    });
                }
                let (policy_requirements, policy_condition) =
                    legacy_requirements(&local_policy_requires, line_no)?;
                for action in local_policy_permits {
                    policy_rules.push(PolicyRule {
                        id: format!("policy:{block_id}:permit:{action}"),
                        effect: legacy_effect(&policy_requirements),
                        target: RuleTarget {
                            actions: vec![action],
                            resources: vec!["*".into()],
                        },
                        condition: policy_condition.clone(),
                        requirements: policy_requirements.clone(),
                        reason: None,
                        tags: vec![block_id.clone()],
                        source_map: SourceMap::detached(),
                    });
                }
                if !local_policy_requires.is_empty()
                    && !constitution_forbids.contains(&action_name)
                    && !charter_forbids.contains(&action_name)
                {
                    policy_rules.push(PolicyRule {
                        id: format!("policy:{block_id}:{action_name}"),
                        effect: legacy_effect(&policy_requirements),
                        target: RuleTarget {
                            actions: vec![action_name],
                            resources: vec!["*".into()],
                        },
                        condition: policy_condition,
                        requirements: policy_requirements,
                        reason: None,
                        tags: vec![block_id],
                        source_map: SourceMap::detached(),
                    });
                }
            }
        }
    }

    let all_forbids: BTreeSet<String> = constitution_forbids
        .union(&charter_forbids)
        .cloned()
        .collect();
    for action in &all_forbids {
        policy_rules.push(PolicyRule {
            id: format!("forbid:{action}"),
            effect: Effect::Forbid,
            target: RuleTarget {
                actions: vec![action.clone()],
                resources: vec!["*".into()],
            },
            condition: None,
            requirements: Vec::new(),
            reason: Some(format!("{action} is forbidden by {module_name}")),
            tags: vec!["constitution".into()],
            source_map: SourceMap::detached(),
        });
    }

    let all_permits: BTreeSet<String> = charter_permits
        .union(&constitution_permits)
        .cloned()
        .collect();
    for action in &all_permits {
        if all_forbids.contains(action) {
            continue;
        }
        policy_rules.push(PolicyRule {
            id: format!("permit:{action}"),
            effect: Effect::Permit,
            target: RuleTarget {
                actions: vec![action.clone()],
                resources: vec!["*".into()],
            },
            condition: None,
            requirements: Vec::new(),
            reason: None,
            tags: vec!["charter".into()],
            source_map: SourceMap::detached(),
        });
    }

    // v2 turned `require X for A` into a standalone *permit* of A, so a requirement granted
    // the very action it was meant to constrain, and every requirement was an audit label.
    // v3: constitutional requirements attach to the enabling rules that already target A
    // (approval makes them defer, other words become evidence preconditions). They never
    // grant anything on their own.
    for rule in &mut policy_rules {
        if !matches!(rule.effect, Effect::Permit | Effect::Defer) {
            continue;
        }
        let words: Vec<String> = rule
            .target
            .actions
            .iter()
            .filter_map(|action| constitution_requires.get(action))
            .flatten()
            .cloned()
            .collect();
        if words.is_empty() {
            continue;
        }
        let (requirements, condition) = legacy_requirements(&words, 0)?;
        rule.requirements.extend(requirements);
        rule.effect = legacy_effect(&rule.requirements);
        if let Some(extra) = condition {
            rule.condition = Some(match rule.condition.take() {
                None => extra,
                Some(existing) => aipl_types::ConditionExpression::All {
                    operands: vec![existing, extra],
                },
            });
        }
    }

    declarations.push(Declaration::Policy(Policy {
        data_classes: Vec::new(),
        id: module_name.clone(),
        version,
        default_effect: Effect::Forbid,
        authority: constitution_authority.map(|principal_id| AuthorityRef {
            principal_id,
            charter_id: None,
            delegation_chain: Vec::new(),
        }),
        rules: policy_rules,
        evidence: Vec::new(),
        source_map: SourceMap::detached(),
    }));

    let _ = source_name;
    let mut ir = GovernanceIr {
        schema_version: GOVERNANCE_IR_VERSION.into(),
        module: module_name,
        declarations,
        compatibility: None,
    };
    ir.normalize();
    Ok(ir)
}

fn strip_trailing_comment(line: &str) -> &str {
    let mut in_string = false;
    let chars: Vec<(usize, char)> = line.char_indices().collect();
    for (index, (offset, ch)) in chars.iter().enumerate() {
        match ch {
            '"' => in_string = !in_string,
            '#' if !in_string => return line[..*offset].trim_end(),
            '/' if !in_string && chars.get(index + 1).is_some_and(|(_, next)| *next == '/') => {
                return line[..*offset].trim_end();
            }
            _ => {}
        }
    }
    line
}

fn legacy_effect(requirements: &[Requirement]) -> Effect {
    if requirements
        .iter()
        .any(|requirement| matches!(requirement, Requirement::Approval { .. }))
    {
        Effect::Defer
    } else {
        Effect::Permit
    }
}

/// Lowers v2 line-syntax `require <word>` directives.
///
/// v2 lowered every requirement to an audit label, so `require approval` let the action run
/// with no approval at all and `require incident_id` was never checked. v3 semantics:
/// - `approval:<role>[+<role>...]` requires approval (the rule becomes `defer`); a bare
///   `approval` is rejected because nobody could approve it;
/// - `audit` / `audit:<level>` is an audit obligation;
/// - anything else is an evidence precondition: the rule applies only when the enforcement
///   point attests that evidence id in `context.evidence`.
fn legacy_requirements(
    words: &[String],
    line_no: usize,
) -> Result<(Vec<Requirement>, Option<aipl_types::ConditionExpression>), String> {
    use aipl_types::{ComparisonOperator, ConditionExpression, ValueExpression};
    let mut requirements = Vec::new();
    let mut preconditions = Vec::new();
    for word in words {
        let word = word.trim();
        if word == "approval" {
            return Err(format!(
                "`require approval` near line {line_no} names no approver; write `require approval:<role>` or use AIPL 3 `require approval(\"role\")`"
            ));
        } else if let Some(roles) = word.strip_prefix("approval:") {
            let roles: Vec<String> = roles
                .split(['+', ','])
                .map(str::trim)
                .filter(|role| !role.is_empty())
                .map(str::to_owned)
                .collect();
            if roles.is_empty() {
                return Err(format!(
                    "`require {word}` near line {line_no} names no approver"
                ));
            }
            requirements.push(Requirement::Approval {
                mode: "any".into(),
                roles,
            });
        } else if word == "audit" {
            requirements.push(Requirement::Audit {
                level: "standard".into(),
            });
        } else if let Some(level) = word.strip_prefix("audit:") {
            requirements.push(Requirement::Audit {
                level: level.trim().to_owned(),
            });
        } else {
            preconditions.push(ConditionExpression::Comparison {
                operator: ComparisonOperator::In,
                left: ValueExpression::String {
                    value: word.to_owned(),
                },
                right: ValueExpression::Reference {
                    path: vec!["context".into(), "evidence".into()],
                },
            });
        }
    }
    let condition = match preconditions.len() {
        0 => None,
        1 => preconditions.pop(),
        _ => Some(ConditionExpression::All {
            operands: preconditions,
        }),
    };
    Ok((requirements, condition))
}

fn pascal_to_snake(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 4);
    for (index, ch) in value.chars().enumerate() {
        if ch.is_uppercase() {
            if index > 0 {
                out.push('_');
            }
            for lower in ch.to_lowercase() {
                out.push(lower);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(source: &str, locale: &str) -> CompileRequest {
        CompileRequest {
            schema_version: COMPILE_PROTOCOL_VERSION.into(),
            request_id: "test-1".into(),
            locale: locale.into(),
            source_name: "test.aipl".into(),
            source: source.into(),
        }
    }

    #[test]
    fn compiles_real_policy() {
        let compiled = compile(&request("policy invoice_review { effect permit }", "en-US"));
        assert!(compiled.ok);
        assert_eq!(compiled.policies[0].id, "invoice_review");
        assert_eq!(compiled.policies[0].effect, "permit");
    }

    #[test]
    fn returns_localized_bad_case() {
        let pt = compile(&request(
            "policy invoice_review { purpose review }",
            "pt-BR",
        ));
        let en = compile(&request(
            "policy invoice_review { purpose review }",
            "en-US",
        ));
        assert!(!pt.ok);
        assert_eq!(pt.diagnostics[0].code, "AIPL-E1004");
        assert!(pt.diagnostics[0].message.contains("exige effect"));
        assert!(en.diagnostics[0].message.contains("requires effect"));
    }

    #[test]
    fn fingerprint_is_deterministic() {
        let first = compile(&request("policy sample { effect forbid }", "en-US"));
        let second = compile(&request("policy sample { effect forbid }", "en-US"));
        assert_eq!(first.source_fingerprint, second.source_fingerprint);
    }

    #[test]
    fn semantic_kernel_api_fails_closed_without_authority() {
        let program = SemanticProgram {
            schema_version: ANALYSIS_PROTOCOL_VERSION.into(),
            rules: vec![],
            delegations: vec![],
            compensation_routes: vec![],
            redress_routes: vec![],
        };
        let request = DecisionRequest {
            actor: "unknown".into(),
            action: "unknown".into(),
            resource: "unknown".into(),
            risk_level: 0,
            timestamp: 0,
            evidence_ids: vec![],
            fulfilled_obligation_ids: vec![],
        };
        assert_eq!(
            evaluate(&program, &request).effect,
            aipl_types::Effect::Forbid
        );
    }
}
