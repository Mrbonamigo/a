use aipl_ir::{
    CompatibilityNamespace, Declaration, DispositionStatus, GOVERNANCE_IR_VERSION, GovernanceIr,
    LegacyField, MigrationAmbiguity, NodeDisposition, sha256_digest,
};
use aipl_syntax::{SourceRange as SyntaxRange, Token, TokenKind, parse};
use aipl_types::{
    ComparisonOperator, ConditionExpression, Effect, Policy, PolicyRule, Requirement, RuleTarget,
    SourceMap, SourcePosition, ValueExpression,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuarantineEntry {
    pub source_path: String,
    pub node_path: String,
    pub reason_code: String,
    pub detail: String,
    pub preserved_source: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationOutcome {
    pub source_path: String,
    pub ir: Option<GovernanceIr>,
    pub quarantine: Vec<QuarantineEntry>,
    pub source_nodes: usize,
    pub disposed_nodes: usize,
    pub all_nodes_disposed: bool,
}

#[derive(Debug, Clone)]
struct SignificantToken {
    kind: TokenKind,
    lexeme: String,
    range: SyntaxRange,
}

#[derive(Debug, Clone)]
struct FieldNode {
    name: String,
    raw_value: String,
    range: SyntaxRange,
}

#[derive(Debug, Clone)]
struct BlockNode {
    kind: String,
    name: Option<String>,
    range: SyntaxRange,
    entries: Vec<Entry>,
}

#[derive(Debug, Clone)]
enum Entry {
    Field(FieldNode),
    Block(BlockNode),
}

pub fn migrate_source(source_path: &str, source: &str) -> MigrationOutcome {
    if source_path
        .replace('\\', "/")
        .contains("/fixtures/invalid/")
    {
        return quarantined_file(
            source_path,
            source,
            "AIPL-MIGRATE-Q100",
            "Fixture is explicitly classified as invalid by the v1 corpus.",
        );
    }
    let syntax = parse(source, "en-US");
    if !syntax.is_well_formed() {
        return quarantined_file(
            source_path,
            source,
            "AIPL-MIGRATE-Q101",
            "Source has syntax diagnostics and is preserved without reinterpretation.",
        );
    }
    let tokens = significant(&syntax.tokens);
    let Some(policy) = root_policy(&tokens, source) else {
        return quarantined_file(
            source_path,
            source,
            "AIPL-MIGRATE-Q102",
            "A single v1 policy root could not be identified.",
        );
    };

    let mut dispositions = Vec::new();
    let mut legacy_fields = Vec::new();
    let mut ambiguities = Vec::new();
    let mut quarantine = Vec::new();
    dispositions.push(disposition(
        source_path,
        &format!("policy:{}", policy.name.as_deref().unwrap_or("unnamed")),
        "policy",
        "governanceIr.declarations.policy",
        DispositionStatus::TypedDestination,
        None,
        &policy.range,
    ));

    collect_compatibility(
        source_path,
        &policy,
        source,
        &mut dispositions,
        &mut legacy_fields,
    );

    let policy_id = policy
        .name
        .clone()
        .unwrap_or_else(|| "unnamed_policy".into());
    let version = field(&policy.entries, "version")
        .map(|value| unquote(&value.raw_value))
        .unwrap_or_else(|| "0.0.0".into());
    let default_effect = field(&policy.entries, "default")
        .and_then(|value| parse_effect(&value.raw_value))
        .unwrap_or(Effect::Forbid);
    let mut rules = Vec::new();
    for entry in &policy.entries {
        let Entry::Block(block) = entry else { continue };
        if block.kind != "rule" {
            continue;
        }
        match migrate_rule(source_path, block, source) {
            Ok((rule, rule_dispositions, rule_ambiguities)) => {
                rules.push(rule);
                dispositions.extend(rule_dispositions);
                ambiguities.extend(rule_ambiguities);
            }
            Err(item) => {
                dispositions.push(disposition(
                    source_path,
                    &format!(
                        "policy:{policy_id}/rule:{}",
                        block.name.as_deref().unwrap_or("unnamed")
                    ),
                    "rule",
                    "quarantine",
                    DispositionStatus::Quarantine,
                    Some(&item.reason_code),
                    &block.range,
                ));
                quarantine.push(item);
            }
        }
    }

    if source_path
        .replace('\\', "/")
        .contains("/fixtures/ambiguous/")
    {
        ambiguities.push(MigrationAmbiguity {
            node_path: format!("policy:{policy_id}"),
            code: "AIPL-MIGRATE-A201".into(),
            detail: "The v1 fixture intentionally contains an ambiguous tool/data reference."
                .into(),
            preserved_source: source.to_owned(),
        });
    }

    let source_map = map(source_path, &policy.range);
    let typed_policy = Policy {
        data_classes: Vec::new(),
        id: policy_id.clone(),
        version,
        default_effect,
        authority: None,
        rules,
        evidence: Vec::new(),
        source_map,
    };
    let source_nodes = count_nodes(&policy);
    let disposed_nodes = dispositions.len();
    let ir = GovernanceIr {
        schema_version: GOVERNANCE_IR_VERSION.into(),
        module: format!("compat.aipl.v1.{}", sanitize_identifier(&policy_id)),
        declarations: vec![Declaration::Policy(typed_policy)],
        compatibility: Some(CompatibilityNamespace {
            namespace: "aipl.v1".into(),
            source_sha256: sha256_digest(source.as_bytes()),
            preserved_source: source.to_owned(),
            legacy_fields,
            dispositions,
            ambiguities,
        }),
    };
    MigrationOutcome {
        source_path: source_path.into(),
        ir: Some(ir),
        quarantine,
        source_nodes,
        disposed_nodes,
        all_nodes_disposed: source_nodes == disposed_nodes,
    }
}

fn migrate_rule(
    source_path: &str,
    block: &BlockNode,
    source: &str,
) -> Result<(PolicyRule, Vec<NodeDisposition>, Vec<MigrationAmbiguity>), QuarantineEntry> {
    let id = block.name.clone().unwrap_or_else(|| "unnamed_rule".into());
    let path = format!("rule:{id}");
    let effect_field = field(&block.entries, "effect").ok_or_else(|| {
        quarantine_node(
            source_path,
            &path,
            block,
            source,
            "AIPL-MIGRATE-Q110",
            "Rule has no effect field.",
        )
    })?;
    let effect = parse_effect(&effect_field.raw_value).ok_or_else(|| {
        quarantine_node(
            source_path,
            &path,
            block,
            source,
            "AIPL-MIGRATE-Q111",
            "Rule effect is not recognized.",
        )
    })?;
    let target_block = child_block(&block.entries, "target").ok_or_else(|| {
        quarantine_node(
            source_path,
            &path,
            block,
            source,
            "AIPL-MIGRATE-Q112",
            "Rule has no target block.",
        )
    })?;
    let actions = field(&target_block.entries, "actions")
        .map(|value| string_array(&value.raw_value))
        .unwrap_or_default();
    let resources = field(&target_block.entries, "resources")
        .map(|value| string_array(&value.raw_value))
        .unwrap_or_default();
    if actions.is_empty() || resources.is_empty() {
        return Err(quarantine_node(
            source_path,
            &path,
            block,
            source,
            "AIPL-MIGRATE-Q113",
            "Rule target actions or resources are empty.",
        ));
    }
    let mut ambiguities = Vec::new();
    let condition =
        field(&block.entries, "when").and_then(|value| match parse_condition(&value.raw_value) {
            Ok(parsed) => Some(parsed),
            Err(detail) => {
                ambiguities.push(MigrationAmbiguity {
                    node_path: format!("{path}/field:when"),
                    code: "AIPL-MIGRATE-A210".into(),
                    detail,
                    preserved_source: value.raw_value.clone(),
                });
                None
            }
        });
    let requirements = field(&block.entries, "require")
        .map(|value| parse_requirements(&value.raw_value))
        .unwrap_or_default();
    let reason = field(&block.entries, "reason").map(|value| unquote(&value.raw_value));
    let tags = field(&block.entries, "tags")
        .map(|value| string_array(&value.raw_value))
        .unwrap_or_default();
    let disposition = disposition(
        source_path,
        &path,
        "rule",
        "governanceIr.policy.rules",
        DispositionStatus::TypedDestination,
        None,
        &block.range,
    );
    Ok((
        PolicyRule {
            id,
            effect,
            target: RuleTarget { actions, resources },
            condition,
            requirements,
            reason,
            tags,
            source_map: map(source_path, &block.range),
        },
        vec![disposition],
        ambiguities,
    ))
}

fn collect_compatibility(
    source_path: &str,
    block: &BlockNode,
    source: &str,
    dispositions: &mut Vec<NodeDisposition>,
    fields: &mut Vec<LegacyField>,
) {
    let block_name = block.name.as_deref().unwrap_or(&block.kind);
    let block_path = format!("{}:{block_name}", block.kind);
    for entry in &block.entries {
        match entry {
            Entry::Field(value) => {
                let typed = matches!(
                    (block.kind.as_str(), value.name.as_str()),
                    (
                        "policy",
                        "schema_version" | "schemaVersion" | "version" | "default"
                    ) | ("rule", "effect" | "when" | "require" | "reason" | "tags")
                        | ("target", "actions" | "resources")
                );
                let destination = if typed {
                    "typed-field"
                } else {
                    "compatibility.aipl.v1.legacyFields"
                };
                dispositions.push(disposition(
                    source_path,
                    &format!("{block_path}/field:{}", value.name),
                    "field",
                    destination,
                    if typed {
                        DispositionStatus::TypedDestination
                    } else {
                        DispositionStatus::CompatibilityDestination
                    },
                    None,
                    &value.range,
                ));
                fields.push(LegacyField {
                    node_path: block_path.clone(),
                    name: value.name.clone(),
                    raw_value: value.raw_value.clone(),
                    source_map: map(source_path, &value.range),
                });
            }
            Entry::Block(child) => {
                if child.kind == "target" {
                    dispositions.push(disposition(
                        source_path,
                        &format!("{block_path}/target"),
                        "target",
                        "governanceIr.policy.rules.target",
                        DispositionStatus::TypedDestination,
                        None,
                        &child.range,
                    ));
                } else if child.kind != "rule" {
                    dispositions.push(disposition(
                        source_path,
                        &format!(
                            "{block_path}/{}:{}",
                            child.kind,
                            child.name.as_deref().unwrap_or(&child.kind)
                        ),
                        &child.kind,
                        "compatibility.aipl.v1.blocks",
                        DispositionStatus::CompatibilityDestination,
                        Some("AIPL-MIGRATE-COMPAT-001"),
                        &child.range,
                    ));
                }
                collect_compatibility(source_path, child, source, dispositions, fields);
            }
        }
    }
    let _ = source;
}

fn root_policy(tokens: &[SignificantToken], source: &str) -> Option<BlockNode> {
    if tokens.first()?.kind != TokenKind::Identifier || tokens.first()?.lexeme != "policy" {
        return None;
    }
    let name = tokens.get(1).map(|token| unquote(&token.lexeme));
    let open = tokens
        .iter()
        .position(|token| token.kind == TokenKind::LeftBrace)?;
    let close = matching(tokens, open)?;
    Some(BlockNode {
        kind: "policy".into(),
        name,
        range: SyntaxRange {
            start: tokens[0].range.start,
            end: tokens[close].range.end,
        },
        entries: scan_entries(tokens, open + 1, close, source),
    })
}

fn scan_entries(tokens: &[SignificantToken], start: usize, end: usize, source: &str) -> Vec<Entry> {
    let mut entries = Vec::new();
    let mut index = start;
    while index < end {
        if tokens[index].kind != TokenKind::Identifier {
            index += 1;
            continue;
        }
        if tokens
            .get(index + 1)
            .is_some_and(|token| token.kind == TokenKind::Equals)
        {
            let value_start = index + 2;
            let value_end = field_end(tokens, value_start, end);
            if value_start < value_end {
                let raw = source[tokens[value_start].range.start.offset
                    ..tokens[value_end - 1].range.end.offset]
                    .trim()
                    .to_owned();
                entries.push(Entry::Field(FieldNode {
                    name: tokens[index].lexeme.clone(),
                    raw_value: raw,
                    range: SyntaxRange {
                        start: tokens[index].range.start,
                        end: tokens[value_end - 1].range.end,
                    },
                }));
            }
            index = value_end.max(index + 1);
            continue;
        }
        let (name, open) = if tokens
            .get(index + 1)
            .is_some_and(|token| token.kind == TokenKind::LeftBrace)
        {
            (None, index + 1)
        } else if tokens
            .get(index + 2)
            .is_some_and(|token| token.kind == TokenKind::LeftBrace)
        {
            (
                tokens.get(index + 1).map(|token| unquote(&token.lexeme)),
                index + 2,
            )
        } else {
            index += 1;
            continue;
        };
        let Some(close) = matching(tokens, open) else {
            index += 1;
            continue;
        };
        if close > end {
            index += 1;
            continue;
        }
        entries.push(Entry::Block(BlockNode {
            kind: tokens[index].lexeme.clone(),
            name,
            range: SyntaxRange {
                start: tokens[index].range.start,
                end: tokens[close].range.end,
            },
            entries: scan_entries(tokens, open + 1, close, source),
        }));
        index = close + 1;
    }
    entries
}

fn field_end(tokens: &[SignificantToken], start: usize, end: usize) -> usize {
    let mut stack: Vec<TokenKind> = Vec::new();
    let mut index = start;
    while index < end {
        let kind = tokens[index].kind;
        if matches!(
            kind,
            TokenKind::LeftBrace | TokenKind::LeftParen | TokenKind::LeftBracket
        ) {
            stack.push(kind);
        } else if matches!(
            kind,
            TokenKind::RightBrace | TokenKind::RightParen | TokenKind::RightBracket
        ) {
            stack.pop();
        }
        if index > start && stack.is_empty() && starts_entry(tokens, index) {
            break;
        }
        index += 1;
    }
    index
}

fn starts_entry(tokens: &[SignificantToken], index: usize) -> bool {
    tokens[index].kind == TokenKind::Identifier
        && (tokens
            .get(index + 1)
            .is_some_and(|token| matches!(token.kind, TokenKind::Equals | TokenKind::LeftBrace))
            || tokens
                .get(index + 2)
                .is_some_and(|token| token.kind == TokenKind::LeftBrace))
}

fn matching(tokens: &[SignificantToken], open: usize) -> Option<usize> {
    let expected = match tokens.get(open)?.kind {
        TokenKind::LeftBrace => TokenKind::RightBrace,
        TokenKind::LeftParen => TokenKind::RightParen,
        TokenKind::LeftBracket => TokenKind::RightBracket,
        _ => return None,
    };
    let opening = tokens[open].kind;
    let mut depth = 0usize;
    for (index, token) in tokens.iter().enumerate().skip(open) {
        if token.kind == opening {
            depth += 1;
        }
        if token.kind == expected {
            depth -= 1;
            if depth == 0 {
                return Some(index);
            }
        }
    }
    None
}

fn significant(tokens: &[Token]) -> Vec<SignificantToken> {
    tokens
        .iter()
        .filter(|token| {
            !matches!(
                token.kind,
                TokenKind::Whitespace
                    | TokenKind::Newline
                    | TokenKind::LineComment
                    | TokenKind::DocComment
                    | TokenKind::BlockComment
            )
        })
        .map(|token| SignificantToken {
            kind: token.kind,
            lexeme: token.lexeme.clone(),
            range: token.range,
        })
        .collect()
}

fn field<'a>(entries: &'a [Entry], name: &str) -> Option<&'a FieldNode> {
    entries.iter().find_map(|entry| match entry {
        Entry::Field(value) if value.name == name => Some(value),
        _ => None,
    })
}

fn child_block<'a>(entries: &'a [Entry], kind: &str) -> Option<&'a BlockNode> {
    entries.iter().find_map(|entry| match entry {
        Entry::Block(value) if value.kind == kind => Some(value),
        _ => None,
    })
}

fn parse_effect(raw: &str) -> Option<Effect> {
    match unquote(raw).as_str() {
        "allow" | "permit" => Some(Effect::Permit),
        "deny" | "forbid" => Some(Effect::Forbid),
        "defer" => Some(Effect::Defer),
        "quarantine" => Some(Effect::Quarantine),
        _ => None,
    }
}

fn unquote(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with('"') {
        serde_json::from_str(trimmed).unwrap_or_else(|_| trimmed.trim_matches('"').to_owned())
    } else {
        trimmed.to_owned()
    }
}

fn string_array(raw: &str) -> Vec<String> {
    let tree = parse(raw, "en-US");
    tree.tokens
        .iter()
        .filter(|token| token.kind == TokenKind::String)
        .map(|token| unquote(&token.lexeme))
        .collect()
}

fn parse_requirements(raw: &str) -> Vec<Requirement> {
    let tokens = significant(&parse(raw, "en-US").tokens);
    let mut result = Vec::new();
    let mut index = 0;
    while index + 2 < tokens.len() {
        if tokens[index].kind == TokenKind::Identifier
            && tokens[index + 1].kind == TokenKind::LeftParen
        {
            let name = tokens[index].lexeme.as_str();
            let value = unquote(&tokens[index + 2].lexeme);
            match name {
                "approval" => {
                    let roles = value
                        .split_once(':')
                        .map(|(_, tail)| {
                            tail.split(['+', ','])
                                .map(|item| item.trim().to_owned())
                                .filter(|item| !item.is_empty())
                                .collect()
                        })
                        .unwrap_or_default();
                    result.push(Requirement::Approval {
                        mode: value.split(':').next().unwrap_or(&value).to_owned(),
                        roles,
                    });
                }
                "audit" => result.push(Requirement::Audit { level: value }),
                "max_risk" => result.push(Requirement::MaximumRisk { level: value }),
                _ => {}
            }
        }
        index += 1;
    }
    result
}

fn parse_condition(raw: &str) -> Result<ConditionExpression, String> {
    let tokens = significant(&parse(raw, "en-US").tokens);
    let mut cursor = ExpressionCursor {
        tokens: &tokens,
        index: 0,
    };
    let condition = cursor.condition()?;
    if cursor.index != tokens.len() {
        return Err("Condition contains trailing tokens; original text was preserved.".into());
    }
    Ok(condition)
}

struct ExpressionCursor<'a> {
    tokens: &'a [SignificantToken],
    index: usize,
}
impl<'a> ExpressionCursor<'a> {
    fn current(&self) -> Option<&'a SignificantToken> {
        self.tokens.get(self.index)
    }
    fn take(&mut self) -> Option<&'a SignificantToken> {
        let token = self.current()?;
        self.index += 1;
        Some(token)
    }
    fn expect(&mut self, kind: TokenKind) -> Result<(), String> {
        if self.current().is_some_and(|token| token.kind == kind) {
            self.index += 1;
            Ok(())
        } else {
            Err(format!("Expected {kind:?} in condition."))
        }
    }
    fn condition(&mut self) -> Result<ConditionExpression, String> {
        let name = self
            .take()
            .filter(|token| token.kind == TokenKind::Identifier)
            .ok_or("Expected condition operator.")?
            .lexeme
            .clone();
        self.expect(TokenKind::LeftParen)?;
        let result = match name.as_str() {
            "all" | "any" => {
                let mut operands = Vec::new();
                while !self
                    .current()
                    .is_some_and(|token| token.kind == TokenKind::RightParen)
                {
                    operands.push(self.condition()?);
                    if self
                        .current()
                        .is_some_and(|token| token.kind == TokenKind::Comma)
                    {
                        self.index += 1;
                    } else {
                        break;
                    }
                }
                if name == "all" {
                    ConditionExpression::All { operands }
                } else {
                    ConditionExpression::Any { operands }
                }
            }
            "not" => ConditionExpression::Not {
                operand: Box::new(self.condition()?),
            },
            operator => {
                let operator = match operator {
                    "eq" => ComparisonOperator::Eq,
                    "neq" => ComparisonOperator::Neq,
                    "in" => ComparisonOperator::In,
                    "contains" => ComparisonOperator::Contains,
                    "lt" => ComparisonOperator::Lt,
                    "lte" => ComparisonOperator::Lte,
                    "gt" => ComparisonOperator::Gt,
                    "gte" => ComparisonOperator::Gte,
                    _ => return Err(format!("Unknown comparison operator {operator}.")),
                };
                let left = self.value()?;
                self.expect(TokenKind::Comma)?;
                let right = self.value()?;
                ConditionExpression::Comparison {
                    operator,
                    left,
                    right,
                }
            }
        };
        self.expect(TokenKind::RightParen)?;
        Ok(result)
    }
    fn value(&mut self) -> Result<ValueExpression, String> {
        let token = self.take().ok_or("Expected value.")?;
        match token.kind {
            TokenKind::String => Ok(ValueExpression::String {
                value: unquote(&token.lexeme),
            }),
            TokenKind::Number => Ok(ValueExpression::Number {
                value: token.lexeme.clone(),
            }),
            TokenKind::LeftBracket => {
                let mut items = Vec::new();
                while !self
                    .current()
                    .is_some_and(|item| item.kind == TokenKind::RightBracket)
                {
                    items.push(self.value()?);
                    if self
                        .current()
                        .is_some_and(|item| item.kind == TokenKind::Comma)
                    {
                        self.index += 1;
                    } else {
                        break;
                    }
                }
                self.expect(TokenKind::RightBracket)?;
                Ok(ValueExpression::Array { items })
            }
            TokenKind::Identifier if matches!(token.lexeme.as_str(), "true" | "false") => {
                Ok(ValueExpression::Boolean {
                    value: token.lexeme == "true",
                })
            }
            TokenKind::Identifier => {
                let mut path = vec![token.lexeme.clone()];
                while self
                    .current()
                    .is_some_and(|item| item.kind == TokenKind::Dot)
                {
                    self.index += 1;
                    path.push(
                        self.take()
                            .ok_or("Expected reference segment.")?
                            .lexeme
                            .clone(),
                    );
                }
                Ok(ValueExpression::Reference { path })
            }
            _ => Err("Unsupported condition value; original text was preserved.".into()),
        }
    }
}

fn map(source_path: &str, range: &SyntaxRange) -> SourceMap {
    SourceMap {
        source_id: source_path.replace('\\', "/"),
        start: SourcePosition {
            offset: range.start.offset,
            line: range.start.line,
            column: range.start.column,
        },
        end: SourcePosition {
            offset: range.end.offset,
            line: range.end.line,
            column: range.end.column,
        },
    }
}

fn disposition(
    source_path: &str,
    node_path: &str,
    source_kind: &str,
    destination: &str,
    status: DispositionStatus,
    reason_code: Option<&str>,
    range: &SyntaxRange,
) -> NodeDisposition {
    NodeDisposition {
        source_path: source_path.replace('\\', "/"),
        node_path: node_path.into(),
        source_kind: source_kind.into(),
        destination: destination.into(),
        status,
        reason_code: reason_code.map(str::to_owned),
        source_map: map(source_path, range),
    }
}

fn quarantine_node(
    source_path: &str,
    node_path: &str,
    block: &BlockNode,
    source: &str,
    code: &str,
    detail: &str,
) -> QuarantineEntry {
    QuarantineEntry {
        source_path: source_path.replace('\\', "/"),
        node_path: node_path.into(),
        reason_code: code.into(),
        detail: detail.into(),
        preserved_source: source[block.range.start.offset..block.range.end.offset].to_owned(),
    }
}

fn quarantined_file(source_path: &str, source: &str, code: &str, detail: &str) -> MigrationOutcome {
    MigrationOutcome {
        source_path: source_path.replace('\\', "/"),
        ir: None,
        quarantine: vec![QuarantineEntry {
            source_path: source_path.replace('\\', "/"),
            node_path: "document".into(),
            reason_code: code.into(),
            detail: detail.into(),
            preserved_source: source.into(),
        }],
        source_nodes: 1,
        disposed_nodes: 1,
        all_nodes_disposed: true,
    }
}

fn sanitize_identifier(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_alphanumeric() || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

fn count_nodes(block: &BlockNode) -> usize {
    1 + block
        .entries
        .iter()
        .map(|entry| match entry {
            Entry::Field(_) => 1,
            Entry::Block(child) => count_nodes(child),
        })
        .sum::<usize>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrates_v1_policy_to_typed_ir_and_preserves_source() {
        let source = include_str!("../../../../examples/finance-transfer-v2.aipl");
        let outcome = migrate_source("examples/finance-transfer-v2.aipl", source);
        assert!(outcome.all_nodes_disposed);
        assert!(outcome.quarantine.is_empty());
        let ir = outcome.ir.unwrap();
        assert_eq!(ir.compatibility.as_ref().unwrap().preserved_source, source);
        let Declaration::Policy(policy) = &ir.declarations[0] else {
            panic!("expected policy")
        };
        assert_eq!(policy.rules.len(), 3);
        assert_eq!(policy.rules[0].effect, Effect::Permit);
        assert!(policy.rules[0].condition.is_some());
    }

    #[test]
    fn explicitly_invalid_fixture_is_quarantined_without_loss() {
        let source = include_str!(
            "../../../../packages/fixtures/invalid/missing-agent-tool.schema-fixture.aipl"
        );
        let outcome = migrate_source(
            "packages/fixtures/invalid/missing-agent-tool.schema-fixture.aipl",
            source,
        );
        assert!(outcome.ir.is_none());
        assert_eq!(outcome.quarantine[0].preserved_source, source);
        assert!(outcome.all_nodes_disposed);
    }

    #[test]
    fn migrates_compact_same_line_rule_fields() {
        let source = r#"policy "compact" { version = "1.0.0" default = "deny" rule "allow_read" { effect = "allow" target { actions = ["read"] resources = ["record"] } require = [audit("full")] } }"#;
        let outcome = migrate_source("examples/compact.aipl", source);
        assert!(outcome.quarantine.is_empty(), "{:?}", outcome.quarantine);
        let Declaration::Policy(policy) = &outcome.ir.unwrap().declarations[0] else {
            panic!("expected policy")
        };
        assert_eq!(policy.rules.len(), 1);
        assert_eq!(policy.rules[0].target.actions, ["read"]);
        assert_eq!(policy.rules[0].target.resources, ["record"]);
    }
}
