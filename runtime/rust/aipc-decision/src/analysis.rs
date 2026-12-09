//! Policy analysis on the production evaluator.
//!
//! The v2 analyzer answered "what can this policy do?" from its own model of the rules,
//! so its witnesses described that model. Here every statement is a concrete request
//! together with the verdict [`authorize`] returns for it: the same function the decision
//! engine runs. Probes are *constructed* from the rules' conditions by a small solver, but
//! a probe is only ever a candidate; what is reported is what the evaluator did with it.
//!
//! Consequences worth stating plainly:
//! - a reported witness or behaviour change is real (it can be replayed with
//!   `aipc-cli decide`);
//! - the absence of a finding is not a proof. The probe set covers each rule, the
//!   negation of each rule and the boundaries of its numeric and ordered comparisons, not
//!   the whole request space.

use std::collections::BTreeSet;

use aipl_types::{ComparisonOperator, ConditionExpression, ValueExpression};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::eval::EvalContext;
use crate::{DecisionEffect, DecisionPolicy, DecisionRule, Verdict, authorize};

/// A concrete request used to observe the policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Probe {
    /// Why this probe exists, e.g. `rule payments.execute_small applies`.
    pub origin: String,
    pub action: String,
    pub resource: String,
    pub principal: Value,
    pub resource_attributes: Value,
    pub context: Value,
    pub payload: Value,
}

impl Probe {
    /// Runs the probe on the production evaluator. Charter limits are left wide open
    /// (`*`): the analysis is about what the policy itself allows.
    pub fn verdict(&self, policy: &DecisionPolicy) -> Verdict {
        authorize(
            &["*"],
            &[],
            policy,
            &EvalContext {
                action: &self.action,
                principal_id: "analysis:principal",
                principal: &self.principal,
                resource_id: &self.resource,
                resource: &self.resource_attributes,
                context: &self.context,
                payload: &self.payload,
            },
        )
    }

    fn identity(&self) -> String {
        json!([
            self.action,
            self.resource,
            self.principal,
            self.resource_attributes,
            self.context,
            self.payload
        ])
        .to_string()
    }
}

/// A request the evaluator decides through a given rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleWitness {
    pub rule_id: String,
    /// `None` when no generated probe is decided through this rule: it may be shadowed
    /// by a more restrictive rule or unsatisfiable. Not a proof of unreachability.
    pub probe: Option<Probe>,
    pub verdict: Option<Verdict>,
    /// Rules that decided the probes built for this rule instead of it.
    pub shadowed_by: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyAnalysis {
    pub policy_id: String,
    pub probes: usize,
    pub witnesses: Vec<RuleWitness>,
    /// Rules for which no witness was found.
    pub unwitnessed_rules: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// The new policy is more permissive for this request.
    Widened,
    /// The new policy is more restrictive for this request.
    Narrowed,
    /// Same effect, different obligations (approvers, audit level, ...).
    ObligationsChanged,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BehaviourChange {
    pub kind: ChangeKind,
    pub probe: Probe,
    pub before: Verdict,
    pub after: Verdict,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDiff {
    pub probes: usize,
    pub widened: usize,
    pub narrowed: usize,
    pub obligations_changed: usize,
    pub changes: Vec<BehaviourChange>,
}

/// Finds, for every rule, a request the evaluator decides through it.
pub fn analyze(policy: &DecisionPolicy) -> PolicyAnalysis {
    let mut witnesses = Vec::new();
    let mut total = 0usize;
    for rule in &policy.rules {
        let candidates = probes_for_rule(policy, rule);
        total += candidates.len();
        let mut shadowed_by = BTreeSet::new();
        let mut found = None;
        for probe in candidates {
            let verdict = probe.verdict(policy);
            if verdict.matched_rule_ids.iter().any(|id| id == &rule.id) {
                found = Some((probe, verdict));
                break;
            }
            shadowed_by.extend(verdict.matched_rule_ids);
        }
        let (probe, verdict) = found.unzip();
        witnesses.push(RuleWitness {
            rule_id: rule.id.clone(),
            shadowed_by: if probe.is_some() {
                Vec::new()
            } else {
                shadowed_by.into_iter().collect()
            },
            probe,
            verdict,
        });
    }
    let unwitnessed_rules = witnesses
        .iter()
        .filter(|witness| witness.probe.is_none())
        .map(|witness| witness.rule_id.clone())
        .collect();
    PolicyAnalysis {
        policy_id: policy.id.clone(),
        probes: total,
        witnesses,
        unwitnessed_rules,
    }
}

/// Compares two versions of a policy by behaviour: every probe derived from either
/// version is decided by both, and requests whose verdict differs are reported.
pub fn diff(before: &DecisionPolicy, after: &DecisionPolicy) -> PolicyDiff {
    let mut seen = BTreeSet::new();
    let mut probes = Vec::new();
    for policy in [before, after] {
        for probe in all_probes(policy) {
            if seen.insert(probe.identity()) {
                probes.push(probe);
            }
        }
    }
    let mut changes = Vec::new();
    for probe in &probes {
        let old = probe.verdict(before);
        let new = probe.verdict(after);
        let kind = match permissiveness(new.effect).cmp(&permissiveness(old.effect)) {
            std::cmp::Ordering::Greater => ChangeKind::Widened,
            std::cmp::Ordering::Less => ChangeKind::Narrowed,
            std::cmp::Ordering::Equal if old.obligations != new.obligations => {
                ChangeKind::ObligationsChanged
            }
            std::cmp::Ordering::Equal => continue,
        };
        changes.push(BehaviourChange {
            kind,
            probe: probe.clone(),
            before: old,
            after: new,
        });
    }
    // Widenings first: they are what a reviewer must not miss.
    changes.sort_by_key(|change| match change.kind {
        ChangeKind::Widened => 0,
        ChangeKind::Narrowed => 1,
        ChangeKind::ObligationsChanged => 2,
    });
    let count = |kind| changes.iter().filter(|change| change.kind == kind).count();
    PolicyDiff {
        probes: probes.len(),
        widened: count(ChangeKind::Widened),
        narrowed: count(ChangeKind::Narrowed),
        obligations_changed: count(ChangeKind::ObligationsChanged),
        changes,
    }
}

/// How much a verdict lets through; higher is more permissive.
fn permissiveness(effect: DecisionEffect) -> u8 {
    match effect {
        DecisionEffect::Forbid => 0,
        DecisionEffect::Quarantine => 1,
        DecisionEffect::Defer => 2,
        DecisionEffect::RateLimited => 3,
        DecisionEffect::Transform => 4,
        DecisionEffect::Permit => 5,
    }
}

/// Every probe the analysis derives from `policy`.
pub fn all_probes(policy: &DecisionPolicy) -> Vec<Probe> {
    policy
        .rules
        .iter()
        .flat_map(|rule| probes_for_rule(policy, rule))
        .collect()
}

// ------------------------------------------------------------------ probe construction

/// Attribute assignments under construction, keyed by reference path.
#[derive(Debug, Clone, Default)]
struct Env {
    values: Vec<(Vec<String>, Value)>,
}

impl Env {
    fn get(&self, path: &[String]) -> Option<&Value> {
        self.values
            .iter()
            .find(|(known, _)| known == path)
            .map(|(_, value)| value)
    }

    /// Sets `path` unless it already holds a value; returns whether `value` is in place.
    fn set(&mut self, path: &[String], value: Value) -> bool {
        match self.get(path) {
            Some(existing) => existing == &value,
            None => {
                self.values.push((path.to_vec(), value));
                true
            }
        }
    }

    fn force(&mut self, path: &[String], value: Value) {
        self.values.retain(|(known, _)| known != path);
        self.values.push((path.to_vec(), value));
    }

    fn root(&self, names: &[&str]) -> Value {
        let mut map = Map::new();
        for (path, value) in &self.values {
            if path.len() < 2 || !names.contains(&path[0].as_str()) {
                continue;
            }
            insert_nested(&mut map, &path[1..], value.clone());
        }
        Value::Object(map)
    }

    fn probe(&self, origin: String, action: &str, resource: &str) -> Probe {
        Probe {
            origin,
            action: action.to_owned(),
            resource: resource.to_owned(),
            principal: self.root(&["principal", "actor"]),
            resource_attributes: self.root(&["resource", "data"]),
            context: self.root(&["context"]),
            payload: self.root(&["payload"]),
        }
    }
}

fn insert_nested(map: &mut Map<String, Value>, path: &[String], value: Value) {
    match path {
        [] => {}
        [leaf] => {
            map.insert(leaf.clone(), value);
        }
        [head, rest @ ..] => {
            let child = map
                .entry(head.clone())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Value::Object(child) = child {
                insert_nested(child, rest, value);
            }
        }
    }
}

/// A string matched by `pattern`: every `*` becomes `x`.
fn instance(pattern: &str) -> String {
    pattern.replace('*', "x")
}

fn probes_for_rule(policy: &DecisionPolicy, rule: &DecisionRule) -> Vec<Probe> {
    let action = instance(&rule.action);
    let resource = instance(&rule.resource);
    let mut probes = Vec::new();

    // 1. The rule applies, and rules that would override it do not (best effort).
    let mut applies = Env::default();
    if let Some(condition) = &rule.condition {
        satisfy(condition, true, &mut applies);
    }
    let mut isolated = applies.clone();
    for other in &policy.rules {
        if other.id == rule.id
            || other.outcome.rank() <= rule.outcome.rank()
            || !crate::glob_match(&other.action, &action)
            || !crate::glob_match(&other.resource, &resource)
        {
            continue;
        }
        if let Some(condition) = &other.condition {
            satisfy(condition, false, &mut isolated);
        }
    }
    probes.push(isolated.probe(format!("rule {} applies", rule.id), &action, &resource));
    probes.push(applies.probe(
        format!("rule {} applies (other rules unconstrained)", rule.id),
        &action,
        &resource,
    ));

    if let Some(condition) = &rule.condition {
        // 2. The rule's condition is false.
        let mut negated = Env::default();
        satisfy(condition, false, &mut negated);
        probes.push(negated.probe(
            format!("rule {} does not apply", rule.id),
            &action,
            &resource,
        ));
        // 3. Boundaries of ordered comparisons, starting from the isolated witness.
        for (path, values) in boundaries(condition) {
            for value in values {
                let mut env = isolated.clone();
                env.force(&path, value.clone());
                probes.push(env.probe(
                    format!("rule {} boundary {} = {value}", rule.id, path.join(".")),
                    &action,
                    &resource,
                ));
            }
        }
    }
    // 4. No facts at all: shows what the policy does when the enforcement point is silent.
    probes.push(Env::default().probe(
        format!("rule {} target, no attributes", rule.id),
        &action,
        &resource,
    ));
    probes
}

/// Tries to extend `env` so that `expression` evaluates to `want`. Best effort: existing
/// assignments are never overwritten, so the result must be checked by the evaluator.
fn satisfy(expression: &ConditionExpression, want: bool, env: &mut Env) -> bool {
    match expression {
        ConditionExpression::Not { operand } => satisfy(operand, !want, env),
        ConditionExpression::All { operands } if want => operands
            .iter()
            .fold(true, |ok, operand| satisfy(operand, true, env) && ok),
        ConditionExpression::Any { operands } if !want => operands
            .iter()
            .fold(true, |ok, operand| satisfy(operand, false, env) && ok),
        // One operand is enough: take the first that can be arranged.
        ConditionExpression::All { operands } | ConditionExpression::Any { operands } => {
            operands.iter().any(|operand| {
                let mut trial = env.clone();
                if satisfy(operand, want, &mut trial) {
                    *env = trial;
                    true
                } else {
                    false
                }
            })
        }
        ConditionExpression::Comparison {
            operator,
            left,
            right,
        } => satisfy_comparison(*operator, left, right, want, env),
    }
}

fn literal(value: &ValueExpression, env: &Env) -> Option<Value> {
    match value {
        ValueExpression::String { value } => Some(Value::String(value.clone())),
        ValueExpression::Number { value } => value
            .parse::<i64>()
            .map(Value::from)
            .ok()
            .or_else(|| value.parse::<f64>().ok().map(Value::from)),
        ValueExpression::Boolean { value } => Some(Value::Bool(*value)),
        ValueExpression::Array { items } => items
            .iter()
            .map(|item| literal(item, env))
            .collect::<Option<Vec<_>>>()
            .map(Value::Array),
        ValueExpression::Reference { path } => env.get(path).cloned(),
    }
}

fn reference(value: &ValueExpression) -> Option<&Vec<String>> {
    match value {
        ValueExpression::Reference { path } if path.len() >= 2 => Some(path),
        _ => None,
    }
}

fn satisfy_comparison(
    operator: ComparisonOperator,
    left: &ValueExpression,
    right: &ValueExpression,
    want: bool,
    env: &mut Env,
) -> bool {
    use ComparisonOperator::*;
    // `list contains item`: assign the list on the left from the item on the right.
    if operator == Contains {
        let (Some(path), Some(item)) = (reference(left), literal(right, env)) else {
            return false;
        };
        return match item {
            // String containment: `string contains substring`.
            Value::String(text) if env.get(path).is_some_and(Value::is_string) => {
                env.get(path)
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.contains(&text))
                    == want
            }
            item => env.set(path, if want { json!([item]) } else { json!([]) }),
        };
    }
    // `item in list` with the list as a reference (e.g. `"x" in context.evidence`).
    if operator == In
        && let (Some(item), Some(path)) = (literal(left, env), reference(right))
        && reference(left).is_none()
    {
        return env.set(path, if want { json!([item]) } else { json!([]) });
    }
    // Solve for a reference: the one on the left (the common spelling), unless it already has
    // a value and the right side is a reference that does not, in which case that one is
    // free to move (`payload.expiresAt <= context.deadline` after `expiresAt` was fixed).
    let mirrored = match operator {
        Lt => Gt,
        Lte => Gte,
        Gt => Lt,
        Gte => Lte,
        same => same,
    };
    let left_is_bound = reference(left).is_some_and(|path| env.get(path).is_some());
    let right_is_free = reference(right).is_some_and(|path| env.get(path).is_none());
    let (path, other, operator) = match (reference(left), reference(right)) {
        (Some(_), Some(path)) if left_is_bound && right_is_free => (path, left, mirrored),
        (Some(path), _) => (path, right, operator),
        (None, Some(path)) => (path, left, mirrored),
        (None, None) => return false,
    };
    // Two references and neither has a value yet: give the other side one of a type the
    // operator can work with.
    if let Some(other_path) = reference(other)
        && env.get(other_path).is_none()
    {
        let seed = if matches!(operator, Lt | Lte | Gt | Gte) {
            json!(1000)
        } else {
            json!("a")
        };
        env.set(other_path, seed);
    }
    let Some(target) = literal(other, env) else {
        return false;
    };
    let choice = match (operator, want) {
        (Eq, true) | (Neq, false) => Some(target),
        (Eq, false) | (Neq, true) => Some(different(&target)),
        (In, true) => target.as_array().and_then(|items| items.first().cloned()),
        (In, false) => Some(json!("~not-listed")),
        (Like, true) => target.as_str().map(|pattern| json!(instance(pattern))),
        (Like, false) => Some(json!("~no-match")),
        (Lt, true) | (Gte, false) => neighbour(&target, -1),
        (Gt, true) | (Lte, false) => neighbour(&target, 1),
        (Lte, true) | (Gte, true) | (Lt, false) | (Gt, false) => Some(target),
        (Contains, _) => None,
    };
    choice.is_some_and(|value| env.set(path, value))
}

fn different(value: &Value) -> Value {
    match value {
        Value::Bool(flag) => Value::Bool(!flag),
        Value::Number(_) => neighbour(value, 1).unwrap_or(Value::Null),
        Value::String(text) => match ordered_enum(text) {
            Some(members) => json!(members.iter().find(|m| **m != text.as_str()).unwrap_or(&"")),
            None => json!(format!("~not-{text}")),
        },
        _ => json!("~other"),
    }
}

fn ordered_enum(text: &str) -> Option<&'static [&'static str]> {
    [
        aipl_types::RISK_LEVELS,
        aipl_types::DATA_CLASSIFICATIONS,
        &["none", "standard", "full"],
    ]
    .into_iter()
    .find(|members| members.contains(&text))
}

/// The value one step below (`-1`) or above (`1`) `value` in its order, if it has one.
fn neighbour(value: &Value, step: i64) -> Option<Value> {
    match value {
        Value::Number(number) => match number.as_i64() {
            Some(integer) => integer.checked_add(step).map(Value::from),
            None => number.as_f64().map(|float| json!(float + step as f64)),
        },
        Value::String(text) => {
            let members = ordered_enum(text)?;
            let index = members.iter().position(|member| member == text)? as i64 + step;
            usize::try_from(index)
                .ok()
                .and_then(|index| members.get(index))
                .map(|member| json!(member))
        }
        _ => None,
    }
}

/// For every ordered comparison against a literal: the values just below, at and just
/// above the threshold.
fn boundaries(expression: &ConditionExpression) -> Vec<(Vec<String>, Vec<Value>)> {
    let mut found = Vec::new();
    collect_boundaries(expression, &mut found);
    found
}

fn collect_boundaries(
    expression: &ConditionExpression,
    found: &mut Vec<(Vec<String>, Vec<Value>)>,
) {
    use ComparisonOperator::*;
    match expression {
        ConditionExpression::All { operands } | ConditionExpression::Any { operands } => {
            operands
                .iter()
                .for_each(|operand| collect_boundaries(operand, found));
        }
        ConditionExpression::Not { operand } => collect_boundaries(operand, found),
        ConditionExpression::Comparison {
            operator: Lt | Lte | Gt | Gte,
            left,
            right,
        } => {
            let pair = match (reference(left), reference(right)) {
                (Some(path), None) => Some((path, right)),
                (None, Some(path)) => Some((path, left)),
                _ => None,
            };
            if let Some((path, other)) = pair
                && let Some(threshold) = literal(other, &Env::default())
            {
                let values = [
                    neighbour(&threshold, -1),
                    Some(threshold.clone()),
                    neighbour(&threshold, 1),
                ]
                .into_iter()
                .flatten()
                .collect();
                found.push((path.clone(), values));
            }
        }
        ConditionExpression::Comparison { .. } => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(source: &str) -> DecisionPolicy {
        let module = aipl_compiler::v3::compile_module("analysis.aipl", source).unwrap();
        DecisionPolicy::from_governance_ir(&module.ir)
            .unwrap()
            .remove(0)
    }

    const PAYMENTS: &str = r#"aipl 3;
policy payments {
  rule small {
    permit "pay" on "payment/*" when payload.amount < 10000 and payload.currency in ["BRL", "USD"]
      require audit("full"), evidence("invoice_matched"), max_risk("medium");
  }
  rule large {
    defer "pay" on "payment/*" when payload.amount >= 10000 require approval("manager");
  }
  rule pii { forbid "pay" when context.contains_pii == true; }
  rule fresh { quarantine "pay" when resource.age_days < 7; }
}
"#;

    #[test]
    fn every_rule_gets_a_witness_decided_by_the_real_evaluator() {
        let policy = policy(PAYMENTS);
        let analysis = analyze(&policy);
        assert!(analysis.unwitnessed_rules.is_empty(), "{analysis:#?}");
        for witness in &analysis.witnesses {
            let probe = witness.probe.as_ref().unwrap();
            // Replaying the probe gives the reported verdict, through the reported rule.
            let replayed = probe.verdict(&policy);
            assert_eq!(Some(&replayed), witness.verdict.as_ref());
            assert!(replayed.matched_rule_ids.contains(&witness.rule_id));
        }
        let small = &analysis
            .witnesses
            .iter()
            .find(|w| w.rule_id.ends_with("small"))
            .unwrap();
        assert_eq!(
            small.verdict.as_ref().unwrap().effect,
            DecisionEffect::Permit
        );
        // The witness had to satisfy the lowered preconditions too, not just the `when`.
        let probe = small.probe.as_ref().unwrap();
        assert_eq!(probe.context["evidence"], json!(["invoice_matched"]));
        assert!(probe.payload["amount"].as_i64().unwrap() < 10000);
    }

    /// Conditions that relate two request attributes (an expiry against the clock and a
    /// deadline) are solved too; such a rule must not be reported as dead.
    #[test]
    fn rules_comparing_two_attributes_get_a_witness() {
        let policy = policy(
            r#"aipl 3;
policy p {
  rule window {
    permit "act" when payload.expiresAt > context.now and payload.expiresAt <= context.deadline
      and payload.reviewer != payload.author;
  }
}
"#,
        );
        let analysis = analyze(&policy);
        assert!(analysis.unwitnessed_rules.is_empty(), "{analysis:#?}");
        let probe = analysis.witnesses[0].probe.as_ref().unwrap();
        let expires = probe.payload["expiresAt"].as_i64().unwrap();
        assert!(expires > probe.context["now"].as_i64().unwrap());
        assert!(expires <= probe.context["deadline"].as_i64().unwrap());
    }

    #[test]
    fn shadowed_rule_is_reported_with_what_shadows_it() {
        let policy = policy(
            r#"aipl 3;
policy p {
  rule never { permit "export" when context.approved == true; }
  rule always { forbid "export"; }
}
"#,
        );
        let analysis = analyze(&policy);
        assert_eq!(analysis.unwitnessed_rules, ["p.never"]);
        let never = analysis
            .witnesses
            .iter()
            .find(|w| w.rule_id == "p.never")
            .unwrap();
        assert_eq!(never.shadowed_by, ["p.always"]);
    }

    #[test]
    fn diff_reports_widening_at_the_exact_boundary() {
        let before = policy(PAYMENTS);
        // The limit for unattended payments quietly moves from 10k to 100k.
        let after = policy(
            &PAYMENTS
                .replace("payload.amount < 10000", "payload.amount < 100000")
                .replace("payload.amount >= 10000", "payload.amount >= 100000"),
        );
        let diff = diff(&before, &after);
        assert!(diff.widened > 0, "{diff:#?}");
        // The same edit also narrows, and the analysis says so: payments in the moved range that
        // the unattended rule will not take (no currency stated, or high risk) used to reach a
        // manager and now match nothing, so they are refused.
        for change in diff
            .changes
            .iter()
            .filter(|c| c.kind == ChangeKind::Narrowed)
        {
            let amount = change.probe.payload["amount"].as_i64().unwrap();
            assert!((10000..100000).contains(&amount), "{change:#?}");
            assert_eq!(change.before.effect, DecisionEffect::Defer);
            assert_eq!(change.after.effect, DecisionEffect::Forbid);
        }
        let widened = diff
            .changes
            .iter()
            .find(|c| c.kind == ChangeKind::Widened && c.probe.payload.get("currency").is_some())
            .unwrap();
        assert_eq!(widened.before.effect, DecisionEffect::Defer);
        assert_eq!(widened.after.effect, DecisionEffect::Permit);
        let amount = widened.probe.payload["amount"].as_i64().unwrap();
        assert!((10000..100000).contains(&amount), "{amount}");
        // Every reported change replays.
        for change in &diff.changes {
            assert_eq!(change.probe.verdict(&before), change.before);
            assert_eq!(change.probe.verdict(&after), change.after);
        }
        // A policy does not differ from itself.
        assert!(super::diff(&before, &before).changes.is_empty());
    }

    #[test]
    fn diff_separates_narrowing_and_obligation_changes() {
        let before = policy(PAYMENTS);
        let stricter = policy(&PAYMENTS.replace(
            "rule pii {",
            "rule weekend { forbid \"pay\" when context.weekend == true; }\n  rule pii {",
        ));
        let narrowed = diff(&before, &stricter);
        assert!(
            narrowed.narrowed > 0 && narrowed.widened == 0,
            "{narrowed:#?}"
        );

        let other_approver =
            policy(&PAYMENTS.replace("approval(\"manager\")", "approval(\"controller\")"));
        let obligations = diff(&before, &other_approver);
        assert!(obligations.obligations_changed > 0, "{obligations:#?}");
        assert_eq!((obligations.widened, obligations.narrowed), (0, 0));
    }
}
