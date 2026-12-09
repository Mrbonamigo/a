//! Executes AIPL 3 `scenario` blocks against the production evaluator.
//!
//! A scenario runs the same `authorize` function the decision engine runs after Charter
//! verification. What is not exercised here is signature and freshness checking of the Charter
//! (scenarios use the authored, unsigned Charter) and budgets.

use aipl_compiler::v3::{CompiledModule, ScenarioCase};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::eval::EvalContext;
use crate::{DecisionEffect, DecisionPolicy, Obligation, Verdict, authorize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScenarioResult {
    pub id: String,
    pub line: usize,
    pub passed: bool,
    pub expected: String,
    pub actual: Verdict,
    pub detail: Option<String>,
}

fn effect_name(effect: DecisionEffect) -> &'static str {
    match effect {
        DecisionEffect::Permit => "permit",
        DecisionEffect::Forbid => "forbid",
        DecisionEffect::Defer => "defer",
        DecisionEffect::Quarantine => "quarantine",
        DecisionEffect::Transform => "transform",
        DecisionEffect::RateLimited => "rate_limited",
    }
}

pub fn run_scenarios(module: &CompiledModule) -> Result<Vec<ScenarioResult>, String> {
    let policies =
        DecisionPolicy::from_governance_ir(&module.ir).map_err(|error| error.to_string())?;
    module
        .scenarios
        .iter()
        .map(|case| run_one(module, &policies, case))
        .collect()
}

fn run_one(
    module: &CompiledModule,
    policies: &[DecisionPolicy],
    case: &ScenarioCase,
) -> Result<ScenarioResult, String> {
    let policy = policies
        .iter()
        .find(|policy| policy.id == case.policy_id)
        .ok_or_else(|| {
            format!(
                "scenario {} names unknown policy {}",
                case.id, case.policy_id
            )
        })?;
    let charter = case
        .charter_id
        .as_ref()
        .and_then(|id| module.charters.iter().find(|charter| &charter.id == id));
    // Without a charter the scenario tests the policy alone: every action is a capability.
    let wildcard = ["*"];
    let capabilities: Vec<&str> = charter.map_or(wildcard.to_vec(), |charter| {
        charter.capabilities.iter().map(String::as_str).collect()
    });
    let prohibitions: Vec<&str> = charter.map_or(Vec::new(), |charter| {
        charter.prohibitions.iter().map(String::as_str).collect()
    });
    let principal = Value::Object(
        charter
            .map(|charter| charter.attributes.clone().into_iter().collect())
            .unwrap_or_default(),
    );
    let ctx = EvalContext {
        action: &case.action,
        principal_id: &case.principal_id,
        principal: &principal,
        resource_id: &case.resource,
        resource: &case.resource_attributes,
        context: &case.context,
        payload: &case.payload,
    };
    let verdict = authorize(&capabilities, &prohibitions, policy, &ctx);
    let mut passed = effect_name(verdict.effect) == case.expected_effect;
    let mut detail = None;
    if passed && let Some(expected_roles) = &case.expected_approval_roles {
        let actual_roles: Vec<String> = verdict
            .obligations
            .iter()
            .filter_map(|obligation| match obligation {
                Obligation::Approval { roles } => Some(roles.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        let mut expected_sorted = expected_roles.clone();
        expected_sorted.sort();
        let mut actual_sorted = actual_roles.clone();
        actual_sorted.sort();
        if expected_sorted != actual_sorted {
            passed = false;
            detail = Some(format!(
                "expected approvers {expected_roles:?}, got {actual_roles:?}"
            ));
        }
    }
    if !passed && detail.is_none() {
        detail = Some(format!(
            "expected {}, got {} ({})",
            case.expected_effect,
            effect_name(verdict.effect),
            verdict.reason_codes.join(", ")
        ));
    }
    Ok(ScenarioResult {
        id: case.id.clone(),
        line: case.line,
        passed,
        expected: case.expected_effect.clone(),
        actual: verdict,
        detail,
    })
}
