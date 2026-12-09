//! AIPL 3 rule evaluation: glob matching and condition expressions.
//!
//! This is the single evaluator used by the Node, the CLI simulator and in-language
//! `scenario` checks, so that what is tested is exactly what runs.
//!
//! Semantics (normative, see `docs/language/aipl-3.md`):
//! - A reference that does not resolve, or a comparison between incompatible types, is an
//!   evaluation *error* ("unknown"), never `false`. `and`/`or`/`not` follow Kleene three-valued
//!   logic; an expression that stays unknown is reported to the caller, which fails closed.
//! - Ordered comparisons work on numbers, or on two strings of the same built-in ordered
//!   enumeration (risk level, data classification, audit level). Plain strings are not
//!   ordered: comparing them lexically would silently depend on spelling.
//! - `like` matches a string against a glob where `*` stands for any run of characters.

use aipl_types::{ComparisonOperator, ConditionExpression, ValueExpression};
use serde_json::Value;

/// Built-in ordered enumerations. A value belongs to at most one of them.
const ORDERED_ENUMS: &[(&str, &[&str])] = &[
    ("risk_level", &["low", "medium", "high", "critical"]),
    (
        "data_classification",
        &[
            "public",
            "internal",
            "confidential",
            "restricted",
            "pii",
            "secret",
        ],
    ),
    ("audit_level", &["none", "standard", "full"]),
];

/// Maximum nesting accepted when evaluating a condition, as a guard against hostile IR.
pub const MAX_CONDITION_DEPTH: usize = 64;

/// The attributes a condition may read. Every root is optional.
#[derive(Debug, Clone, Copy)]
pub struct EvalContext<'a> {
    pub action: &'a str,
    pub principal_id: &'a str,
    /// Attributes signed into the principal's Charter (trusted).
    pub principal: &'a Value,
    pub resource_id: &'a str,
    /// Resource attributes asserted by the enforcement point.
    pub resource: &'a Value,
    /// Request context asserted by the enforcement point.
    pub context: &'a Value,
    /// Tool call arguments; hash-bound into the decision envelope.
    pub payload: &'a Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvalError {
    UnresolvedReference(String),
    TypeMismatch(String),
    InvalidLiteral(String),
    TooDeep,
}

impl EvalError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnresolvedReference(_) => "AIPC-EVAL-UNRESOLVED-REFERENCE",
            Self::TypeMismatch(_) => "AIPC-EVAL-TYPE-MISMATCH",
            Self::InvalidLiteral(_) => "AIPC-EVAL-INVALID-LITERAL",
            Self::TooDeep => "AIPC-EVAL-TOO-DEEP",
        }
    }
}

impl std::fmt::Display for EvalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnresolvedReference(path) => write!(f, "reference {path} does not resolve"),
            Self::TypeMismatch(detail) => write!(f, "type mismatch: {detail}"),
            Self::InvalidLiteral(detail) => write!(f, "invalid literal: {detail}"),
            Self::TooDeep => write!(f, "condition nesting exceeds {MAX_CONDITION_DEPTH}"),
        }
    }
}

pub use aipl_types::pattern::{any_match, glob_match, pattern_covers};

pub fn evaluate_condition(
    condition: &ConditionExpression,
    ctx: &EvalContext<'_>,
) -> Result<bool, EvalError> {
    eval(condition, ctx, 0)
}

fn eval(
    condition: &ConditionExpression,
    ctx: &EvalContext<'_>,
    depth: usize,
) -> Result<bool, EvalError> {
    if depth > MAX_CONDITION_DEPTH {
        return Err(EvalError::TooDeep);
    }
    match condition {
        // Three-valued (Kleene) logic: an operand that cannot be evaluated is "unknown".
        // `all` is false as soon as one operand is definitely false and `any` is true as soon
        // as one is definitely true, because the unknown operand cannot change the result.
        // Otherwise an unknown operand makes the whole expression unknown (an error), and the
        // caller fails closed.
        ConditionExpression::All { operands } => {
            let mut first_error = None;
            for operand in operands {
                match eval(operand, ctx, depth + 1) {
                    Ok(false) => return Ok(false),
                    Ok(true) => {}
                    Err(error) => {
                        first_error.get_or_insert(error);
                    }
                }
            }
            first_error.map_or(Ok(true), Err)
        }
        ConditionExpression::Any { operands } => {
            let mut first_error = None;
            for operand in operands {
                match eval(operand, ctx, depth + 1) {
                    Ok(true) => return Ok(true),
                    Ok(false) => {}
                    Err(error) => {
                        first_error.get_or_insert(error);
                    }
                }
            }
            first_error.map_or(Ok(false), Err)
        }
        ConditionExpression::Not { operand } => Ok(!eval(operand, ctx, depth + 1)?),
        ConditionExpression::Comparison {
            operator,
            left,
            right,
        } => {
            let left = resolve(left, ctx, depth + 1)?;
            let right = resolve(right, ctx, depth + 1)?;
            compare(*operator, &left, &right)
        }
    }
}

fn resolve(
    value: &ValueExpression,
    ctx: &EvalContext<'_>,
    depth: usize,
) -> Result<Value, EvalError> {
    if depth > MAX_CONDITION_DEPTH {
        return Err(EvalError::TooDeep);
    }
    match value {
        ValueExpression::String { value } => Ok(Value::String(value.clone())),
        ValueExpression::Boolean { value } => Ok(Value::Bool(*value)),
        ValueExpression::Number { value } => parse_number(value),
        ValueExpression::Array { items } => items
            .iter()
            .map(|item| resolve(item, ctx, depth + 1))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        ValueExpression::Reference { path } => resolve_reference(path, ctx),
    }
}

fn parse_number(raw: &str) -> Result<Value, EvalError> {
    if let Ok(integer) = raw.parse::<i64>() {
        return Ok(Value::from(integer));
    }
    raw.parse::<f64>()
        .ok()
        .filter(|value| value.is_finite())
        .and_then(serde_json::Number::from_f64)
        .map(Value::Number)
        .ok_or_else(|| EvalError::InvalidLiteral(raw.to_owned()))
}

fn resolve_reference(path: &[String], ctx: &EvalContext<'_>) -> Result<Value, EvalError> {
    let unresolved = || EvalError::UnresolvedReference(path.join("."));
    let (root, rest) = path.split_first().ok_or_else(unresolved)?;
    let base: &Value = match root.as_str() {
        "action" if rest.is_empty() => return Ok(Value::String(ctx.action.to_owned())),
        // `actor` and `data` are the AIPL v1 spellings of `principal` and `resource`.
        "principal" | "actor" => {
            if rest.len() == 1 && rest[0] == "id" {
                return Ok(Value::String(ctx.principal_id.to_owned()));
            }
            ctx.principal
        }
        "resource" | "data" => {
            if rest.len() == 1 && rest[0] == "id" {
                return Ok(Value::String(ctx.resource_id.to_owned()));
            }
            ctx.resource
        }
        "context" => ctx.context,
        "payload" => ctx.payload,
        _ => return Err(unresolved()),
    };
    let mut current = base;
    for segment in rest {
        current = match current {
            Value::Object(map) => map.get(segment).ok_or_else(unresolved)?,
            _ => return Err(unresolved()),
        };
    }
    if current.is_null() {
        return Err(unresolved());
    }
    Ok(current.clone())
}

fn compare(operator: ComparisonOperator, left: &Value, right: &Value) -> Result<bool, EvalError> {
    match operator {
        ComparisonOperator::Eq => equal(left, right),
        ComparisonOperator::Neq => equal(left, right).map(|value| !value),
        ComparisonOperator::In => match right {
            Value::Array(items) => {
                for item in items {
                    if equal(left, item)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            other => Err(EvalError::TypeMismatch(format!(
                "`in` needs a list on the right, got {}",
                type_name(other)
            ))),
        },
        ComparisonOperator::Contains => match (left, right) {
            (Value::Array(items), needle) => {
                for item in items {
                    if equal(item, needle)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            (Value::String(haystack), Value::String(needle)) => {
                Ok(haystack.contains(needle.as_str()))
            }
            (l, r) => Err(EvalError::TypeMismatch(format!(
                "`contains` needs list/any or string/string, got {}/{}",
                type_name(l),
                type_name(r)
            ))),
        },
        ComparisonOperator::Like => match (left, right) {
            (Value::String(value), Value::String(pattern)) => Ok(glob_match(pattern, value)),
            (l, r) => Err(EvalError::TypeMismatch(format!(
                "`like` needs string/string, got {}/{}",
                type_name(l),
                type_name(r)
            ))),
        },
        ComparisonOperator::Lt
        | ComparisonOperator::Lte
        | ComparisonOperator::Gt
        | ComparisonOperator::Gte => {
            let ordering = order(left, right)?;
            Ok(match operator {
                ComparisonOperator::Lt => ordering.is_lt(),
                ComparisonOperator::Lte => ordering.is_le(),
                ComparisonOperator::Gt => ordering.is_gt(),
                _ => ordering.is_ge(),
            })
        }
    }
}

/// Equality is defined only between values of the same type (numbers compare numerically).
fn equal(left: &Value, right: &Value) -> Result<bool, EvalError> {
    match (left, right) {
        (Value::Number(_), Value::Number(_)) => Ok(order(left, right)?.is_eq()),
        (Value::String(a), Value::String(b)) => Ok(a == b),
        (Value::Bool(a), Value::Bool(b)) => Ok(a == b),
        (Value::Array(a), Value::Array(b)) => {
            if a.len() != b.len() {
                return Ok(false);
            }
            for (x, y) in a.iter().zip(b) {
                if !equal(x, y)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        (l, r) => Err(EvalError::TypeMismatch(format!(
            "cannot compare {} with {}",
            type_name(l),
            type_name(r)
        ))),
    }
}

fn order(left: &Value, right: &Value) -> Result<std::cmp::Ordering, EvalError> {
    match (left, right) {
        (Value::Number(a), Value::Number(b)) => {
            if let (Some(a), Some(b)) = (a.as_i64(), b.as_i64()) {
                return Ok(a.cmp(&b));
            }
            let (a, b) = (
                a.as_f64()
                    .ok_or_else(|| EvalError::InvalidLiteral(a.to_string()))?,
                b.as_f64()
                    .ok_or_else(|| EvalError::InvalidLiteral(b.to_string()))?,
            );
            a.partial_cmp(&b)
                .ok_or_else(|| EvalError::TypeMismatch("non-finite number".into()))
        }
        (Value::String(a), Value::String(b)) => {
            for (name, values) in ORDERED_ENUMS {
                let rank_a = values.iter().position(|item| item == a);
                let rank_b = values.iter().position(|item| item == b);
                match (rank_a, rank_b) {
                    (Some(x), Some(y)) => return Ok(x.cmp(&y)),
                    (Some(_), None) | (None, Some(_)) => {
                        return Err(EvalError::TypeMismatch(format!(
                            "{a:?} and {b:?} are not both members of ordered enum {name}"
                        )));
                    }
                    (None, None) => {}
                }
            }
            Err(EvalError::TypeMismatch(format!(
                "strings {a:?} and {b:?} have no defined order"
            )))
        }
        (l, r) => Err(EvalError::TypeMismatch(format!(
            "cannot order {} against {}",
            type_name(l),
            type_name(r)
        ))),
    }
}

fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "list",
        Value::Object(_) => "record",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn r(path: &str) -> ValueExpression {
        ValueExpression::Reference {
            path: path.split('.').map(str::to_owned).collect(),
        }
    }
    fn s(value: &str) -> ValueExpression {
        ValueExpression::String {
            value: value.into(),
        }
    }
    fn n(value: &str) -> ValueExpression {
        ValueExpression::Number {
            value: value.into(),
        }
    }
    fn cmp(
        operator: ComparisonOperator,
        left: ValueExpression,
        right: ValueExpression,
    ) -> ConditionExpression {
        ConditionExpression::Comparison {
            operator,
            left,
            right,
        }
    }

    fn with<T>(context: Value, f: impl FnOnce(&EvalContext<'_>) -> T) -> T {
        let principal = json!({"department": "finance", "clearance": "high"});
        let resource = json!({"owner": "agent:a", "classification": "confidential"});
        let payload = json!({"amount": 1500, "currency": "BRL"});
        let ctx = EvalContext {
            action: "invoice.pay",
            principal_id: "agent:a",
            principal: &principal,
            resource_id: "invoice/42",
            resource: &resource,
            context: &context,
            payload: &payload,
        };
        f(&ctx)
    }

    #[test]
    fn numeric_and_enum_ordering() {
        with(json!({"risk_level": "medium"}), |ctx| {
            let c = cmp(ComparisonOperator::Lte, r("context.risk_level"), s("high"));
            assert_eq!(evaluate_condition(&c, ctx), Ok(true));
            let c = cmp(ComparisonOperator::Lt, r("payload.amount"), n("10000"));
            assert_eq!(evaluate_condition(&c, ctx), Ok(true));
            let c = cmp(ComparisonOperator::Gte, r("payload.amount"), n("1500.0"));
            assert_eq!(evaluate_condition(&c, ctx), Ok(true));
        });
    }

    #[test]
    fn plain_strings_are_not_ordered() {
        with(json!({"tier": "gold"}), |ctx| {
            let c = cmp(ComparisonOperator::Lt, r("context.tier"), s("silver"));
            assert!(matches!(
                evaluate_condition(&c, ctx),
                Err(EvalError::TypeMismatch(_))
            ));
            let c = cmp(ComparisonOperator::Lt, s("low"), s("public"));
            assert!(matches!(
                evaluate_condition(&c, ctx),
                Err(EvalError::TypeMismatch(_))
            ));
        });
    }

    #[test]
    fn missing_attribute_is_an_error_not_false() {
        with(json!({}), |ctx| {
            let c = ConditionExpression::Not {
                operand: Box::new(cmp(
                    ComparisonOperator::Eq,
                    r("context.approved"),
                    ValueExpression::Boolean { value: true },
                )),
            };
            // `not missing` must not silently become `true`.
            assert!(matches!(
                evaluate_condition(&c, ctx),
                Err(EvalError::UnresolvedReference(_))
            ));
        });
    }

    #[test]
    fn kleene_logic_short_circuits_only_when_determined() {
        with(json!({"risk_level": "low"}), |ctx| {
            let missing = cmp(ComparisonOperator::Eq, r("context.missing"), s("x"));
            let f = cmp(ComparisonOperator::Eq, r("context.risk_level"), s("high"));
            let t = cmp(ComparisonOperator::Eq, r("context.risk_level"), s("low"));
            let all = ConditionExpression::All {
                operands: vec![missing.clone(), f.clone()],
            };
            assert_eq!(evaluate_condition(&all, ctx), Ok(false));
            let all = ConditionExpression::All {
                operands: vec![missing.clone(), t.clone()],
            };
            assert!(evaluate_condition(&all, ctx).is_err());
            let any = ConditionExpression::Any {
                operands: vec![missing.clone(), t],
            };
            assert_eq!(evaluate_condition(&any, ctx), Ok(true));
            let any = ConditionExpression::Any {
                operands: vec![missing, f],
            };
            assert!(evaluate_condition(&any, ctx).is_err());
        });
    }

    #[test]
    fn identity_roots_and_v1_aliases() {
        with(json!({}), |ctx| {
            let c = cmp(
                ComparisonOperator::Eq,
                r("resource.owner"),
                r("principal.id"),
            );
            assert_eq!(evaluate_condition(&c, ctx), Ok(true));
            let c = cmp(ComparisonOperator::Eq, r("actor.department"), s("finance"));
            assert_eq!(evaluate_condition(&c, ctx), Ok(true));
            let c = cmp(ComparisonOperator::Like, r("resource.id"), s("invoice/*"));
            assert_eq!(evaluate_condition(&c, ctx), Ok(true));
            let c = cmp(
                ComparisonOperator::In,
                r("payload.currency"),
                ValueExpression::Array {
                    items: vec![s("BRL"), s("USD")],
                },
            );
            assert_eq!(evaluate_condition(&c, ctx), Ok(true));
        });
    }

    #[test]
    fn mixed_type_equality_is_an_error() {
        with(json!({"count": "3"}), |ctx| {
            let c = cmp(ComparisonOperator::Eq, r("context.count"), n("3"));
            assert!(matches!(
                evaluate_condition(&c, ctx),
                Err(EvalError::TypeMismatch(_))
            ));
        });
    }
}
