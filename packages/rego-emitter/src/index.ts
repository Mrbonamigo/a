import {
  ConditionExpression,
  NormalizedManifest,
  parseApprovalRequirementSpec,
  Requirement,
  ValueExpression
} from "../../aipl-ast/src";
import {
  AUDIT_LEVEL_RANK,
  DATA_CLASSIFICATION_RANK,
  RISK_LEVEL_RANK
} from "../../policy-semantics/src";

export function emitRego(manifest: NormalizedManifest): string {
  const lines: string[] = [];
  const packageName = `aipc.policy.${sanitizeIdentifier(manifest.policyName)}`;

  lines.push(`package ${packageName}`);
  lines.push("");
  lines.push("import rego.v1");
  lines.push("");
  lines.push(`default allow := ${manifest.defaultEffect === "allow" ? "true" : "false"}`);
  lines.push(`default deny := ${manifest.defaultEffect === "deny" ? "true" : "false"}`);
  lines.push("");
  lines.push(`risk_rank := ${json(RISK_LEVEL_RANK)}`);
  lines.push(`classification_rank := ${json(DATA_CLASSIFICATION_RANK)}`);
  lines.push(`audit_rank := ${json(AUDIT_LEVEL_RANK)}`);
  lines.push("");
  lines.push("has_verified_approval(required_role) if {");
  lines.push("  some a in input.verified_approvals");
  lines.push("  a.role == required_role");
  lines.push("  a.approver_id != input.actor.id");
  lines.push("  a.action == input.action");
  lines.push("  a.resource == input.resource");
  lines.push("  a.expires_at > input.context.server_now_epoch");
  lines.push("}");
  lines.push("");
  lines.push("has_dual_verified_approvals(role_a, role_b) if {");
  lines.push("  some a in input.verified_approvals");
  lines.push("  a.role == role_a");
  lines.push("  a.approver_id != input.actor.id");
  lines.push("  a.action == input.action");
  lines.push("  a.resource == input.resource");
  lines.push("  a.expires_at > input.context.server_now_epoch");
  lines.push("  some b in input.verified_approvals");
  lines.push("  b.role == role_b");
  lines.push("  b.approver_id != input.actor.id");
  lines.push("  b.approver_id != a.approver_id");
  lines.push("  b.action == input.action");
  lines.push("  b.resource == input.resource");
  lines.push("  b.expires_at > input.context.server_now_epoch");
  lines.push("}");
  lines.push("");

  const allowRules = manifest.rules.filter((rule) => rule.effect === "allow");
  const denyRules = manifest.rules.filter((rule) => rule.effect === "deny");

  lines.push("allow if {");
  if (allowRules.length === 0) {
    lines.push("  false");
  } else {
    allowRules.forEach((rule) => {
      lines.push(`  matched_allow[${json(rule.id)}]`);
    });
  }
  lines.push("}");
  lines.push("");

  lines.push("deny if {");
  if (denyRules.length === 0) {
    lines.push("  false");
  } else {
    denyRules.forEach((rule) => {
      lines.push(`  matched_deny[${json(rule.id)}]`);
    });
  }
  lines.push("}");
  lines.push("");

  lines.push("decision := {");
  lines.push("  \"allow\": allow,");
  lines.push("  \"deny\": deny,");
  lines.push("  \"matched_allow\": [id | matched_allow[id]],");
  lines.push("  \"matched_deny\": [id | matched_deny[id]],");
  lines.push(`  "policy": ${json(manifest.policyName)},`);
  lines.push(`  "version": ${json(manifest.version)}`);
  lines.push("}");
  lines.push("");

  for (const rule of allowRules) {
    lines.push(`matched_allow[${json(rule.id)}] if {`);
    emitRuleBody(lines, rule.target.actions, rule.target.resources, rule.when, rule.require);
    lines.push("}");
    lines.push("");
  }

  for (const rule of denyRules) {
    lines.push(`matched_deny[${json(rule.id)}] if {`);
    emitRuleBody(lines, rule.target.actions, rule.target.resources, rule.when, rule.require);
    lines.push("}");
    lines.push("");
  }

  return lines.join("\n");
}

function emitRuleBody(
  lines: string[],
  actions: string[],
  resources: string[],
  when: ConditionExpression | undefined,
  requirements: Requirement[]
): void {
  lines.push(`  input.action in ${json(actions)}`);
  lines.push(`  input.resource in ${json(resources)}`);

  if (when) {
    emitCondition(lines, when, 1);
  }

  for (const requirement of requirements) {
    if (requirement.kind === "approval") {
      const spec = parseApprovalRequirementSpec(requirement.mode);
      const roles = spec.roles.length > 0 ? spec.roles : [requirement.mode];
      if (roles.length === 2) {
        lines.push(`  has_dual_verified_approvals(${json(roles[0])}, ${json(roles[1])})`);
      } else {
        for (const role of roles) {
          lines.push(`  has_verified_approval(${json(role)})`);
        }
      }
    } else if (requirement.kind === "audit") {
      lines.push(`  audit_rank[input.audit.level] >= audit_rank[${json(requirement.level)}]`);
    } else if (requirement.kind === "max_risk") {
      lines.push(`  risk_rank[input.context.risk_level] <= risk_rank[${json(requirement.level)}]`);
    }
  }
}

function emitCondition(lines: string[], expr: ConditionExpression, indentLevel: number): void {
  const indent = "  ".repeat(indentLevel);

  if (expr.kind === "comparison") {
    const left = renderValue(expr.left);
    const right = renderValue(expr.right);
    switch (expr.operator) {
      case "eq":
        lines.push(`${indent}${left} == ${right}`);
        return;
      case "neq":
        lines.push(`${indent}${left} != ${right}`);
        return;
      case "in":
        lines.push(`${indent}${left} in ${right}`);
        return;
      case "contains":
        lines.push(`${indent}${right} in ${left}`);
        return;
      case "lt":
      case "lte":
      case "gt":
      case "gte": {
        const operatorMap = { lt: "<", lte: "<=", gt: ">", gte: ">=" } as const;
        const op = operatorMap[expr.operator];
        if (isReferencePath(expr.left, "context.risk_level") && expr.right.kind === "string") {
          lines.push(`${indent}risk_rank[input.context.risk_level] ${op} risk_rank[${json(expr.right.value)}]`);
          return;
        }
        if (isReferencePath(expr.left, "data.classification") && expr.right.kind === "string") {
          lines.push(`${indent}classification_rank[input.data.classification] ${op} classification_rank[${json(expr.right.value)}]`);
          return;
        }
        if (isReferencePath(expr.left, "audit.level") && expr.right.kind === "string") {
          lines.push(`${indent}audit_rank[input.audit.level] ${op} audit_rank[${json(expr.right.value)}]`);
          return;
        }
        lines.push(`${indent}${left} ${op} ${right}`);
        return;
      }
    }
  }

  if (expr.kind === "not") {
    lines.push(`${indent}not {`);
    emitCondition(lines, expr.operand, indentLevel + 1);
    lines.push(`${indent}}`);
    return;
  }

  if (expr.kind === "all") {
    expr.operands.forEach((operand) => emitCondition(lines, operand, indentLevel));
    return;
  }

  if (expr.kind === "any") {
    lines.push(`${indent}{`);
    expr.operands.forEach((operand) => emitCondition(lines, operand, indentLevel + 1));
    lines.push(`${indent}}`);
    return;
  }
}

function renderValue(value: ValueExpression): string {
  switch (value.kind) {
    case "reference":
      return `input.${value.path.join(".")}`;
    case "string":
      return JSON.stringify(value.value);
    case "number":
      return String(value.value);
    case "boolean":
      return value.value ? "true" : "false";
    case "array":
      return `[${value.items.map(renderValue).join(", ")}]`;
  }
}

function isReferencePath(value: ValueExpression, expectedPath: string): boolean {
  return value.kind === "reference" && value.path.join(".") === expectedPath;
}

function sanitizeIdentifier(value: string): string {
  return value.replace(/[^a-zA-Z0-9_]+/g, "_").replace(/^_+|_+$/g, "").toLowerCase() || "policy";
}

function json<T>(value: T): string {
  return JSON.stringify(value);
}
