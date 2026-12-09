# AIPL 3

AIPL 3 is the policy language of AIPC v3. It keeps the AIPL 2 governance model (constitution,
charter, policy) and the canonical Governance IR, and adds what the v2 runtime could not do:
conditions that are actually evaluated, pattern targets, typed requirements with checkable
meaning, and tests written in the policy file and executed on the production evaluator.

A file opts in with the pragma `aipl 3;` as its first statement. Files without it keep compiling
through the AIPL v1 and AIPL 2 front ends (with the security fixes listed in `AIPC_V3.md`).

## Example

```aipl
aipl 3;
module acme.finance.agents version "3.0.0";

constitution finance_board {
  authority "org:finance-board";
  forbid "payments.*" when context.contains_pii == true because "no PII in payment flows";
}

charter payments_assistant {
  principal "agent:payments-assistant";
  permit ["payments.read", "payments.execute"];
  forbid "payments.cancel_all";
  attribute department = "finance";
}

policy payments {
  default forbid;
  rule execute_small {
    permit "payments.execute" on "payment/*"
      when payload.amount < 10000 and payload.currency in ["BRL", "USD"]
      require audit("full"), evidence("invoice_matched"), max_risk("medium");
  }
  rule execute_large {
    defer "payments.execute" on "payment/*" when payload.amount >= 10000
      require approval("finance_manager", "controller");
  }
}

scenario large_payment_needs_two_people {
  charter payments_assistant;
  action "payments.execute";
  resource "payment/883";
  payload { amount = 50000, currency = "USD" }
  context { contains_pii = false }
  expect defer approval("finance_manager", "controller");
}
```

`examples/v3/finance-agent.aipl` is the complete version. Run its scenarios with
`aipc-cli test examples/v3/finance-agent.aipl` and evaluate one request with
`aipc-cli decide examples/v3/finance-agent.aipl request.json`.

## Grammar

```text
file        := "aipl" "3" ";" module? item*
module      := "module" dotted ("version" STRING)? ";"
item        := constitution | charter | policy | scenario | tool | data
tool        := "tool" IDENT "{" ("actions" patterns ";" | "risk" STRING ";" | "owner" STRING ";")* "}"
data        := "data" IDENT "{" ("resources" patterns ";" | "classification" STRING ";"
             | "owner" STRING ";")* "}"
constitution:= "constitution" IDENT "{" ("authority" STRING ";" | rule)* "}"
charter     := "charter" IDENT "{" charter_stmt* "}"
charter_stmt:= "principal" STRING ";" | "purpose" STRING ";"
             | ("permit" | "forbid") patterns ";" | "attribute" IDENT "=" literal ";"
policy      := "policy" IDENT ("version" STRING)? "{" ("default" "forbid" ";" | rule)* "}"
rule        := "rule" IDENT "{" rule_body "}" | rule_body
rule_body   := effect patterns ("on" patterns)? ("when" expr)?
               ("require" req ("," req)*)? ("because" STRING)? ";"
effect      := "permit" | "forbid" | "defer" | "quarantine"
patterns    := STRING | "[" STRING ("," STRING)* "]"
req         := "approval" "(" STRING ("," STRING)* ")" | "audit" "(" STRING ")"
             | "evidence" "(" STRING ")" | "max_risk" "(" STRING ")"
expr        := and ("or" and)*
and         := unary ("and" unary)*
unary       := "not" unary | "(" expr ")" | value op value
op          := "==" | "!=" | "<" | "<=" | ">" | ">=" | "in" | "contains" | "like"
value       := STRING | NUMBER | "true" | "false" | reference | "[" (value ("," value)*)? "]"
reference   := "action" | ("principal" | "resource" | "context" | "payload") ("." IDENT)+
scenario    := "scenario" IDENT "{" scenario_stmt* "}"
```

Comments: `# …`, `// …`, `/* … */`. Strings support `\"`, `\\`, `\n`, `\t`.

## Semantics

### Targets

Actions and resources are patterns. `*` stands for any run of characters (including `.` and
`/`); there are no other metacharacters. Matching is linear time. A rule without `on` targets
every resource.

### Attributes

| Root | Source | Trust |
|---|---|---|
| `principal.id` | the request principal | verified against the Charter |
| `principal.<attr>` | `attribute` entries of the signed Charter | signed by the issuing authority |
| `resource.id` | the request resource | asserted by the enforcement point (PEP) |
| `resource.<attr>` | `resourceAttributes` of the request | asserted by the PEP, hash-bound into the decision |
| `resource.classification` | the `data` declaration matching the resource, if any | declared in the policy; overrides the PEP |
| `context.<attr>` | `context` of the request | asserted by the PEP, hash-bound into the decision |
| `payload.<attr>` | tool call arguments | hash-bound; enforcement re-checks the payload digest |
| `action` | the request action | |

`actor` and `data` are accepted as AIPL v1 spellings of `principal` and `resource` in conditions
coming from v1 sources.

### Expressions

- A reference that does not resolve, or a comparison between incompatible types, is
  **unknown** (an evaluation error), never `false`.
- `and`, `or` and `not` follow Kleene three-valued logic: `false and unknown = false`,
  `true or unknown = true`, otherwise unknown propagates.
- Equality is defined between values of the same type; numbers compare numerically.
- Ordered comparisons work on numbers, or on two strings of the same built-in ordered enum:
  risk level (`low < medium < high < critical`), data classification
  (`public < internal < confidential < restricted < pii < secret`) and audit level
  (`none < standard < full`). Other strings are not ordered: a lexical order would silently
  depend on spelling and locale.
- `x in [..]`, `list contains x`, `string contains substring`, `string like "glob*"`.

### Inventory

```aipl
tool code_runner { actions "mcp.code.exec"; risk "high"; owner "platform-security"; }
data contracts   { resources "workspace/contracts/*"; classification "confidential"; }
```

`tool` declares the actions a tool exposes and their risk (`low`, `medium`, `high`,
`critical`). `data` declares a set of resources and its classification. Both levels are
mandatory: there is no safe default to assume.

Declarations are checked, not decorative. Each kind of check switches on when the module
declares at least one item of that kind:

| Code | Refused |
|---|---|
| `AIPL3-INVENTORY-ACTION` | A `permit`/`defer` rule, or a Charter `permit`, naming an action no declared tool exposes. Catches typos and tools that were never reviewed. |
| `AIPL3-INVENTORY-RESOURCE` | A `permit`/`defer` rule with an `on` pattern no declared data set covers. |
| `AIPL3-INVENTORY-RISK` | A rule enabling a `critical` tool without `defer` or `require approval(...)`, or enabling a `high`/`critical` tool without `require audit("full")`. |

Restrictive rules are never checked against the inventory: a `forbid "*"` may be as broad as
it likes. Coverage uses a conservative pattern test, so the compiler may ask you to spell a
pattern out, and never accepts one that reaches outside the inventory.

At decision time the declaration is the source of truth for classification. For a resource
matched by one or more `data` declarations, `resource.classification` is the most restricted
declared value; whatever the enforcement point asserted is replaced, and a differing
assertion is recorded as `AIPC-DECISION-CLASSIFICATION-OVERRIDDEN`. Resources outside the
inventory keep relying on the asserted attribute. Data classes are part of the policy's
semantic hash.

### Requirements

| Requirement | Meaning |
|---|---|
| `approval("r1", "r2")` | The rule's outcome is `defer`; any listed role may approve. Not allowed on `forbid`/`quarantine`. |
| `audit("level")` | Audit obligation attached to the decision. |
| `evidence("id")` | Precondition: the rule applies only if `"id" in context.evidence`. Permit rules only. |
| `max_risk("level")` | Precondition: the rule applies only if `context.risk_level <= level`. Permit rules only. |

Preconditions are refused on restrictive rules on purpose: on a `forbid` they would *narrow* the
prohibition, which is the kind of silent widening AIPL exists to prevent. Write an explicit
`when` instead.

### Combining

1. If the action matches a Charter prohibition (of the Charter or any ancestor): **forbid**.
2. If no Charter capability pattern matches the action: **forbid**.
3. Otherwise every rule whose action and resource patterns match is evaluated:
   - condition true → the rule applies;
   - condition false → it does not;
   - condition unknown → it applies if restrictive (`forbid`, `quarantine`, `defer`) and does
     not apply if enabling (`permit`). A missing attribute can therefore never widen access.
4. The applicable rule with the highest rank decides:
   `forbid > quarantine > defer > rate limit > transform > permit`. Approval roles and
   obligations of equally ranked rules are unioned.
5. No applicable rule: **forbid** (`default forbid` is the only default).
6. Permit and transform are then checked against the Charter lineage budgets.

Constitutional rules are copied into every policy of the module, so no policy can be evaluated
without them, and deny-overrides makes a constitutional `forbid` impossible to neutralize.
Charters are capability ceilings, not grants: a charter `permit` never creates a policy permit.

### Scenarios

A scenario names a policy (optional when the module has one), optionally a charter, the
request (`principal`, `action`, `resource`, `context`, `payload`, `resource_attributes`) and the
expected effect, optionally with the expected approvers. Scenarios run the same `authorize`
function as the decision engine. They do not exercise Charter signatures, validity windows or
budgets. Scenarios are not part of the semantic hash.

## Analysis

`aipc-cli witness file.aipl` builds, for every rule, a concrete request that the rule decides and
reports the verdict the evaluator gives it. A rule for which no such request is found is listed
in `unwitnessedRules` with the rules that decided instead (`shadowedBy`); the command exits 1.

`aipc-cli diff before.aipl after.aipl` generates requests from both versions (a satisfying request
per rule, plus the values next to every threshold and set either version mentions), evaluates
them against both, and reports each request whose verdict differs as `widened` (more permissive
effect), `narrowed`, or `obligationsChanged`. Scenarios tell you the cases you thought of still
hold; the diff tells you what else moved.

Both use the production evaluator, so every reported item can be replayed with `aipc-cli decide`.
They are a directed search, not a proof: an empty diff means no difference was found at the
boundaries the policies mention, not that the two policies are equivalent.

## Diagnostics

Every error has a stable code (`AIPL3-…`) and a 1-based line and column. The parser recovers at
statement and block boundaries, so one mistake does not hide the next ones. Expression nesting
is bounded (48 levels at parse time, 64 at evaluation time).
