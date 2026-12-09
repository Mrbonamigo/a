# Legacy AIPL 1 fixtures

These six files exist so the legacy parser and the v1 migrator keep something to read.
They are not examples to learn from:

- they are one template with the names swapped (same two rules, same metadata);
- the `deny_untrusted_*` rule targets a resource called `untrusted_gateway`, which no
  real request uses, so it never matches and the refusal comes from the default deny.

Current examples, each with scenarios, are in [`examples/v3/`](../v3/).
