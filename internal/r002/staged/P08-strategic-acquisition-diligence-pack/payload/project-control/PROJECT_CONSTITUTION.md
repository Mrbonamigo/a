# Project Constitution

AIPC v2 is the reference implementation of Policy-to-Proof Infrastructure and the compiler for agentic authority.

## Non-negotiable architecture

- Products: AIPC Reference Workbench, AIPC Observatory, AIPC Canon, and AIPC Node.
- Experience: Avalonia desktop for Workbench and Avalonia Browser/WebAssembly for Observatory. React, Tauri, Qt, Electron, and WebView are not foundations.
- Core: headless, portable Rust, independent of UI.
- Data: PostgreSQL is the system of record. Local stores are recoverable caches or legacy read-only migration bridges.
- Language: AIPL 2 separates Author Form, lossless CST, typed Semantic AST, Canonical Form, and Governance IR.
- Evidence: Authority, Enforcement, and Assurance planes remain distinct. A component cannot be the sole verifier of its own enforcement.
- Localization: PT-BR and EN-US are architectural capabilities. Stable technical identifiers and established technical vocabulary remain in English.
- Validation: no ritual rebuilds. Frozen-green evidence is reused by checksum.

## Product behavior

- No authority is implicit.
- No delegation amplifies the delegator's effective authority.
- No consequential action lacks explicit limits, expiry, revocation, evidence, and redress behavior.
- Unknown or unproven never appears as verified.
- No placeholder, decorative action, fake metric, hardcoded demo claim, or silent semantic loss may ship.
- Private valuation, competitive, and buyer-specific material stays isolated from operational and public products.

## Completion rule

Only end-to-end, exportable, defensible evidence can close a capability or stage. Marketing language never substitutes for proof.

