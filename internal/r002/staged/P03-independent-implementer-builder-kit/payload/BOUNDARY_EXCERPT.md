# D05 - Distribution Boundary Dossier

Status: **PRIVATE DECISION SUPPORT**. Classification precedes license and publication decisions. Nothing in this dossier changes a repository flag, license, or release channel.

## Classification rules

- **STANDARD-FACING / DISTRIBUTABLE:** meaning or compatibility must be independently inspectable for the stated claim.
- **HYBRID / REFERENCE:** enough implementation to prove and lower adoption friction without transferring the operating product.
- **COMMERCIAL / OPERATING MOAT:** day-to-day operating value, assurance depth, reliability, UX, deployment, integration, and support.
- **PRIVATE / DILIGENCE:** competitive, valuation, buyer-specific, legal, custody, or security-sensitive material.

`DISTRIBUTABLE` is not a license or publication state.

## Artifact-level register

| Artifact | Current role | Independent implementer need | Adopter evaluation need | Reconstruction/IP exposure | Minimum credible surface | Recommendation |
|---|---|---|---|---|---|---|
| AIPL language specification and grammar | STANDARD-FACING candidate | Required to author compatible source | Useful for technical evaluation | Reveals language design, not operating product | Normative syntax, types, errors, versioning | Prepare for legal/IP review; do not publish yet |
| Lossless CST contract | STANDARD-FACING candidate | Required only for compatible editors/round trips | Optional | Reveals fidelity contract | Node kinds, token preservation, round-trip cases | Include in implementer scope when claimed |
| Typed Semantic AST contract | STANDARD-FACING candidate | Required for semantic implementation | Optional | Higher semantic exposure | Closed declarations and invariants | Publish only with complete semantics and rights gate |
| Canonical Form | STANDARD-FACING candidate | Required for stable identity/equivalence claims | Useful | Reveals normalization semantics | Canonicalization rules and fixtures | Strong distribution candidate after IP review |
| Governance IR specification/schema | STANDARD-FACING candidate | Required for cross-implementation interchange | High | Strategic semantic asset; still not product operations | Versioned schema, semantics, hashes, compatibility | Strongest interchange-standard candidate |
| Authority Protocol v2 | STANDARD-FACING candidate | Required for Charter/graph compatibility | High | Reveals authority contracts | Principals, Charters, delegation, revocation | Prepare a bounded public profile |
| Decision and Enforcement Protocol v2 | STANDARD-FACING candidate | Required for PDP/PEP and acknowledgement compatibility | High | Reveals runtime contract, not production reliability | envelopes, hashes, expiry, obligations, acknowledgement | Prepare with negative cases and limitation |
| Evidence Protocol v2 | STANDARD-FACING candidate | Required for portable proof verification | High | Reveals evidence model | envelope, scope, freshness, attestation, claims | Strong trust/adoption candidate |
| Measurement Protocol v2 | STANDARD-FACING candidate | Required for reproducible measures | Medium | Low operating reconstruction risk | inputs, window, coverage, evidence, limitation, state | Distribute with anti-gaming cases |
| Conformance Protocol v2 | STANDARD-FACING candidate | Required for independent claims | High | Low product reconstruction risk | invocation, result, environment, permitted claims | Strong distribution candidate |
| Reason/diagnostic code catalogs | STANDARD-FACING candidate | Required for stable behavior | High | Low | identifiers, meaning, stability policy | Include with protocols |
| Conformance profiles | STANDARD-FACING candidate | Required to bound claims | High | Low | requirement set, permitted claim, expiry | Include only complete profiles |
| Conformance corpus | STANDARD-FACING candidate | Required for reproducible black-box testing | High | Medium semantic disclosure | positive, negative, boundary, adversarial cases | Include corpus subsets matching each profile |
| Standalone verifier and portable proof format | HYBRID / REFERENCE | Required to verify without dashboard trust | High | Moderate; verifier should be simple and separable | verifier CLI, format, fixtures, clean verification | Priority reference artifact |
| Reference CLI/SDK | HYBRID / REFERENCE | Reduces implementation friction | High | Moderate | public contracts only; no private operations | Package per bounded claim |
| Clean-room dummy/adapter | HYBRID / REFERENCE | Proves no private function requirement | Medium | Low | smallest external implementation and instructions | Include in builder kit |
| Target exporters (OPA/Cedar/MCP/Kubernetes) | HYBRID / REFERENCE | Useful for semantic fidelity | High | Medium | mappings, unsupported-semantics failures, fixtures | Distribute selectively by target |
| Playground and selected examples | HYBRID / REFERENCE | Helpful, not normative | High | Low | realistic positive/negative examples | Include only after claim and leakage review |
| AIPC Canon selected public material | HYBRID / REFERENCE | Useful for terminology and requirements | High | Low-to-medium | selected English glossary, requirements, patterns | Compose audience-specific subset |
| Reference Workbench source | COMMERCIAL | Not required for semantic interoperability | Product evaluation can use binaries/screens | High operating-product reconstruction risk | selected binaries, screenshots, manuals | Keep source controlled |
| Workbench binaries | COMMERCIAL distributable under contract | Not required | High for evaluation | Lower source exposure; operational disclosure remains | signed selected binary + exact scope | P04/P07 only after gate |
| Production AIPC Node source/operations | COMMERCIAL | Not required for protocol compatibility | Binary/service evaluation may be needed | High | approved binary, public API, deployment boundary | Keep source controlled |
| Authority Canvas / Scenario Lab / Change Review | COMMERCIAL | Not required | High product value | High UX/workflow exposure | demo path/screens, selected binary | Commercial evaluation packages |
| Enterprise Proof Spine and advanced assurance operations | COMMERCIAL | Portable verifier may be public; operations need not be | High | High moat | bounded review surfaces and proof bundle | Keep operating implementation controlled |
| Observatory advanced operations | COMMERCIAL | Not required | Medium-high | Operational visibility/UX value | read-only demo/snapshot | Controlled buyer package |
| Connectors, HA, TLS, KMS/HSM, WORM, SIEM adapters | COMMERCIAL | Interface contracts may be inspectable | High in pilots | High deployment and integration moat | selected contracts; no secrets or customer specifics | Commercial/contractual gate |
| Installer, update, backup, rollback, air-gap machinery | COMMERCIAL | Not required for standard compatibility | High | High operational know-how | packaged binaries/manuals as needed | Controlled distribution |
| Release evidence and checksums | HYBRID / REFERENCE | Important for provenance | High | Low except sensitive evidence | public-safe manifest, signatures, limitations | Include per package scope |
| Private threat findings and custody details | PRIVATE / DILIGENCE | No | Only named security reviewer | Severe security exposure | redacted conclusions where safe | Never public by default |
| Valuation and buyer-specific analysis | PRIVATE / DILIGENCE | No | Named diligence only | Strategic exposure | approved excerpt only | P08 controlled access |
| Signing keys, credentials, recovery secrets | PRIVATE / CONTROLLED SECRETS | Never | Never | Catastrophic | public keys/verification metadata only | Excluded from all packages |

## Boundary conclusions

1. The best early distribution candidates are protocols, reason codes, bounded profiles/corpus, portable proof format/verifier, and clean-room instructions.
2. Governance IR is the strongest interchange candidate and also the artifact requiring the most careful IP and semantic-completeness review.
3. Reference code should be the minimum required to prove a public contract; reference does not imply the production Workbench or Node source.
4. Product binaries can be distributed to named evaluators under a commercial/contractual gate without opening implementation source.
5. Private diligence material remains separate even when a public package is approved.

## Mechanical release prerequisites

Every artifact crossing a package boundary requires: exact source/version/hash; audience and job-to-be-done; scope and permitted claims; limitations; rights status; dependency obligations; reproducibility; negative perimeter; private exclusion scan; owner state; and supersession/withdrawal rule.

