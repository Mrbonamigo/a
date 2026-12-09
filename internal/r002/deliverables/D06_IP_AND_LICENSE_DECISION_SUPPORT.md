# D06 - IP and License Decision Support

Status: **PRIVATE / NOT LEGAL ADVICE**. No license or publication change is made. Specialist counsel should review patent, trade-secret, trademark, copyright, dependency, and standards-rights questions before first technically revealing publication.

## Declared-license inventory

| Artifact family | Observed declaration | Conflict or gap | Candidate public role | Gate |
|---|---|---|---|---|
| Root TypeScript/JavaScript workspace (`package.json`) | `UNLICENSED` | Explicitly blocks an assumption of open distribution | Mixed; many standard-facing and product artifacts | Owner + legal/IP + artifact-level license decision |
| Rust workspace (`Cargo.toml`) | `Apache-2.0`; member crates inherit workspace license | Conflicts with root `UNLICENSED` at repository level unless distribution perimeter is explicit | Strong candidate for some standard/reference crates | Confirm ownership, notices, dependency obligations, patent impact, and package perimeter |
| .NET Workbench/Observatory projects | No `PackageLicenseExpression` observed in project files | Rights status is not machine-readable at project level | Mainly commercial binaries; selected reference assemblies possible | Treat as closed/controlled until owner and counsel decide |
| Next/web and tool subpackages | No independent license field observed in inspected package manifests | Inherit no safe public permission from root | Product/demo tooling | Keep controlled |
| Specifications, schemas, protocols, corpus, documentation | No single artifact-level license manifest currently governs R002 publication | Copyright ownership and contribution history must be confirmed | Leading standard-facing candidates | Select an explicit license only after IP review |
| Generated release/reference evidence | Signed/checksummed R001 artifacts, not a general public license grant | Integrity does not grant reuse rights | Evidence excerpts and public-safe manifests | Package-specific rights statement |
| Third-party dependencies | Multiple ecosystems; lockfiles do not themselves prove complete notice/obligation closure | Full license/SBOM scan is required per proposed package | Only dependencies actually shipped | Block public/recipient approval until package SBOM and notices pass |

## Dependency-obligation workflow

For each proposed package, generate an exact SBOM from the staged bytes, resolve declared licenses from authoritative package metadata, retain license/notice texts where required, flag copyleft/source-offer/attribution/patent terms, and record unresolved or dual-license choices. Lockfiles are evidence of version selection, not legal clearance.

Until that workflow passes, `LICENSE_AND_RIGHTS` remains `UNRESOLVED - DISTRIBUTION BLOCKED` for every package that includes code or third-party binaries.

## Potential IP exposure register

These are review candidates, not legal conclusions about novelty, ownership, validity, or patentability.

| Candidate | Potential form | Why review before disclosure | Current handling |
|---|---|---|---|
| AIPL multi-representation pipeline and semantic identity | Copyright, trade secret, possible patent review | Lossless authoring plus typed/canonical/portable semantics may encode distinctive methods | Private; standard-facing proposal only |
| Governance IR and semantic-equivalence model | Copyright, trade secret, possible patent/standards-rights review | Core interchange and target-fidelity asset | Private; strongest standards candidate after review |
| Constitution/Charter precedence and non-amplifying delegation | Copyright, trade secret, possible patent review | Distinct institutional-authority method and adversarial handling | Private; protocol candidate |
| Decision/enforcement proof separation with bound hashes and acknowledgement | Copyright, trade secret, possible patent review | Central safety property with external enforcement contract | Private; protocol candidate |
| Claim Ledger / Proof Spine requirement evaluation | Copyright, trade secret, possible patent review | Typed sufficiency, gaps, independence, freshness, and source-to-outcome trace | Split: portable proof may be reference; operating assurance commercial |
| Black-box conformance with bounded signed claims | Copyright and standards strategy | Important to ecosystem trust; may become openly inspectable | Prepare profile/corpus options |
| Self-governance release Charter and bootstrap/custody method | Copyright, trade secret, possible patent review | Links product changes, release authority, provenance, and break-glass | Current reference retained; custody proposal private |
| Product UX, workflows, packaging, recovery, and integration machinery | Copyright and trade secret | High replication cost and operating moat | Commercial/private |
| AIPC, AIPL, Governance IR, Canon, Workbench, Node, Observatory names | Trademark/name screening | Technical identities and potential commercial naming architecture | No rename or filing conclusion; screening required |

## Publication-history questions

Before relying on trade-secret or patent strategy, counsel should reconcile: prior repository visibility; distributed ZIPs and Partner Kits; demonstrations/screenshots; third-party access; publication dates; contributor agreements; prior art in standards and academic work; jurisdiction and filing deadlines; and whether any artifact was already made available without confidentiality terms.

## Opening scenarios

| Scenario | Adoption upside | Exclusivity loss | Buyer implication | Governance burden | Current recommendation |
|---|---|---|---|---|---|
| Closed | Maximum control | Lowest disclosure | Harder independent trust and interoperability | Low public governance; high vendor trust burden | Viable baseline, but weak ecosystem path |
| Spec-open / code-closed | Inspectable meaning; third-party implementation possible | Semantic disclosure | Strong product-vs-standard separation | Versioning, errata, conformance, rights policy | Preferred hypothesis for review |
| Spec + minimal reference open | Faster adoption and credible clean-room path | More implementation disclosure | Keeps production product distinct | Maintainer, security, release, contribution burden | Strong option for verifier/CLI/clean-room subset |
| Open core | Community path plus paid enterprise operations | Boundary can erode; packaging complexity | Familiar commercial model | High governance and edition discipline | Consider only after artifact map and buyer evidence |
| Full source open | Maximum inspectability and contribution potential | Highest operating-product disclosure | Monetization shifts to service/brand/hosting | Very high community and security burden | Not assumed; separate owner decision |

## Rights decision checklist

No artifact moves beyond STAGED until the owner and qualified counsel can answer: ownership; contributor rights; existing license promises; third-party code/data; patent/trade-secret timing; trademark clearance; selected license compatibility; export/sanctions/privacy constraints where applicable; security-sensitive exclusions; standards venue IPR policy; and withdrawal/supersession consequences.

