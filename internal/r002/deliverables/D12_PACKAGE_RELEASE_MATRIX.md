# D12 - Package Release Matrix

All packages are `STAGED`. `STAGED` means locally assembled and verifiable; it does not mean approved, public, free, open source, certified, or production-ready.

| Package | Audience | Owner gate | Legal/IP/security gate | Rights status | Allowed delivery now | Expiry/supersession |
|---|---|---|---|---|---|---|
| P01 Public Intellectual | Public technical audience | OD-16 | mandatory IP/legal and claim review | unresolved | none | supersede on claim, limitation, version, or rights change |
| P02 Founding Reviewer | Named expert | OD-17 + outreach authority | minimum-safe-disclosure | unresolved | none | 30 days after named approval or thesis/evidence change |
| P03 Builder Kit | Named implementer or future public | OD-18 | per-artifact rights and standards/IP review | unresolved | none | any AIPC/AIPL/GIR/protocol/profile change |
| P04 Design Partner | Named organization | OD-19 | contract, rights, data, security | unresolved | none | named evaluation window or binary/protocol supersession |
| P05 Security Evaluation | Named security reviewer | OD-20 | security disclosure and rights | unresolved | none | threat model, corpus, verifier, or limitation change |
| P06 Standards / Community | Approved venue | OD-21 | mandatory IPR and venue policy review | unresolved | none | normative, conformance, versioning, or governance change |
| P07 Enterprise Buyer | Named buyer/prospect | OD-22 | commercial claims, rights, confidentiality, security | unresolved | none | 60 days after approval or claim/limitation change |
| P08 Acquisition / Diligence | Approved acquirer/diligence team | OD-23 | NDA perimeter, counsel, security, privacy | private, blocked | none | recipient/process-specific; withdraw at process close |

## State transitions

Only the owner can authorize a transition:

`STAGED -> APPROVED FOR NAMED RECIPIENT -> APPROVED PUBLIC`

Any state may move to `WITHDRAWN` or `SUPERSEDED`. `APPROVED PUBLIC` is not valid for P08. A package cannot advance while `LICENSE_AND_RIGHTS`, leakage audit, checksum verification, signature authority, or package-specific gates are unresolved.

