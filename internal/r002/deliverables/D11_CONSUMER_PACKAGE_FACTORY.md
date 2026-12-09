# D11 - Consumer Package Factory

Status: implemented locally. The factory assembles P01-P08 as versioned **STAGED** directories and does not publish, transmit, license, or approve them.

## Factory contract

Source: `factory/package-definitions.json`. Builder: `factory/build-packages.mjs`. Leakage audit: `factory/audit-packages.mjs`. Launcher: `RUN_PACKAGE_FACTORY.cmd`.

For each package the factory:

1. removes only that package's prior generated staging directory;
2. copies explicit allowlisted artifacts from the AIPC workspace;
3. writes audience, purpose, scope, claims, exclusions, limitations, rights status, compatibility, reproducibility, release state, and signature state;
4. produces a file-level SHA-256 manifest and checksum list;
5. runs secret/private-path/diligence leakage rules;
6. leaves release state at `STAGED` and blocks external release while rights or signature authority is unresolved.

## Package families

| ID | Package | Recipient job |
|---|---|---|
| P01 | Public Intellectual Pack | Understand the category and boundaries. |
| P02 | Founding Reviewer Pack | Attack one narrow thesis. |
| P03 | Independent Implementer / Builder Kit | Implement and test a bounded public contract. |
| P04 | Selected Adopter / Design Partner Pack | Evaluate one non-production integration journey. |
| P05 | Security & Assurance Evaluation Pack | Attack trust boundaries and proof sufficiency. |
| P06 | Standards / Community Pack | Discuss one normative interoperability claim. |
| P07 | Enterprise Buyer Pack | Review product, integration, proof, deployment, and limitations. |
| P08 | Strategic Acquisition / Diligence Pack | Conduct owner-approved private strategic diligence. |

## Reproducibility boundary

Package payloads are deterministic copies of exact source bytes plus deterministic control files. `SIGNATURE_STATUS.json` records `NOT_SIGNED` because the owner has not selected an R002 staging/release signing authority. Checksums are complete; external release remains blocked until OD-15 and the package-specific owner/rights gates are closed.

