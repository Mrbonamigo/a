# D13 - Package Leakage Audit

The repeatable audit runs after every package build and emits `evidence/PACKAGE_LEAKAGE_AUDIT.json` plus a `PRIVATE_EXCLUSION_CHECK.json` inside each package.

## Blocking checks

- private-key, credential, `.env`, recovery-secret, or secret-like filenames;
- private-key blocks and credential assignment patterns in readable files;
- valuation, private-competitive, and buyer-room path markers in P01-P07;
- valuation/private-diligence filenames outside P08;
- missing mandatory package control files;
- invalid, missing, escaping, or mismatched checksum targets;
- any external release state other than `STAGED` in the R002 factory definitions;
- absent rights or signature block where those gates remain unresolved.

## Deliberate limits

Pattern scanning cannot prove absence of every secret, personal datum, contractual restriction, unpublished vulnerability, or semantic disclosure. Before any external delivery, a human reviewer must inspect the exact staged bytes for audience necessity, minimization, current role/identity information, legal rights, data handling, and claim discipline.

## Pass meaning

`PASS` means the package passed the defined mechanical checks. It does not authorize delivery and is not a security certification.

