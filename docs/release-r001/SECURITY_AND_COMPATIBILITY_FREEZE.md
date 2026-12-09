# Security and compatibility freeze

Release: AIPC v2 Reference Edition R001, Windows x64.

- Browser boundary: read-only, CSP restricted to self, no embedded connector credentials or private signing key.
- Signing: ECDSA P-256/SHA-256; package contains public verification material only.
- Protocol compatibility: public v2 protocol trees and the R001 conformance corpus are frozen by the release checksums.
- Update policy: atomic sibling staging, retained rollback copy, and explicit data preservation.
- Break-glass and release governance: carried from the green E22 governance release; it cannot grant High-Assurance by self-attestation.
- Disclosure: security reports must identify the affected component, release checksum, reproduction boundary, and whether secrets or privileged mutation are involved.

Any component modification changes the payload checksum set and requires a new signed release manifest. The R001 signature must not be reused.
