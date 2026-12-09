# Artifact store contract

PostgreSQL is authoritative for artifact identity, media type, byte length, ownership through the policy row, and audit linkage. The filesystem under `AIPC_ARTIFACT_ROOT` stores immutable content-addressed bytes named by SHA-256. A file without a matching `aipc.artifacts` row is uncommitted and cannot prove persistence; a database row whose file is missing fails health verification.

Policy source and the complete compile result are stored in PostgreSQL. The artifact file is a portable projection, not a replacement system of record.
