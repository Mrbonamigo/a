# AIPC Node threat boundary

The Rust Node owns compilation orchestration, PostgreSQL persistence, artifact registration, sessions, jobs, audit, health, and backup/restore. PostgreSQL is the system of record; content-addressed files are projections tied to database rows.

The loopback HTTP API accepts unauthenticated health only. Compile/persist, policy reads, and jobs require a live bearer session stored as a SHA-256 token hash. Inputs enter SQL through UTF-8 hex decoding, never string interpolation. Restore targets are restricted to the `aipc_e08_restore*` namespace and are removed after verification.

Trust boundaries are: Workbench or CLI to Node IPC/API; Node to PostgreSQL over loopback SCRAM; Node to immutable artifact storage on `G:`; and C consumers to the versioned ABI. Node.js, SQLite, browser secrets, and direct Workbench database access are outside the boundary.
