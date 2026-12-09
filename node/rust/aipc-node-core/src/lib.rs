use std::{
    collections::BTreeSet,
    env, fmt, fs,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};

mod pg;
pub use pg::{DbTlsMode, is_loopback};

use aipc_authority::{
    AuthorityGraph, AuthorityTrustStore, CharterEnvelope, ConstitutionAuthorityPolicy,
    RevocationRecord, VerificationResult, apply_revocation, verify_charter_chain,
};
use aipc_decision::{
    BudgetCheck, DecisionCorrectnessProof, DecisionEnvelope, DecisionPolicy, Obligation,
};
use aipc_enforcement::EnforcementResult;
use aipc_evidence::{
    AttestationEnvelope, ClaimRecord, EvidenceEnvelope, EvidenceLedger, LedgerCheckpoint,
    LedgerEntry, ProofBundle, ProofBundleVerification, VerifierTrustStore,
};
use aipc_measurement::{AssuranceMeasureBinding, MeasureReport, TelemetryEvent};
use aipc_protocol::{CompileRequest, CompileResult};
use aipl_ir::sha256_digest;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub db_host: String,
    pub db_port: u16,
    pub db_name: String,
    pub db_user: String,
    pub db_password: String,
    pub db_admin_user: Option<String>,
    pub db_admin_password: Option<String>,
    /// Transport protection for the database connection (`AIPC_DB_SSLMODE`).
    pub db_tls: DbTlsMode,
    /// PEM bundle of trusted roots for `verify-full` (`AIPC_DB_SSLROOTCERT`); WebPKI roots otherwise.
    pub db_root_cert: Option<PathBuf>,
    /// Maximum runtime connections held by the node (`AIPC_DB_POOL_SIZE`, default 8).
    pub db_pool_size: usize,
    /// Directory of `pg_dump`/`pg_restore`, needed only by `backup-verify`.
    pub pg_bin: Option<PathBuf>,
    pub artifact_root: PathBuf,
    pub bind: String,
    /// Constitution applied to every Charter; its trust store comes from AIPC_AUTHORITY_TRUST_FILE.
    pub constitution: ConstitutionAuthorityPolicy,
    /// Public verifier keys loaded from `AIPC_VERIFIER_TRUST_FILE` (public keys only; never private keys).
    pub verifier_trust: VerifierTrustStore,
    /// Optional external ledger anchor and its public checkpoint trust store (`AIPC_LEDGER_ANCHOR_FILE` + `AIPC_CHECKPOINT_TRUST_FILE`).
    pub ledger_anchor: Option<(LedgerCheckpoint, VerifierTrustStore)>,
}

/// Resolves the base data directory from `AIPC_DATA_DIR`, defaulting to relative `data`.
pub fn resolve_data_dir() -> PathBuf {
    optional("AIPC_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("data"))
}

impl NodeConfig {
    pub fn from_env() -> Result<Self, NodeError> {
        let db_host = required("AIPC_DB_HOST")?;
        let db_tls = DbTlsMode::resolve(optional("AIPC_DB_SSLMODE").as_deref(), &db_host)?;
        let db_pool_size = match optional("AIPC_DB_POOL_SIZE") {
            Some(value) => value
                .parse::<usize>()
                .ok()
                .filter(|size| (1..=256).contains(size))
                .ok_or_else(|| {
                    NodeError::Config("AIPC_DB_POOL_SIZE must be an integer in 1..=256".into())
                })?,
            None => 8,
        };
        Ok(Self {
            db_host,
            db_port: required("AIPC_DB_PORT")?
                .parse()
                .map_err(|_| NodeError::Config("AIPC_DB_PORT must be an integer".into()))?,
            db_name: required("AIPC_DB_NAME")?,
            db_user: required("AIPC_DB_USER")?,
            db_password: required("AIPC_DB_PASSWORD")?,
            db_admin_user: optional("AIPC_DB_ADMIN_USER"),
            db_admin_password: optional("AIPC_DB_ADMIN_PASSWORD"),
            db_tls,
            db_root_cert: optional("AIPC_DB_SSLROOTCERT").map(PathBuf::from),
            db_pool_size,
            pg_bin: optional("AIPC_PG_BIN").map(PathBuf::from),
            artifact_root: optional("AIPC_ARTIFACT_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(|| resolve_data_dir().join("artifacts")),
            bind: optional("AIPC_NODE_BIND").unwrap_or_else(|| "127.0.0.1:48721".into()),
            constitution: ConstitutionAuthorityPolicy {
                trusted_authorities: load_authority_trust(Path::new(&required(
                    "AIPC_AUTHORITY_TRUST_FILE",
                )?))?,
                ..ConstitutionAuthorityPolicy::default()
            },
            verifier_trust: match optional("AIPC_VERIFIER_TRUST_FILE") {
                Some(path) => load_verifier_trust(Path::new(&path))?,
                None => VerifierTrustStore::default(),
            },
            ledger_anchor: load_optional_ledger_anchor()?,
        })
    }

    /// Returns explicit administrative credentials, required only for `db-migrate` and `backup-verify`.
    pub fn admin_credentials(&self) -> Result<(&str, &str), NodeError> {
        let user = self.db_admin_user.as_deref().ok_or_else(|| {
            NodeError::Config(
                "AIPC_DB_ADMIN_USER is required for administrative commands (db-migrate, backup-verify)".into(),
            )
        })?;
        let password = self.db_admin_password.as_deref().ok_or_else(|| {
            NodeError::Config(
                "AIPC_DB_ADMIN_PASSWORD is required for administrative commands (db-migrate, backup-verify)".into(),
            )
        })?;
        Ok((user, password))
    }

    /// Resolves a PostgreSQL client executable under `AIPC_PG_BIN`, or falls back to `PATH`.
    pub fn pg_executable(&self, name: &str) -> PathBuf {
        let binary = if cfg!(windows) && !name.ends_with(".exe") {
            format!("{name}.exe")
        } else {
            name.to_owned()
        };
        match &self.pg_bin {
            Some(dir) => dir.join(binary),
            None => PathBuf::from(binary),
        }
    }
}

/// Reads the public authority keys the node trusts. The file holds public keys only.
pub fn load_authority_trust(path: &Path) -> Result<AuthorityTrustStore, NodeError> {
    let text = fs::read_to_string(path).map_err(|error| {
        NodeError::Config(format!(
            "cannot read authority trust file {}: {error}",
            path.display()
        ))
    })?;
    let store: AuthorityTrustStore = serde_json::from_str(&text)
        .map_err(|error| NodeError::Config(format!("invalid authority trust file: {error}")))?;
    if store.keys.is_empty() {
        return Err(NodeError::Config(
            "authority trust file declares no keys; every Charter would be refused".into(),
        ));
    }
    Ok(store)
}

/// Reads public verifier or checkpoint custody keys. Rejects private fields (`deny_unknown_fields`),
/// empty key sets, and any symmetric `hmac*` algorithm.
pub fn load_verifier_trust(path: &Path) -> Result<VerifierTrustStore, NodeError> {
    let text = fs::read_to_string(path).map_err(|error| {
        NodeError::Config(format!(
            "cannot read verifier trust file {}: {error}",
            path.display()
        ))
    })?;
    let store: VerifierTrustStore = serde_json::from_str(&text)
        .map_err(|error| NodeError::Config(format!("invalid verifier trust file: {error}")))?;
    store
        .validate_public_only()
        .map_err(|error| NodeError::Config(format!("invalid verifier trust store: {error}")))?;
    Ok(store)
}

/// Reads an externally signed ledger checkpoint anchor (`aipc.ledger-checkpoint.v2`).
pub fn load_ledger_anchor(path: &Path) -> Result<LedgerCheckpoint, NodeError> {
    let text = fs::read_to_string(path).map_err(|error| {
        NodeError::Config(format!(
            "cannot read ledger anchor file {}: {error}",
            path.display()
        ))
    })?;
    let checkpoint: LedgerCheckpoint = serde_json::from_str(&text)
        .map_err(|error| NodeError::Config(format!("invalid ledger anchor file: {error}")))?;
    if checkpoint.schema_version != aipc_evidence::LEDGER_CHECKPOINT_SCHEMA_VERSION {
        return Err(NodeError::Config(format!(
            "unsupported ledger anchor schemaVersion: {}",
            checkpoint.schema_version
        )));
    }
    Ok(checkpoint)
}

fn load_optional_ledger_anchor() -> Result<Option<(LedgerCheckpoint, VerifierTrustStore)>, NodeError>
{
    match (
        optional("AIPC_LEDGER_ANCHOR_FILE"),
        optional("AIPC_CHECKPOINT_TRUST_FILE"),
    ) {
        (None, None) => Ok(None),
        (Some(anchor_path), Some(trust_path)) => Ok(Some((
            load_ledger_anchor(Path::new(&anchor_path))?,
            load_verifier_trust(Path::new(&trust_path))?,
        ))),
        _ => Err(NodeError::Config(
            "AIPC_LEDGER_ANCHOR_FILE and AIPC_CHECKPOINT_TRUST_FILE must both be set together"
                .into(),
        )),
    }
}

fn required(name: &str) -> Result<String, NodeError> {
    env::var(name).map_err(|_| NodeError::Config(format!("{name} is required")))
}

fn optional(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.trim().is_empty())
}

#[derive(Debug)]
pub enum NodeError {
    Config(String),
    Io(String),
    Database(String),
    Contract(String),
    Conflict(String),
}

impl fmt::Display for NodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(value) => write!(formatter, "configuration error: {value}"),
            Self::Io(value) => write!(formatter, "I/O error: {value}"),
            Self::Database(value) => write!(formatter, "PostgreSQL error: {value}"),
            Self::Contract(value) => write!(formatter, "contract error: {value}"),
            Self::Conflict(value) => write!(formatter, "conflict error: {value}"),
        }
    }
}

pub const VALID_ROLES: &[&str] = &[
    "agent",
    "enforcement_gateway",
    "charter_authority",
    "policy_admin",
    "independent_verifier",
    "auditor",
    "operator",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatedSession {
    pub principal_id: String,
    pub roles: BTreeSet<String>,
}

impl AuthenticatedSession {
    pub fn has_role(&self, role: &str) -> bool {
        self.roles.contains(role)
    }

    pub fn has_any_role(&self, allowed: &[&str]) -> bool {
        allowed.iter().any(|role| self.roles.contains(*role))
    }
}

impl std::error::Error for NodeError {}

impl From<std::io::Error> for NodeError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationReport {
    pub applied: Vec<String>,
    pub skipped: Vec<String>,
    pub checksum_failures: Vec<String>,
    pub gate_satisfied: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedPolicy {
    pub database_id: i64,
    pub source_fingerprint: String,
    pub artifact_sha256: String,
    pub artifact_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthReport {
    pub status: String,
    pub database: String,
    pub database_authoritative: bool,
    pub policy_count: i64,
    pub artifact_count: i64,
    pub queued_jobs: i64,
    pub broken_artifact_links: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupRestoreReport {
    pub backup_path: String,
    pub backup_bytes: u64,
    pub source_policy_count: i64,
    pub restored_policy_count: i64,
    pub temporary_database_removed: bool,
    pub gate_satisfied: bool,
}

#[derive(Clone)]
pub struct PostgresStore {
    config: NodeConfig,
    pool: Arc<pg::Pool>,
}

impl fmt::Debug for PostgresStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PostgresStore")
            .field("host", &self.config.db_host)
            .field("database", &self.config.db_name)
            .field("tls", &self.config.db_tls)
            .finish_non_exhaustive()
    }
}

impl PostgresStore {
    /// Opens the store. Connections are established lazily by the pool, so a node can
    /// start before its database is reachable; `health` reports the actual state.
    pub fn new(config: NodeConfig) -> Result<Self, NodeError> {
        if config.db_tls == DbTlsMode::DisableInsecure {
            eprintln!(
                "warning: AIPC_DB_SSLMODE=disable-insecure sends database credentials to {} in plaintext",
                config.db_host
            );
        }
        fs::create_dir_all(&config.artifact_root)?;
        let pool = Arc::new(pg::Pool::new(&config));
        Ok(Self { config, pool })
    }

    pub fn migrate(&self, directory: &Path) -> Result<MigrationReport, NodeError> {
        let mut admin = self.admin_client(&self.config.db_name)?;
        let mut files: Vec<PathBuf> = fs::read_dir(directory)?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|value| value == "sql"))
            .collect();
        files.sort();
        let mut report = MigrationReport {
            applied: vec![],
            skipped: vec![],
            checksum_failures: vec![],
            gate_satisfied: false,
        };
        for path in files {
            let version = path
                .file_stem()
                .and_then(|value| value.to_str())
                .ok_or_else(|| NodeError::Contract("migration filename must be UTF-8".into()))?;
            let sql = fs::read_to_string(&path)?;
            let checksum = sha256_digest(sql.as_bytes());
            let table_exists = admin_script(
                &mut admin,
                "SELECT to_regclass('aipc.schema_migrations') IS NOT NULL;",
            )? == "t";
            if table_exists {
                let existing = admin_script(
                    &mut admin,
                    &format!(
                        "SELECT checksum_sha256 FROM aipc.schema_migrations WHERE version={};",
                        sql_text(version)
                    ),
                )?;
                if existing == checksum {
                    report.skipped.push(version.into());
                    continue;
                }
                if !existing.is_empty() {
                    report.checksum_failures.push(version.into());
                    continue;
                }
            }
            let transaction = format!(
                "BEGIN;\n{sql}\nINSERT INTO aipc.schema_migrations(version,checksum_sha256) VALUES ({},{}) ON CONFLICT (version) DO NOTHING;\nCOMMIT;",
                sql_text(version),
                sql_text(&checksum)
            );
            admin_script(&mut admin, &transaction)?;
            report.applied.push(version.into());
        }
        report.gate_satisfied = report.checksum_failures.is_empty();
        Ok(report)
    }

    pub fn persist_compilation(
        &self,
        request: &CompileRequest,
        result: &CompileResult,
    ) -> Result<PersistedPolicy, NodeError> {
        if !result.ok {
            return Err(NodeError::Contract(
                "refusing to persist a failed compilation".into(),
            ));
        }
        let lowered_policies = if aipl_compiler::supports_decision_lowering(&request.source) {
            let ir = aipl_compiler::compile_to_governance_ir(&request.source_name, &request.source)
                .map_err(NodeError::Contract)?;
            DecisionPolicy::from_governance_ir(&ir)
                .map_err(|error| NodeError::Contract(error.to_string()))?
        } else {
            Vec::new()
        };
        let result_json = serde_json::to_string(result)
            .map_err(|error| NodeError::Contract(error.to_string()))?;
        let artifact_sha256 = sha256_digest(result_json.as_bytes());
        let artifact_path = self
            .config
            .artifact_root
            .join(format!("{artifact_sha256}.compile-result.json"));
        if artifact_path.exists() {
            let existing = fs::read(&artifact_path)?;
            if sha256_digest(&existing) != artifact_sha256 {
                return Err(NodeError::Contract(
                    "content-addressed artifact mismatch".into(),
                ));
            }
        } else {
            let temporary = artifact_path.with_extension("tmp");
            fs::write(&temporary, result_json.as_bytes())?;
            fs::rename(&temporary, &artifact_path)?;
        }
        let mut policy_sql = String::new();
        for policy in &lowered_policies {
            let policy_json = serde_json::to_string(policy)
                .map_err(|error| NodeError::Contract(error.to_string()))?;
            let rules_sha256 = policy.compute_semantic_hash();
            policy_sql.push_str(&format!(
                "\nINSERT INTO aipc.decision_policies(policy_id,source_fingerprint,semantic_hash,rules_sha256,policy,registered_by) VALUES ({},{},{},{},{}::jsonb,'aipc-compiler') ON CONFLICT (policy_id) DO UPDATE SET source_fingerprint=EXCLUDED.source_fingerprint, semantic_hash=EXCLUDED.semantic_hash, rules_sha256=EXCLUDED.rules_sha256, policy=EXCLUDED.policy, registered_by=EXCLUDED.registered_by, registered_at=clock_timestamp();",
                sql_text(&policy.id),
                sql_text(&result.source_fingerprint),
                sql_text(&policy.semantic_hash),
                sql_text(&rules_sha256),
                sql_text(&policy_json),
            ));
        }
        let sql = format!(
            "BEGIN;\nINSERT INTO aipc.artifacts(sha256,media_type,storage_path,byte_length) VALUES ({},{},{},{}) ON CONFLICT (sha256) DO NOTHING;\nINSERT INTO aipc.policies(source_fingerprint,source_name,source_text,locale,compile_result,artifact_sha256) VALUES ({},{},{},{},{}::jsonb,{}) ON CONFLICT (source_fingerprint) DO UPDATE SET compile_result=EXCLUDED.compile_result, artifact_sha256=EXCLUDED.artifact_sha256 RETURNING id;{policy_sql}\nINSERT INTO aipc.audit_events(event_type,actor_id,subject_id,payload) VALUES ('policy.persisted','aipc-node',{},jsonb_build_object('artifactSha256',{}));\nCOMMIT;",
            sql_text(&artifact_sha256),
            sql_text("application/vnd.aipc.compile-result+json"),
            sql_text(&artifact_path.to_string_lossy()),
            result_json.len(),
            sql_text(&result.source_fingerprint),
            sql_text(&request.source_name),
            sql_text(&request.source),
            sql_text(&request.locale),
            sql_text(&result_json),
            sql_text(&artifact_sha256),
            sql_text(&result.source_fingerprint),
            sql_text(&artifact_sha256)
        );
        let output = self.psql(&sql)?;
        let database_id = output
            .lines()
            .find_map(|line| line.trim().parse::<i64>().ok())
            .ok_or_else(|| NodeError::Database("persist did not return a policy id".into()))?;
        Ok(PersistedPolicy {
            database_id,
            source_fingerprint: result.source_fingerprint.clone(),
            artifact_sha256,
            artifact_path: artifact_path.to_string_lossy().replace('\\', "/"),
        })
    }

    pub fn register_decision_policy(
        &self,
        policy: &DecisionPolicy,
        source_fingerprint: Option<&str>,
        registered_by: &str,
    ) -> Result<(), NodeError> {
        if policy.id.trim().is_empty() || !policy.semantic_hash.starts_with("sha256:") {
            return Err(NodeError::Contract(
                "decision policy requires non-empty id and sha256 semanticHash".into(),
            ));
        }
        let policy_json = serde_json::to_string(policy)
            .map_err(|error| NodeError::Contract(error.to_string()))?;
        let rules_sha256 = policy.compute_semantic_hash();
        let fp_sql = source_fingerprint
            .map(sql_text)
            .unwrap_or_else(|| "NULL".into());
        self.psql(&format!(
            "BEGIN; INSERT INTO aipc.decision_policies(policy_id,source_fingerprint,semantic_hash,rules_sha256,policy,registered_by) VALUES ({},{},{},{},{}::jsonb,{}) ON CONFLICT (policy_id) DO UPDATE SET source_fingerprint=EXCLUDED.source_fingerprint, semantic_hash=EXCLUDED.semantic_hash, rules_sha256=EXCLUDED.rules_sha256, policy=EXCLUDED.policy, registered_by=EXCLUDED.registered_by, registered_at=clock_timestamp(); INSERT INTO aipc.audit_events(event_type,actor_id,subject_id,payload) VALUES ('policy.decision_policy_registered',{},{},jsonb_build_object('semanticHash',{},'rulesSha256',{})); COMMIT;",
            sql_text(&policy.id),
            fp_sql,
            sql_text(&policy.semantic_hash),
            sql_text(&rules_sha256),
            sql_text(&policy_json),
            sql_text(registered_by),
            sql_text(registered_by),
            sql_text(&policy.id),
            sql_text(&policy.semantic_hash),
            sql_text(&rules_sha256),
        ))?;
        Ok(())
    }

    pub fn fetch_decision_policy(
        &self,
        policy_id: &str,
    ) -> Result<Option<DecisionPolicy>, NodeError> {
        let row = self.psql(&format!(
            "SELECT semantic_hash || '|' || rules_sha256 || '|' || policy::text FROM aipc.decision_policies WHERE policy_id={};",
            sql_text(policy_id)
        ))?;
        if row.is_empty() {
            return Ok(None);
        }
        let mut parts = row.splitn(3, '|');
        let stored_semantic = parts
            .next()
            .ok_or_else(|| NodeError::Database("missing semantic_hash".into()))?;
        let stored_rules_sha = parts
            .next()
            .ok_or_else(|| NodeError::Database("missing rules_sha256".into()))?;
        let policy_json = parts
            .next()
            .ok_or_else(|| NodeError::Database("missing policy json".into()))?;
        let policy: DecisionPolicy = serde_json::from_str(policy_json)
            .map_err(|error| NodeError::Contract(error.to_string()))?;
        if policy.semantic_hash != stored_semantic
            || policy.compute_semantic_hash() != stored_rules_sha
        {
            return Err(NodeError::Contract(
                "decision policy integrity hash mismatch".into(),
            ));
        }
        Ok(Some(policy))
    }

    pub fn health(&self) -> Result<HealthReport, NodeError> {
        let output = self.psql(
            "SELECT current_database(), (SELECT count(*) FROM aipc.policies), (SELECT count(*) FROM aipc.artifacts), (SELECT count(*) FROM aipc.jobs WHERE status='queued'), (SELECT count(*) FROM aipc.policies p LEFT JOIN aipc.artifacts a ON a.sha256=p.artifact_sha256 WHERE a.sha256 IS NULL);",
        )?;
        let values: Vec<&str> = output.split('|').collect();
        if values.len() != 5 {
            return Err(NodeError::Database(format!(
                "unexpected health row: {output}"
            )));
        }
        Ok(HealthReport {
            status: "ready".into(),
            database: values[0].into(),
            database_authoritative: true,
            policy_count: parse_i64(values[1])?,
            artifact_count: parse_i64(values[2])?,
            queued_jobs: parse_i64(values[3])?,
            broken_artifact_links: parse_i64(values[4])?,
        })
    }

    pub fn fetch_policy_compile_result(
        &self,
        fingerprint: &str,
    ) -> Result<Option<String>, NodeError> {
        let value = self.psql(&format!(
            "SELECT compile_result::text FROM aipc.policies WHERE source_fingerprint={};",
            sql_text(fingerprint)
        ))?;
        Ok((!value.is_empty()).then_some(value))
    }

    pub fn fetch_charter_ancestors(
        &self,
        charter: &CharterEnvelope,
    ) -> Result<Vec<CharterEnvelope>, NodeError> {
        let mut ancestors = Vec::new();
        let mut next = charter.draft.parent_charter_id.clone();
        let mut seen = BTreeSet::new();
        for _ in 0..=self.config.constitution.max_delegation_depth {
            let Some(id) = next else { break };
            let Some(parent) = self.fetch_charter(&id)? else {
                break;
            };
            next = parent.draft.parent_charter_id.clone();
            let repeated = !seen.insert(parent.draft.id.clone());
            ancestors.push(parent);
            if repeated {
                break;
            }
        }
        Ok(ancestors)
    }

    pub fn register_charter(
        &self,
        charter: &CharterEnvelope,
        now_epoch: i64,
    ) -> Result<VerificationResult, NodeError> {
        let constitution = &self.config.constitution;
        let ancestors = self.fetch_charter_ancestors(charter)?;
        let verification = verify_charter_chain(charter, &ancestors, now_epoch, constitution);
        if !verification.verifiable {
            let payload = serde_json::to_string(&verification)
                .map_err(|error| NodeError::Contract(error.to_string()))?;
            self.psql(&format!(
                "INSERT INTO aipc.audit_events(event_type,actor_id,subject_id,payload) VALUES ('charter.rejected','aipc-node',{},{}::jsonb);",
                sql_text(&charter.draft.id), sql_text(&payload)
            ))?;
            return Ok(verification);
        }
        let record = serde_json::to_string(charter)
            .map_err(|error| NodeError::Contract(error.to_string()))?;
        let principal_kind = serde_json::to_value(charter.draft.principal.kind)
            .map_err(|error| NodeError::Contract(error.to_string()))?
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let status = enum_json(&charter.status)?;
        let disposition = enum_json(&verification.disposition)?;
        let owner = charter.draft.owner_id.as_deref().unwrap_or_default();
        let sponsor = charter.draft.sponsor_id.as_deref().unwrap_or_default();
        let purpose = charter.draft.purpose.as_deref().unwrap_or_default();
        self.psql(&format!(
            "BEGIN; INSERT INTO aipc.identities(principal_id,principal_kind,provider,provider_subject,active) VALUES ({},{},{},{},{}) ON CONFLICT (principal_id) DO UPDATE SET principal_kind=EXCLUDED.principal_kind,provider=EXCLUDED.provider,provider_subject=EXCLUDED.provider_subject,active=EXCLUDED.active; INSERT INTO aipc.charters(id,version,principal_id,owner_id,sponsor_id,purpose,status,disposition,verifiable,content_sha256,record,issued_at,expires_at) VALUES ({},{},{},{},{},{},{},{},{},{},{}::jsonb,to_timestamp({}),to_timestamp({})) ON CONFLICT (id) DO UPDATE SET version=EXCLUDED.version,owner_id=EXCLUDED.owner_id,sponsor_id=EXCLUDED.sponsor_id,purpose=EXCLUDED.purpose,status=EXCLUDED.status,disposition=EXCLUDED.disposition,verifiable=EXCLUDED.verifiable,content_sha256=EXCLUDED.content_sha256,record=EXCLUDED.record,issued_at=EXCLUDED.issued_at,expires_at=EXCLUDED.expires_at; INSERT INTO aipc.audit_events(event_type,actor_id,subject_id,payload) VALUES ('charter.registered','aipc-node',{},jsonb_build_object('contentSha256',{})); COMMIT;",
            sql_text(&charter.draft.principal.id), sql_text(&principal_kind), sql_text(&charter.draft.principal.provider), sql_text(&charter.draft.principal.subject), charter.draft.principal.active,
            sql_text(&charter.draft.id), sql_text(&charter.draft.version), sql_text(&charter.draft.principal.id), sql_text(owner), sql_text(sponsor), sql_text(purpose), sql_text(&status), sql_text(&disposition), verification.verifiable, sql_text(&charter.content_sha256), sql_text(&record), charter.draft.issued_at_epoch, charter.draft.expires_at_epoch,
            sql_text(&charter.draft.id), sql_text(&charter.content_sha256)
        ))?;
        Ok(verification)
    }

    pub fn fetch_charter(&self, id: &str) -> Result<Option<CharterEnvelope>, NodeError> {
        let value = self.psql(&format!(
            "SELECT record::text FROM aipc.charters WHERE id={};",
            sql_text(id)
        ))?;
        if value.is_empty() {
            return Ok(None);
        }
        serde_json::from_str(&value)
            .map(Some)
            .map_err(|error| NodeError::Contract(error.to_string()))
    }

    pub fn active_charters(&self) -> Result<Vec<CharterEnvelope>, NodeError> {
        let value = self.psql(
            "SELECT coalesce(jsonb_agg(record ORDER BY id),'[]'::jsonb)::text FROM aipc.charters WHERE status='active' AND verifiable=true;",
        )?;
        serde_json::from_str(&value).map_err(|error| NodeError::Contract(error.to_string()))
    }

    pub fn authority_graph(&self) -> Result<AuthorityGraph, NodeError> {
        let charters = self.active_charters()?;
        let mut consequences = std::collections::BTreeMap::new();
        for capability in charters
            .iter()
            .flat_map(|charter| &charter.draft.capabilities)
        {
            consequences
                .entry(capability.clone())
                .or_insert_with(|| vec![format!("consequence:{capability}")]);
        }
        Ok(AuthorityGraph::build(&charters, &consequences))
    }

    pub fn decision_by_idempotency_key(
        &self,
        idempotency_key: &str,
    ) -> Result<Option<(DecisionEnvelope, Option<String>)>, NodeError> {
        let value = self.psql(&format!(
            "SELECT coalesce(request_fingerprint,'') || '|' || envelope::text FROM aipc.decisions WHERE idempotency_key={};",
            sql_text(idempotency_key)
        ))?;
        if value.is_empty() {
            return Ok(None);
        }
        let (fp, env_json) = value
            .split_once('|')
            .ok_or_else(|| NodeError::Database("malformed decision idempotency row".into()))?;
        let envelope = serde_json::from_str(env_json)
            .map_err(|error| NodeError::Contract(error.to_string()))?;
        Ok(Some((envelope, (!fp.is_empty()).then(|| fp.to_owned()))))
    }

    pub fn check_and_consume_budgets(
        &self,
        checks: &[BudgetCheck],
    ) -> Result<Option<(u64, u64)>, NodeError> {
        if checks.is_empty() {
            return Ok(None);
        }
        let mut sorted = checks.to_vec();
        sorted.sort_by(|a, b| {
            (&a.charter_id, &a.budget_id, a.window_bucket).cmp(&(
                &b.charter_id,
                &b.budget_id,
                b.window_bucket,
            ))
        });
        let mut body = String::from("DO $$\nDECLARE\n    current_used bigint;\nBEGIN\n");
        for check in &sorted {
            let cid = sql_text(&check.charter_id);
            let bid = sql_text(&check.budget_id);
            body.push_str(&format!(
                "    INSERT INTO aipc.charter_budget_usage(charter_id,budget_id,window_bucket,used_amount) VALUES ({cid},{bid},{},0) ON CONFLICT (charter_id,budget_id,window_bucket) DO NOTHING;\n",
                check.window_bucket
            ));
            body.push_str(&format!(
                "    SELECT used_amount INTO current_used FROM aipc.charter_budget_usage WHERE charter_id={cid} AND budget_id={bid} AND window_bucket={} FOR UPDATE;\n",
                check.window_bucket
            ));
            body.push_str(&format!(
                "    IF current_used + {} > {} THEN\n        RAISE EXCEPTION 'AIPC-DECISION-BUDGET-EXCEEDED:%:%', {}, {};\n    END IF;\n",
                check.increment, check.limit, check.limit, check.window_seconds
            ));
            body.push_str(&format!(
                "    UPDATE aipc.charter_budget_usage SET used_amount = current_used + {} WHERE charter_id={cid} AND budget_id={bid} AND window_bucket={};\n",
                check.increment, check.window_bucket
            ));
        }
        body.push_str("END $$;");
        match self.psql(&body) {
            Ok(_) => Ok(None),
            Err(NodeError::Database(detail)) => {
                if let Some(rest) = detail.split("AIPC-DECISION-BUDGET-EXCEEDED:").nth(1) {
                    let line = rest.lines().next().unwrap_or_default().trim();
                    let mut parts = line.split(':');
                    let limit = parts
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    let window = parts
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(60);
                    return Ok(Some((limit, window)));
                }
                Err(NodeError::Database(detail))
            }
            Err(other) => Err(other),
        }
    }

    /// Records an issued decision, its audit event and its obligations in a single
    /// transaction with parameterized statements. Replays of the same request (same
    /// idempotency key, decision, signature and request fingerprint) are accepted as
    /// no-ops; any other reuse of the idempotency key is a conflict and any reuse of
    /// the nonce is a replay. The unique constraints decide races between concurrent
    /// writers, so the outcome does not depend on check-then-insert timing.
    pub fn persist_decision(
        &self,
        decision: &DecisionEnvelope,
        proof: &DecisionCorrectnessProof,
        request_fingerprint: &str,
    ) -> Result<(), NodeError> {
        self.persist_decision_with_budgets(decision, proof, request_fingerprint, &[])
            .map(|_| ())
    }

    /// Like [`Self::persist_decision`], and consumes `checks` from the Charter budgets in
    /// the same transaction. Either the decision is stored and every budget is debited,
    /// or neither happens: a failed write cannot burn budget, and a replay of a stored
    /// decision is not charged twice. Returns `Some((limit, window_seconds))` without
    /// storing anything when a budget would be exceeded.
    pub fn persist_decision_with_budgets(
        &self,
        decision: &DecisionEnvelope,
        proof: &DecisionCorrectnessProof,
        request_fingerprint: &str,
        checks: &[BudgetCheck],
    ) -> Result<Option<(u64, u64)>, NodeError> {
        enum Written {
            Stored,
            Existing { same_request: bool },
            BudgetExceeded(u64, u64),
        }
        // Fixed lock order across transactions, so concurrent decisions cannot deadlock.
        let mut checks = checks.to_vec();
        checks.sort_by(|a, b| {
            (&a.charter_id, &a.budget_id, a.window_bucket).cmp(&(
                &b.charter_id,
                &b.budget_id,
                b.window_bucket,
            ))
        });
        let envelope = serde_json::to_string(decision)
            .map_err(|error| NodeError::Contract(error.to_string()))?;
        let proof_json =
            serde_json::to_string(proof).map_err(|error| NodeError::Contract(error.to_string()))?;
        let effect = enum_json(&decision.effect)?;
        let audit =
            serde_json::json!({"effect": effect, "signature": decision.signature}).to_string();
        let expires_at = decision.expires_at_epoch as f64;
        let issued_at = decision.issued_at_epoch as f64;
        let replay_of = |existing: &DecisionEnvelope, existing_fp: Option<&str>| {
            existing.decision_id == decision.decision_id
                && existing.signature == decision.signature
                && existing_fp == Some(request_fingerprint)
        };
        let outcome = self.transaction(|tx| {
            let db = |error: postgres::Error| NodeError::Database(pg::describe(&error));
            if let Some(row) = tx
                .query_opt(
                    "SELECT envelope::text, request_fingerprint FROM aipc.decisions WHERE idempotency_key=$1",
                    &[&decision.idempotency_key],
                )
                .map_err(db)?
            {
                let existing: DecisionEnvelope = serde_json::from_str(row.get::<_, &str>(0))
                    .map_err(|error| NodeError::Contract(error.to_string()))?;
                let existing_fp: Option<&str> = row.get(1);
                return Ok(Written::Existing {
                    same_request: replay_of(&existing, existing_fp),
                });
            }
            // Lock and verify every budget before debiting any, so an exceeded budget
            // leaves the others untouched.
            let mut debits = Vec::with_capacity(checks.len());
            for check in &checks {
                let amount = |value: u64| {
                    i64::try_from(value)
                        .map_err(|_| NodeError::Contract("budget amount exceeds i64".into()))
                };
                let (limit, increment) = (amount(check.limit)?, amount(check.increment)?);
                tx.execute(
                    "INSERT INTO aipc.charter_budget_usage(charter_id,budget_id,window_bucket,used_amount) VALUES ($1,$2,$3,0) ON CONFLICT (charter_id,budget_id,window_bucket) DO NOTHING",
                    &[&check.charter_id, &check.budget_id, &check.window_bucket],
                )
                .map_err(db)?;
                let used: i64 = tx
                    .query_one(
                        "SELECT used_amount FROM aipc.charter_budget_usage WHERE charter_id=$1 AND budget_id=$2 AND window_bucket=$3 FOR UPDATE",
                        &[&check.charter_id, &check.budget_id, &check.window_bucket],
                    )
                    .map_err(db)?
                    .get(0);
                if used.saturating_add(increment) > limit {
                    return Ok(Written::BudgetExceeded(check.limit, check.window_seconds));
                }
                debits.push((check, increment));
            }
            for (check, increment) in debits {
                tx.execute(
                    "UPDATE aipc.charter_budget_usage SET used_amount = used_amount + $4 WHERE charter_id=$1 AND budget_id=$2 AND window_bucket=$3",
                    &[&check.charter_id, &check.budget_id, &check.window_bucket, &increment],
                )
                .map_err(db)?;
            }
            tx.execute(
                "INSERT INTO aipc.decisions(decision_id,request_id,principal_id,charter_id,effect,nonce,idempotency_key,policy_hash,tool_schema_hash,request_fingerprint,expires_at,envelope,correctness_proof) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,to_timestamp($11),$12::text::jsonb,$13::text::jsonb)",
                &[
                    &decision.decision_id,
                    &decision.request_id,
                    &decision.principal_id,
                    &decision.charter_id,
                    &effect,
                    &decision.nonce,
                    &decision.idempotency_key,
                    &decision.policy_hash,
                    &decision.tool_schema_hash,
                    &request_fingerprint,
                    &expires_at,
                    &envelope,
                    &proof_json,
                ],
            )
            .map_err(|error| {
                if pg::is_unique_violation(&error) {
                    // Which constraint fires first under a race is arbitrary (primary
                    // key, nonce or idempotency key), so classify after the fact.
                    NodeError::Conflict(UNIQUE_RACE.into())
                } else {
                    db(error)
                }
            })?;
            tx.execute(
                "INSERT INTO aipc.audit_events(event_type,actor_id,subject_id,payload) VALUES ('decision.issued',$1,$2,$3::text::jsonb)",
                &[&decision.signer_id, &decision.decision_id, &audit],
            )
            .map_err(db)?;
            for obligation in &decision.obligations {
                match obligation {
                    Obligation::Approval { roles } => {
                        for role in roles {
                            let id = format!("{}:{}", decision.decision_id, role);
                            let record = serde_json::json!({"decisionId": decision.decision_id, "role": role, "status": "pending"}).to_string();
                            tx.execute(
                                "INSERT INTO aipc.approvals(id,decision_id,role,status,expires_at,record) VALUES ($1,$2,$3,'pending',to_timestamp($4),$5::text::jsonb) ON CONFLICT (id) DO NOTHING",
                                &[&id, &decision.decision_id, role, &expires_at, &record],
                            )
                            .map_err(db)?;
                        }
                    }
                    Obligation::RateLimit {
                        limit,
                        window_seconds,
                    } => {
                        let limit = i64::try_from(*limit).map_err(|_| {
                            NodeError::Contract("rate limit exceeds i64".into())
                        })?;
                        let window = i64::try_from(*window_seconds).map_err(|_| {
                            NodeError::Contract("rate limit window exceeds i64".into())
                        })?;
                        tx.execute(
                            "INSERT INTO aipc.rate_limit_counters(principal_id,action,window_started_at,window_seconds,current_count,limit_count) VALUES ($1,$2,to_timestamp($3),$4,$5,$5) \
                             ON CONFLICT (principal_id,action,window_started_at) DO UPDATE SET current_count=GREATEST(aipc.rate_limit_counters.current_count,EXCLUDED.current_count),limit_count=EXCLUDED.limit_count",
                            &[&decision.principal_id, &decision.action, &issued_at, &window, &limit],
                        )
                        .map_err(db)?;
                    }
                    _ => {}
                }
            }
            Ok(Written::Stored)
        });
        match outcome {
            Ok(Written::Stored | Written::Existing { same_request: true }) => Ok(None),
            Ok(Written::BudgetExceeded(limit, window)) => Ok(Some((limit, window))),
            Ok(Written::Existing {
                same_request: false,
            }) => Err(NodeError::Conflict(
                "idempotency key already binds a different decision request".into(),
            )),
            // A concurrent or earlier writer holds one of the unique keys. Same request:
            // accept. Same idempotency key, other request: conflict. Otherwise the
            // nonce (or the decision id) was already used: replay.
            Err(NodeError::Conflict(detail)) if detail == UNIQUE_RACE => {
                match self.decision_by_idempotency_key(&decision.idempotency_key)? {
                    Some((existing, existing_fp))
                        if replay_of(&existing, existing_fp.as_deref()) =>
                    {
                        Ok(None)
                    }
                    Some(_) => Err(NodeError::Conflict(
                        "idempotency key already binds a different decision request".into(),
                    )),
                    None => Err(NodeError::Contract("decision nonce replay detected".into())),
                }
            }
            Err(other) => Err(other),
        }
    }

    pub fn fetch_decision(&self, decision_id: &str) -> Result<Option<DecisionEnvelope>, NodeError> {
        let value = self.psql(&format!(
            "SELECT envelope::text FROM aipc.decisions WHERE decision_id={};",
            sql_text(decision_id)
        ))?;
        if value.is_empty() {
            return Ok(None);
        }
        serde_json::from_str(&value)
            .map(Some)
            .map_err(|error| NodeError::Contract(error.to_string()))
    }

    pub fn persist_enforcement(&self, result: &EnforcementResult) -> Result<(), NodeError> {
        let result_json = serde_json::to_string(result)
            .map_err(|error| NodeError::Contract(error.to_string()))?;
        let adapter_kind = enum_json(&result.adapter_kind)?;
        let outcome = enum_json(&result.outcome)?;
        let mut sql = format!(
            "BEGIN; INSERT INTO aipc.enforcement_results(decision_id,adapter_id,adapter_kind,outcome,result) VALUES ({},{},{},{},{}::jsonb) ON CONFLICT (decision_id) DO UPDATE SET adapter_id=EXCLUDED.adapter_id,adapter_kind=EXCLUDED.adapter_kind,outcome=EXCLUDED.outcome,result=EXCLUDED.result,enforced_at=clock_timestamp();",
            sql_text(&result.decision_id),
            sql_text(&result.adapter_id),
            sql_text(&adapter_kind),
            sql_text(&outcome),
            sql_text(&result_json)
        );
        if let Some(acknowledgement) = &result.acknowledgement {
            let json = serde_json::to_string(acknowledgement)
                .map_err(|error| NodeError::Contract(error.to_string()))?;
            sql.push_str(&format!(" INSERT INTO aipc.enforcement_acknowledgements(decision_id,acknowledgement,acknowledged_at) VALUES ({},{}::jsonb,to_timestamp({})) ON CONFLICT (decision_id) DO UPDATE SET acknowledgement=EXCLUDED.acknowledgement,acknowledged_at=EXCLUDED.acknowledged_at;", sql_text(&result.decision_id), sql_text(&json), acknowledgement.acknowledged_at_epoch));
        }
        if let Some(compensation) = &result.compensation {
            let json = serde_json::to_string(compensation)
                .map_err(|error| NodeError::Contract(error.to_string()))?;
            sql.push_str(&format!(" INSERT INTO aipc.compensations(decision_id,compensation,completed) VALUES ({},{}::jsonb,{}) ON CONFLICT (decision_id) DO UPDATE SET compensation=EXCLUDED.compensation,completed=EXCLUDED.completed,recorded_at=clock_timestamp();", sql_text(&result.decision_id), sql_text(&json), compensation.completed));
        }
        sql.push_str(&format!(" INSERT INTO aipc.audit_events(event_type,actor_id,subject_id,payload) VALUES ('enforcement.completed','aipc-node',{},jsonb_build_object('outcome',{},'correct',{})); COMMIT;", sql_text(&result.decision_id), sql_text(&outcome), result.proof.correct));
        self.psql(&sql)?;
        Ok(())
    }

    pub fn fetch_enforcement(
        &self,
        decision_id: &str,
    ) -> Result<Option<EnforcementResult>, NodeError> {
        let value = self.psql(&format!(
            "SELECT result::text FROM aipc.enforcement_results WHERE decision_id={};",
            sql_text(decision_id)
        ))?;
        if value.is_empty() {
            return Ok(None);
        }
        serde_json::from_str(&value)
            .map(Some)
            .map_err(|error| NodeError::Contract(error.to_string()))
    }

    pub fn fetch_decision_correctness(
        &self,
        decision_id: &str,
    ) -> Result<Option<DecisionCorrectnessProof>, NodeError> {
        let value = self.psql(&format!(
            "SELECT correctness_proof::text FROM aipc.decisions WHERE decision_id={};",
            sql_text(decision_id)
        ))?;
        if value.is_empty() {
            return Ok(None);
        }
        serde_json::from_str(&value)
            .map(Some)
            .map_err(|error| NodeError::Contract(error.to_string()))
    }

    pub fn evidence_ledger(&self) -> Result<EvidenceLedger, NodeError> {
        let value = self.psql(
            "SELECT coalesce(jsonb_agg(jsonb_build_object('envelope',envelope,'entrySha256',entry_sha256) ORDER BY sequence),'[]'::jsonb)::text FROM aipc.evidence_ledger;",
        )?;
        let entries: Vec<LedgerEntry> =
            serde_json::from_str(&value).map_err(|error| NodeError::Contract(error.to_string()))?;
        Ok(EvidenceLedger { entries })
    }

    pub fn append_evidence(&self, envelope: EvidenceEnvelope) -> Result<LedgerEntry, NodeError> {
        let mut ledger = self.evidence_ledger()?;
        let entry = ledger
            .append(envelope)
            .map_err(|error| NodeError::Contract(error.to_string()))?
            .clone();
        let envelope_json = serde_json::to_string(&entry.envelope)
            .map_err(|error| NodeError::Contract(error.to_string()))?;
        let evidence_type = enum_json(&entry.envelope.evidence_type)?;
        let producer_role = enum_json(&entry.envelope.producer_role)?;
        let previous = entry
            .envelope
            .previous_entry_sha256
            .as_deref()
            .map(sql_text)
            .unwrap_or_else(|| "NULL".into());
        let mut sql = format!(
            "BEGIN; INSERT INTO aipc.evidence_ledger(sequence,evidence_id,evidence_type,subject_id,producer_id,producer_role,payload_sha256,previous_entry_sha256,entry_sha256,observed_at,envelope) VALUES ({},{},{},{},{},{},{},{},{},to_timestamp({}),{}::jsonb);",
            entry.envelope.sequence,
            sql_text(&entry.envelope.evidence_id),
            sql_text(&evidence_type),
            sql_text(&entry.envelope.subject_id),
            sql_text(&entry.envelope.producer_id),
            sql_text(&producer_role),
            sql_text(&entry.envelope.payload_sha256),
            previous,
            sql_text(&entry.entry_sha256),
            entry.envelope.observed_at_epoch,
            sql_text(&envelope_json)
        );
        for incident in &entry.envelope.incident_ids {
            sql.push_str(&format!(
                " INSERT INTO aipc.evidence_incident_links(evidence_id,incident_id) VALUES ({},{}) ON CONFLICT DO NOTHING;",
                sql_text(&entry.envelope.evidence_id), sql_text(incident)
            ));
        }
        sql.push_str(&format!(
            " INSERT INTO aipc.audit_events(event_type,actor_id,subject_id,payload) VALUES ('evidence.appended',{},{},jsonb_build_object('sequence',{},'entrySha256',{})); COMMIT;",
            sql_text(&entry.envelope.producer_id), sql_text(&entry.envelope.evidence_id), entry.envelope.sequence, sql_text(&entry.entry_sha256)
        ));
        self.psql(&sql)?;
        Ok(entry)
    }

    pub fn fetch_evidence(&self, evidence_id: &str) -> Result<Option<LedgerEntry>, NodeError> {
        let value = self.psql(&format!(
            "SELECT jsonb_build_object('envelope',envelope,'entrySha256',entry_sha256)::text FROM aipc.evidence_ledger WHERE evidence_id={};",
            sql_text(evidence_id)
        ))?;
        if value.is_empty() {
            return Ok(None);
        }
        serde_json::from_str(&value)
            .map(Some)
            .map_err(|error| NodeError::Contract(error.to_string()))
    }

    pub fn persist_attestation(&self, attestation: &AttestationEnvelope) -> Result<(), NodeError> {
        let json = serde_json::to_string(attestation)
            .map_err(|error| NodeError::Contract(error.to_string()))?;
        self.psql(&format!(
            "BEGIN; INSERT INTO aipc.evidence_attestations(attestation_id,evidence_id,verifier_id,verifier_type,evidence_payload_sha256,expires_at,attestation) VALUES ({},{},{},{},{},to_timestamp({}),{}::jsonb) ON CONFLICT (attestation_id) DO NOTHING; INSERT INTO aipc.audit_events(event_type,actor_id,subject_id,payload) VALUES ('evidence.attested',{},{},jsonb_build_object('attestationId',{})); COMMIT;",
            sql_text(&attestation.attestation_id),
            sql_text(&attestation.evidence_id),
            sql_text(&attestation.verifier_id),
            sql_text(&attestation.verifier_type),
            sql_text(&attestation.evidence_payload_sha256),
            attestation.expires_at_epoch,
            sql_text(&json),
            sql_text(&attestation.verifier_id),
            sql_text(&attestation.evidence_id),
            sql_text(&attestation.attestation_id)
        ))?;
        Ok(())
    }

    pub fn attestations(&self) -> Result<Vec<AttestationEnvelope>, NodeError> {
        let value = self.psql(
            "SELECT coalesce(jsonb_agg(attestation ORDER BY attestation_id),'[]'::jsonb)::text FROM aipc.evidence_attestations;",
        )?;
        serde_json::from_str(&value).map_err(|error| NodeError::Contract(error.to_string()))
    }

    pub fn persist_claim(&self, claim: &ClaimRecord) -> Result<(), NodeError> {
        let json =
            serde_json::to_string(claim).map_err(|error| NodeError::Contract(error.to_string()))?;
        let criticality = enum_json(&claim.criticality)?;
        let state = enum_json(&claim.state)?;
        let evaluated = claim
            .evaluated_at_epoch
            .map(|value| format!("to_timestamp({value})"))
            .unwrap_or_else(|| "NULL".into());
        let mut sql = format!(
            "BEGIN; INSERT INTO aipc.claim_ledger(claim_id,subject_id,criticality,state,claim,evaluated_at) VALUES ({},{},{},{},{}::jsonb,{}) ON CONFLICT (claim_id) DO UPDATE SET subject_id=EXCLUDED.subject_id,criticality=EXCLUDED.criticality,state=EXCLUDED.state,claim=EXCLUDED.claim,evaluated_at=EXCLUDED.evaluated_at,updated_at=clock_timestamp(); DELETE FROM aipc.claim_evidence_links WHERE claim_id={};",
            sql_text(&claim.claim_id),
            sql_text(&claim.subject_id),
            sql_text(&criticality),
            sql_text(&state),
            sql_text(&json),
            evaluated,
            sql_text(&claim.claim_id)
        );
        for evidence_id in &claim.evidence_ids {
            sql.push_str(&format!(
                " INSERT INTO aipc.claim_evidence_links(claim_id,evidence_id) VALUES ({},{}) ON CONFLICT DO NOTHING;",
                sql_text(&claim.claim_id), sql_text(evidence_id)
            ));
        }
        sql.push_str(&format!(
            " INSERT INTO aipc.audit_events(event_type,actor_id,subject_id,payload) VALUES ('claim.evaluated','aipc-node',{},jsonb_build_object('state',{},'proofGapCount',{})); COMMIT;",
            sql_text(&claim.claim_id), sql_text(&state), claim.proof_gaps.len()
        ));
        self.psql(&sql)?;
        Ok(())
    }

    pub fn fetch_claim(&self, claim_id: &str) -> Result<Option<ClaimRecord>, NodeError> {
        let value = self.psql(&format!(
            "SELECT claim::text FROM aipc.claim_ledger WHERE claim_id={};",
            sql_text(claim_id)
        ))?;
        if value.is_empty() {
            return Ok(None);
        }
        serde_json::from_str(&value)
            .map(Some)
            .map_err(|error| NodeError::Contract(error.to_string()))
    }

    pub fn persist_proof_bundle(
        &self,
        bundle: &ProofBundle,
        verification: &ProofBundleVerification,
    ) -> Result<(), NodeError> {
        let bundle_json = serde_json::to_string(bundle)
            .map_err(|error| NodeError::Contract(error.to_string()))?;
        let verification_json = serde_json::to_string(verification)
            .map_err(|error| NodeError::Contract(error.to_string()))?;
        self.psql(&format!(
            "INSERT INTO aipc.proof_bundles(bundle_id,claim_id,ledger_head_sha256,bundle,verification) VALUES ({},{},{},{}::jsonb,{}::jsonb) ON CONFLICT (bundle_id) DO UPDATE SET bundle=EXCLUDED.bundle,verification=EXCLUDED.verification,ledger_head_sha256=EXCLUDED.ledger_head_sha256,created_at=clock_timestamp();",
            sql_text(&bundle.bundle_id), sql_text(&bundle.claim.claim_id), sql_text(&bundle.ledger_head_sha256), sql_text(&bundle_json), sql_text(&verification_json)
        ))?;
        Ok(())
    }

    pub fn persist_telemetry(&self, event: &TelemetryEvent) -> Result<(), NodeError> {
        let event_json =
            serde_json::to_string(event).map_err(|error| NodeError::Contract(error.to_string()))?;
        let existing = self.psql(&format!(
            "SELECT event::text FROM aipc.governance_telemetry WHERE event_id={};",
            sql_text(&event.event_id)
        ))?;
        if !existing.is_empty() {
            let stored: TelemetryEvent = serde_json::from_str(&existing)
                .map_err(|error| NodeError::Contract(error.to_string()))?;
            if stored == *event {
                return Ok(());
            }
            return Err(NodeError::Contract(
                "telemetry event id replayed with different content".into(),
            ));
        }
        let evidence_json = serde_json::to_string(&event.evidence_ids)
            .map_err(|error| NodeError::Contract(error.to_string()))?;
        self.psql(&format!(
            "INSERT INTO aipc.governance_telemetry(event_id,source_id,source_class,signal_kind,observed_at,collected_at,evidence_ids,integrity_verified,event) VALUES ({},{},{},{},to_timestamp({}),to_timestamp({}),{}::jsonb,{},{}::jsonb);",
            sql_text(&event.event_id),
            sql_text(&event.source_id),
            sql_text(&enum_json(&event.source_class)?),
            sql_text(&enum_json(&event.signal.kind())?),
            event.observed_at_epoch,
            event.collected_at_epoch,
            sql_text(&evidence_json),
            event.integrity_verified,
            sql_text(&event_json)
        ))?;
        Ok(())
    }

    pub fn persist_measure_report(&self, report: &MeasureReport) -> Result<(), NodeError> {
        let report_json = serde_json::to_string(report)
            .map_err(|error| NodeError::Contract(error.to_string()))?;
        let existing = self.psql(&format!(
            "SELECT report::text FROM aipc.measure_reports WHERE report_id={};",
            sql_text(&report.report_id)
        ))?;
        if !existing.is_empty() {
            let stored: MeasureReport = serde_json::from_str(&existing)
                .map_err(|error| NodeError::Contract(error.to_string()))?;
            if stored == *report {
                return Ok(());
            }
            return Err(NodeError::Contract(
                "measure report id replayed with different content".into(),
            ));
        }
        let coverage_json = serde_json::to_string(&report.coverage)
            .map_err(|error| NodeError::Contract(error.to_string()))?;
        let evidence_json = serde_json::to_string(&report.evidence)
            .map_err(|error| NodeError::Contract(error.to_string()))?;
        self.psql(&format!(
            "INSERT INTO aipc.measure_reports(report_id,request_id,measure_id,measure_version,state,window_start,window_end,coverage,evidence_ids,report,evaluated_at) VALUES ({},{},{},{},{},to_timestamp({}),to_timestamp({}),{}::jsonb,{}::jsonb,{}::jsonb,to_timestamp({}));",
            sql_text(&report.report_id),
            sql_text(&report.request_id),
            sql_text(&enum_json(&report.measure_id)?),
            sql_text(&report.measure_version),
            sql_text(&enum_json(&report.state)?),
            report.window.start_epoch,
            report.window.end_epoch,
            sql_text(&coverage_json),
            sql_text(&evidence_json),
            sql_text(&report_json),
            report.evaluated_at_epoch
        ))?;
        Ok(())
    }

    pub fn fetch_measure_report(
        &self,
        report_id: &str,
    ) -> Result<Option<MeasureReport>, NodeError> {
        let value = self.psql(&format!(
            "SELECT report::text FROM aipc.measure_reports WHERE report_id={};",
            sql_text(report_id)
        ))?;
        if value.is_empty() {
            return Ok(None);
        }
        serde_json::from_str(&value)
            .map(Some)
            .map_err(|error| NodeError::Contract(error.to_string()))
    }

    pub fn persist_assurance_measure_binding(
        &self,
        binding: &AssuranceMeasureBinding,
    ) -> Result<(), NodeError> {
        let binding_json = serde_json::to_string(binding)
            .map_err(|error| NodeError::Contract(error.to_string()))?;
        self.psql(&format!(
            "INSERT INTO aipc.assurance_measure_bindings(assurance_id,binding,source_id,source_start_offset,source_end_offset) VALUES ({},{}::jsonb,{},{},{}) ON CONFLICT (assurance_id) DO UPDATE SET binding=EXCLUDED.binding,source_id=EXCLUDED.source_id,source_start_offset=EXCLUDED.source_start_offset,source_end_offset=EXCLUDED.source_end_offset,registered_at=clock_timestamp();",
            sql_text(&binding.assurance_id),
            sql_text(&binding_json),
            sql_text(&binding.source_identity.source_id),
            binding.source_identity.start_offset,
            binding.source_identity.end_offset
        ))?;
        Ok(())
    }

    pub fn revoke_charter(
        &self,
        revocation: &RevocationRecord,
        now_epoch: i64,
    ) -> Result<CharterEnvelope, NodeError> {
        let mut charter = self
            .fetch_charter(&revocation.subject_id)?
            .or_else(|| {
                let id = self
                    .psql(&format!(
                        "SELECT id FROM aipc.charters WHERE principal_id={};",
                        sql_text(&revocation.subject_id)
                    ))
                    .ok()?;
                self.fetch_charter(&id).ok().flatten()
            })
            .ok_or_else(|| NodeError::Contract("revocation subject is unknown".into()))?;
        if let Err(error) = apply_revocation(
            &mut charter,
            revocation,
            now_epoch,
            &self.config.constitution.trusted_authorities,
        ) {
            let payload = serde_json::json!({
                "revocationId": revocation.id,
                "issuerId": revocation.issuer_id,
                "subjectId": revocation.subject_id,
                "error": error.to_string(),
            })
            .to_string();
            self.psql(&format!(
                "INSERT INTO aipc.audit_events(event_type,actor_id,subject_id,payload) VALUES ('charter.revocation_rejected',{},{},{}::jsonb);",
                sql_text(&revocation.issuer_id),
                sql_text(&charter.draft.id),
                sql_text(&payload),
            ))?;
            return Err(NodeError::Contract(error.to_string()));
        }
        let record = serde_json::to_string(&charter)
            .map_err(|error| NodeError::Contract(error.to_string()))?;
        let revocation_json = serde_json::to_string(revocation)
            .map_err(|error| NodeError::Contract(error.to_string()))?;
        let status = enum_json(&charter.status)?;
        self.psql(&format!(
            "BEGIN; INSERT INTO aipc.revocations(id,subject_id,issuer_id,reason,issued_at,effective_at,record) VALUES ({},{},{},{},to_timestamp({}),to_timestamp({}),{}::jsonb) ON CONFLICT (id) DO NOTHING; UPDATE aipc.charters SET status={},disposition='forbid',verifiable=false,record={}::jsonb WHERE id={}; INSERT INTO aipc.audit_events(event_type,actor_id,subject_id,payload) VALUES ('charter.revoked',{},{},jsonb_build_object('revocationId',{})); COMMIT;",
            sql_text(&revocation.id), sql_text(&revocation.subject_id), sql_text(&revocation.issuer_id), sql_text(&revocation.reason), revocation.issued_at_epoch, revocation.effective_at_epoch, sql_text(&revocation_json),
            sql_text(&status), sql_text(&record), sql_text(&charter.draft.id), sql_text(&revocation.issuer_id), sql_text(&charter.draft.id), sql_text(&revocation.id)
        ))?;
        Ok(charter)
    }

    pub fn create_session(
        &self,
        principal_id: &str,
        display_name: &str,
        token: &str,
        expires_epoch: i64,
    ) -> Result<String, NodeError> {
        self.create_session_with_roles(principal_id, display_name, token, expires_epoch, &[])
    }

    pub fn create_session_with_roles(
        &self,
        principal_id: &str,
        display_name: &str,
        token: &str,
        expires_epoch: i64,
        roles: &[String],
    ) -> Result<String, NodeError> {
        for role in roles {
            if !VALID_ROLES.contains(&role.as_str()) {
                return Err(NodeError::Contract(format!(
                    "invalid principal role: {role}"
                )));
            }
        }
        let token_hash = sha256_digest(token.as_bytes());
        let mut role_sql = String::new();
        for role in roles {
            role_sql.push_str(&format!(
                " INSERT INTO aipc.principal_roles(principal_id,role) VALUES ({},{}) ON CONFLICT (principal_id,role) DO NOTHING;",
                sql_text(principal_id),
                sql_text(role),
            ));
        }
        self.psql(&format!(
            "BEGIN; INSERT INTO aipc.principals(id,display_name) VALUES ({},{}) ON CONFLICT (id) DO UPDATE SET display_name=EXCLUDED.display_name; INSERT INTO aipc.sessions(token_sha256,principal_id,expires_at) VALUES ({},{},to_timestamp({expires_epoch})) ON CONFLICT (token_sha256) DO UPDATE SET expires_at=EXCLUDED.expires_at, revoked_at=NULL;{role_sql} INSERT INTO aipc.audit_events(event_type,actor_id,subject_id,payload) VALUES ('session.created',{},{},'{{}}'::jsonb); COMMIT;",
            sql_text(principal_id), sql_text(display_name), sql_text(&token_hash), sql_text(principal_id), sql_text(principal_id), sql_text(principal_id)
        ))?;
        Ok(token_hash)
    }

    pub fn validate_session(&self, token: &str) -> Result<Option<AuthenticatedSession>, NodeError> {
        let token_hash = sha256_digest(token.as_bytes());
        let row = self.psql(&format!(
            "SELECT s.principal_id || '|' || coalesce(jsonb_agg(r.role) FILTER (WHERE r.role IS NOT NULL),'[]'::jsonb)::text FROM aipc.sessions s LEFT JOIN aipc.principal_roles r ON r.principal_id = s.principal_id WHERE s.token_sha256={} AND s.revoked_at IS NULL AND s.expires_at > clock_timestamp() GROUP BY s.principal_id;",
            sql_text(&token_hash)
        ))?;
        if row.is_empty() {
            return Ok(None);
        }
        let (principal_id, roles_json) = row
            .split_once('|')
            .ok_or_else(|| NodeError::Database("malformed session row".into()))?;
        let roles: BTreeSet<String> = serde_json::from_str(roles_json)
            .map_err(|error| NodeError::Contract(error.to_string()))?;
        Ok(Some(AuthenticatedSession {
            principal_id: principal_id.to_owned(),
            roles,
        }))
    }

    pub fn enqueue_job(&self, id: &str, kind: &str, payload_json: &str) -> Result<(), NodeError> {
        self.psql(&format!(
            "INSERT INTO aipc.jobs(id,kind,payload,status) VALUES ({},{},{}::jsonb,'queued'); INSERT INTO aipc.audit_events(event_type,actor_id,subject_id,payload) VALUES ('job.queued','aipc-node',{},jsonb_build_object('kind',{}));",
            sql_text(id), sql_text(kind), sql_text(payload_json), sql_text(id), sql_text(kind)
        ))?;
        Ok(())
    }

    pub fn run_next_job(&self) -> Result<Option<String>, NodeError> {
        let output = self.psql(
            "WITH claimed AS (SELECT id FROM aipc.jobs WHERE status='queued' ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1) UPDATE aipc.jobs j SET status='running',started_at=clock_timestamp() FROM claimed WHERE j.id=claimed.id RETURNING j.id;",
        )?;
        if output.is_empty() {
            return Ok(None);
        }
        let id = output.lines().next().unwrap_or_default().to_owned();
        self.psql(&format!(
            "UPDATE aipc.jobs SET status='completed',result='{{\"status\":\"completed\"}}'::jsonb,finished_at=clock_timestamp() WHERE id={}; INSERT INTO aipc.audit_events(event_type,actor_id,subject_id,payload) VALUES ('job.completed','aipc-node',{},'{{}}'::jsonb);",
            sql_text(&id), sql_text(&id)
        ))?;
        Ok(Some(id))
    }

    pub fn backup_restore_verify(
        &self,
        backup_path: &Path,
        restore_database: &str,
    ) -> Result<BackupRestoreReport, NodeError> {
        let (admin_user, admin_password) = self.config.admin_credentials()?;
        if !restore_database.starts_with("aipc_e08_restore") {
            return Err(NodeError::Contract(
                "restore database must use the aipc_e08_restore prefix".into(),
            ));
        }
        if let Some(parent) = backup_path.parent() {
            fs::create_dir_all(parent)?;
        }
        self.run_pg(
            "pg_dump",
            &["-Fc", "-f", &backup_path.to_string_lossy()],
            admin_user,
            admin_password,
            &self.config.db_name,
        )?;
        let source_count = self.health()?.policy_count;
        self.admin_sql(&format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE);",
            sql_identifier(restore_database)?
        ))?;
        self.admin_sql(&format!(
            "CREATE DATABASE {} OWNER {};",
            sql_identifier(restore_database)?,
            sql_identifier(admin_user)?,
        ))?;
        self.run_pg(
            "pg_restore",
            &[
                "--no-owner",
                "--exit-on-error",
                "-d",
                restore_database,
                &backup_path.to_string_lossy(),
            ],
            admin_user,
            admin_password,
            restore_database,
        )?;
        let restored = {
            let mut restored_client = self.admin_client(restore_database)?;
            admin_script(&mut restored_client, "SELECT count(*) FROM aipc.policies;")?
        };
        let restored_count = parse_i64(&restored)?;
        self.admin_sql(&format!(
            "DROP DATABASE {} WITH (FORCE);",
            sql_identifier(restore_database)?
        ))?;
        let bytes = fs::metadata(backup_path)?.len();
        Ok(BackupRestoreReport {
            backup_path: backup_path.to_string_lossy().replace('\\', "/"),
            backup_bytes: bytes,
            source_policy_count: source_count,
            restored_policy_count: restored_count,
            temporary_database_removed: true,
            gate_satisfied: bytes > 0 && source_count == restored_count,
        })
    }

    pub fn config(&self) -> &NodeConfig {
        &self.config
    }

    /// Runs a SQL script on a pooled runtime connection (see `pg::simple_script`).
    fn psql(&self, sql: &str) -> Result<String, NodeError> {
        let mut pooled = self.pool.get()?;
        match pg::simple_script(pooled.client(), sql) {
            Ok(output) => Ok(output),
            Err(error) => {
                if !error.healthy {
                    pooled.discard();
                }
                Err(NodeError::Database(error.detail))
            }
        }
    }

    /// Runs `body` inside one transaction on a pooled runtime connection. The
    /// transaction commits only if `body` returns `Ok`.
    fn transaction<T>(
        &self,
        body: impl FnOnce(&mut postgres::Transaction<'_>) -> Result<T, NodeError>,
    ) -> Result<T, NodeError> {
        let mut pooled = self.pool.get()?;
        let outcome = (|| {
            let mut transaction = pooled
                .client()
                .transaction()
                .map_err(|error| NodeError::Database(pg::describe(&error)))?;
            let value = body(&mut transaction)?;
            transaction
                .commit()
                .map_err(|error| NodeError::Database(pg::describe(&error)))?;
            Ok(value)
        })();
        if outcome.is_err() && pooled.client().is_closed() {
            pooled.discard();
        }
        outcome
    }

    /// Opens a dedicated administrative connection (never pooled).
    fn admin_client(&self, database: &str) -> Result<postgres::Client, NodeError> {
        let (admin_user, admin_password) = self.config.admin_credentials()?;
        pg::Connector::from_config(&self.config).connect(admin_user, admin_password, database)
    }

    fn admin_sql(&self, sql: &str) -> Result<String, NodeError> {
        let mut client = self.admin_client("postgres")?;
        admin_script(&mut client, sql)
    }

    fn run_pg(
        &self,
        executable: &str,
        extra_arguments: &[&str],
        user: &str,
        password: &str,
        database: &str,
    ) -> Result<String, NodeError> {
        let mut command = Command::new(self.config.pg_executable(executable));
        command
            .args([
                "-h",
                &self.config.db_host,
                "-p",
                &self.config.db_port.to_string(),
                "-U",
                user,
            ])
            .args(extra_arguments)
            .env("PGPASSWORD", password);
        if executable.starts_with("pg_dump")
            && !extra_arguments.iter().any(|item| *item == database)
        {
            command.arg(database);
        }
        let output = command.output()?;
        if !output.status.success() {
            return Err(NodeError::Database(
                String::from_utf8_lossy(&output.stderr).into_owned(),
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }
}

/// Internal marker for a unique-constraint race in `persist_decision`.
const UNIQUE_RACE: &str = "\u{0}unique-race";

fn admin_script(client: &mut postgres::Client, sql: &str) -> Result<String, NodeError> {
    pg::simple_script(client, sql).map_err(|error| NodeError::Database(error.detail))
}

fn sql_text(value: &str) -> String {
    let hex: String = value
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("convert_from(decode('{hex}','hex'),'UTF8')")
}

fn sql_identifier(value: &str) -> Result<String, NodeError> {
    if value
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || character == '_')
    {
        Ok(format!("\"{value}\""))
    } else {
        Err(NodeError::Contract("unsafe SQL identifier".into()))
    }
}

fn parse_i64(value: &str) -> Result<i64, NodeError> {
    value
        .trim()
        .parse()
        .map_err(|_| NodeError::Database(format!("expected integer, got {value}")))
}

fn enum_json(value: &impl serde::Serialize) -> Result<String, NodeError> {
    serde_json::to_value(value)
        .map_err(|error| NodeError::Contract(error.to_string()))?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| NodeError::Contract("enum did not serialize as a string".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aipc_authority::AuthoritySigner;
    use aipc_evidence::{VerifierKind, VerifierSigner};
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard {
        saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    }

    impl EnvGuard {
        fn capture(keys: &[&'static str]) -> Self {
            let saved = keys.iter().map(|&key| (key, env::var_os(key))).collect();
            Self { saved }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (key, value) in &self.saved {
                match value {
                    // SAFETY: protected by ENV_LOCK across tests in this crate.
                    Some(v) => unsafe { env::set_var(key, v) },
                    None => unsafe { env::remove_var(key) },
                }
            }
        }
    }

    #[test]
    fn sql_text_encodes_untrusted_text_without_quotes() {
        let encoded = sql_text("a'; DROP TABLE policy; --");
        assert!(!encoded.contains("DROP TABLE"));
        assert!(encoded.starts_with("convert_from(decode('"));
    }

    #[test]
    fn restore_database_identifier_is_restricted() {
        assert!(sql_identifier("aipc_e08_restore_test").is_ok());
        assert!(sql_identifier("aipc;drop database").is_err());
    }

    #[test]
    fn node_config_from_env_works_without_admin_credentials_or_hardcoded_drive() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::capture(&[
            "AIPC_DB_HOST",
            "AIPC_DB_PORT",
            "AIPC_DB_NAME",
            "AIPC_DB_USER",
            "AIPC_DB_PASSWORD",
            "AIPC_DB_ADMIN_USER",
            "AIPC_DB_ADMIN_PASSWORD",
            "AIPC_PG_BIN",
            "AIPC_ARTIFACT_ROOT",
            "AIPC_DATA_DIR",
            "AIPC_NODE_BIND",
            "AIPC_AUTHORITY_TRUST_FILE",
        ]);
        let signer = AuthoritySigner::ecdsa_p384("k1", "issuer", &[5u8; 48]).unwrap();
        let signer_mldsa = AuthoritySigner::ml_dsa_65("k1", "issuer", &[5u8; 32]).unwrap();
        let trust = AuthorityTrustStore::default()
            .with_key(signer.trusted_key())
            .with_key(signer_mldsa.trusted_key());
        let trust_path =
            env::temp_dir().join(format!("aipc-node-core-trust-{}.json", std::process::id()));
        fs::write(&trust_path, serde_json::to_vec(&trust).unwrap()).unwrap();

        unsafe {
            env::set_var("AIPC_DB_HOST", "127.0.0.1");
            env::set_var("AIPC_DB_PORT", "5432");
            env::set_var("AIPC_DB_NAME", "aipc");
            env::set_var("AIPC_DB_USER", "aipc_node");
            env::set_var("AIPC_DB_PASSWORD", "node-secret");
            env::set_var("AIPC_AUTHORITY_TRUST_FILE", &trust_path);
            env::remove_var("AIPC_DB_ADMIN_USER");
            env::remove_var("AIPC_DB_ADMIN_PASSWORD");
            env::remove_var("AIPC_PG_BIN");
            env::remove_var("AIPC_ARTIFACT_ROOT");
            env::remove_var("AIPC_DATA_DIR");
            env::remove_var("AIPC_NODE_BIND");
        }

        let config =
            NodeConfig::from_env().expect("runtime NodeConfig should load without admin creds");
        let _ = fs::remove_file(&trust_path);

        assert!(config.db_admin_user.is_none());
        assert!(config.db_admin_password.is_none());
        assert!(config.pg_bin.is_none());
        assert_eq!(
            config.artifact_root,
            PathBuf::from("data").join("artifacts")
        );
        assert!(!config.artifact_root.to_string_lossy().contains("G:\\"));
        assert!(config.admin_credentials().is_err());

        unsafe {
            env::set_var("AIPC_DATA_DIR", "custom_data");
        }
        assert_eq!(
            resolve_data_dir().join("artifacts"),
            PathBuf::from("custom_data").join("artifacts")
        );
    }

    #[test]
    fn migration_007_enforces_append_only_and_least_privilege() {
        let sql =
            include_str!("../../../../database/postgresql/migrations/007_security_hardening.sql");
        assert!(sql.contains("BEFORE TRUNCATE ON aipc.evidence_ledger"));
        assert!(sql.contains("BEFORE TRUNCATE ON aipc.audit_events"));
        assert!(sql.contains("BEFORE TRUNCATE ON aipc.evidence_attestations"));
        assert!(sql.contains("BEFORE UPDATE OR DELETE ON aipc.audit_events"));
        assert!(sql.contains("BEFORE UPDATE OR DELETE ON aipc.evidence_attestations"));
        assert!(sql.contains("append-only ledger violation"));
        assert!(sql.contains("REVOKE UPDATE, DELETE, TRUNCATE ON TABLE"));
        assert!(sql.contains("GRANT SELECT, INSERT ON TABLE"));
        assert!(sql.contains("REVOKE CREATE ON SCHEMA aipc FROM aipc_node"));
        assert!(sql.contains("REVOKE CREATE ON SCHEMA public FROM aipc_node"));
        assert!(sql.contains("OWNER TO"));
        assert!(sql.contains("CREATE TABLE IF NOT EXISTS aipc.decision_policies"));
        assert!(sql.contains("ADD COLUMN IF NOT EXISTS request_fingerprint"));
        assert!(sql.contains("CREATE TABLE IF NOT EXISTS aipc.charter_budget_usage"));
        assert!(sql.contains("CREATE TABLE IF NOT EXISTS aipc.principal_roles"));
    }

    #[test]
    fn verifier_trust_loader_rejects_private_key_material_and_hmac() {
        let dir = env::temp_dir().join(format!(
            "aipc-node-core-verifier-trust-{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();

        let valid_p384 = VerifierSigner::ecdsa_p384(
            "vk-1",
            "external-verifier",
            "reference-observer-v1",
            VerifierKind::Independent,
            &[41u8; 48],
        )
        .unwrap();
        let valid_mldsa = VerifierSigner::ml_dsa_65(
            "vk-1",
            "external-verifier",
            "reference-observer-v1",
            VerifierKind::Independent,
            &[41u8; 32],
        )
        .unwrap();
        let valid_store = VerifierTrustStore::default()
            .with_key(valid_p384.trusted_key())
            .with_key(valid_mldsa.trusted_key());
        let valid_path = dir.join("valid-trust.json");
        fs::write(&valid_path, serde_json::to_vec(&valid_store).unwrap()).unwrap();
        assert!(load_verifier_trust(&valid_path).is_ok());

        let leaked_private_path = dir.join("private-leaked.json");
        fs::write(
            &leaked_private_path,
            serde_json::json!({
                "keys": [{
                    "keyId": "vk-1",
                    "verifierId": "external-verifier",
                    "verifierType": "reference-observer-v1",
                    "kind": "independent",
                    "alg": "ecdsa-p384-sha384",
                    "publicKey": valid_p384.trusted_key().public_key,
                    "secretScalarHex": "aa".repeat(48)
                }]
            })
            .to_string(),
        )
        .unwrap();
        assert!(load_verifier_trust(&leaked_private_path).is_err());

        let hmac_path = dir.join("hmac-trust.json");
        fs::write(
            &hmac_path,
            serde_json::json!({
                "keys": [{
                    "keyId": "vk-hmac",
                    "verifierId": "external-verifier",
                    "verifierType": "reference-observer-v1",
                    "kind": "independent",
                    "alg": "hmac-sha256-v1",
                    "publicKey": "00".repeat(49)
                }]
            })
            .to_string(),
        )
        .unwrap();
        assert!(load_verifier_trust(&hmac_path).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_config_loads_verifier_trust_and_requires_paired_anchor_env() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvGuard::capture(&[
            "AIPC_DB_HOST",
            "AIPC_DB_PORT",
            "AIPC_DB_NAME",
            "AIPC_DB_USER",
            "AIPC_DB_PASSWORD",
            "AIPC_AUTHORITY_TRUST_FILE",
            "AIPC_VERIFIER_TRUST_FILE",
            "AIPC_LEDGER_ANCHOR_FILE",
            "AIPC_CHECKPOINT_TRUST_FILE",
        ]);
        let dir = env::temp_dir().join(format!("aipc-node-core-anchor-env-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        let auth_signer = AuthoritySigner::ecdsa_p384("k1", "issuer", &[5u8; 48]).unwrap();
        let auth_mldsa = AuthoritySigner::ml_dsa_65("k1", "issuer", &[5u8; 32]).unwrap();
        let auth_path = dir.join("auth.json");
        fs::write(
            &auth_path,
            serde_json::to_vec(
                &AuthorityTrustStore::default()
                    .with_key(auth_signer.trusted_key())
                    .with_key(auth_mldsa.trusted_key()),
            )
            .unwrap(),
        )
        .unwrap();

        let verifier_p384 = VerifierSigner::ecdsa_p384(
            "vk-1",
            "ext-verifier",
            "reference-observer-v1",
            VerifierKind::Independent,
            &[42u8; 48],
        )
        .unwrap();
        let verifier_mldsa = VerifierSigner::ml_dsa_65(
            "vk-1",
            "ext-verifier",
            "reference-observer-v1",
            VerifierKind::Independent,
            &[42u8; 32],
        )
        .unwrap();
        let verifier_trust_path = dir.join("verifier-trust.json");
        fs::write(
            &verifier_trust_path,
            serde_json::to_vec(
                &VerifierTrustStore::default()
                    .with_key(verifier_p384.trusted_key())
                    .with_key(verifier_mldsa.trusted_key()),
            )
            .unwrap(),
        )
        .unwrap();

        let custody_p384 = VerifierSigner::ecdsa_p384(
            "ck-1",
            "custody",
            "checkpoint-custody-v1",
            VerifierKind::Independent,
            &[43u8; 48],
        )
        .unwrap();
        let custody_mldsa = VerifierSigner::ml_dsa_65(
            "ck-1",
            "custody",
            "checkpoint-custody-v1",
            VerifierKind::Independent,
            &[43u8; 32],
        )
        .unwrap();
        let mut ledger = EvidenceLedger::default();
        ledger
            .append(
                EvidenceEnvelope::issue(
                    "ev-1",
                    aipc_evidence::EvidenceType::IndependentObservation,
                    "sub-1",
                    vec!["cl-1".into()],
                    "collector-1",
                    aipc_evidence::ProducerRole::IndependentCollector,
                    100,
                    100,
                    None,
                    vec![],
                    serde_json::json!({"ok": true}),
                    None,
                    0,
                    None,
                )
                .unwrap(),
            )
            .unwrap();
        let checkpoint =
            aipc_evidence::issue_hybrid_checkpoint(&[&custody_p384, &custody_mldsa], &ledger, 110)
                .unwrap();
        let anchor_path = dir.join("anchor.json");
        fs::write(&anchor_path, serde_json::to_vec(&checkpoint).unwrap()).unwrap();
        let custody_trust_path = dir.join("custody-trust.json");
        fs::write(
            &custody_trust_path,
            serde_json::to_vec(
                &VerifierTrustStore::default()
                    .with_key(custody_p384.trusted_key())
                    .with_key(custody_mldsa.trusted_key()),
            )
            .unwrap(),
        )
        .unwrap();

        unsafe {
            env::set_var("AIPC_DB_HOST", "127.0.0.1");
            env::set_var("AIPC_DB_PORT", "5432");
            env::set_var("AIPC_DB_NAME", "aipc");
            env::set_var("AIPC_DB_USER", "aipc_node");
            env::set_var("AIPC_DB_PASSWORD", "node-secret");
            env::set_var("AIPC_AUTHORITY_TRUST_FILE", &auth_path);
            env::set_var("AIPC_VERIFIER_TRUST_FILE", &verifier_trust_path);
            env::set_var("AIPC_LEDGER_ANCHOR_FILE", &anchor_path);
            env::remove_var("AIPC_CHECKPOINT_TRUST_FILE");
        }
        assert!(NodeConfig::from_env().is_err());

        unsafe {
            env::set_var("AIPC_CHECKPOINT_TRUST_FILE", &custody_trust_path);
        }
        let cfg = NodeConfig::from_env().unwrap();
        assert_eq!(cfg.verifier_trust.keys.len(), 2);
        assert!(cfg.ledger_anchor.is_some());

        let _ = fs::remove_dir_all(&dir);
    }
}
