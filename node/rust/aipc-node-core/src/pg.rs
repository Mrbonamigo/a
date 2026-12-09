//! Native PostgreSQL transport for the node.
//!
//! v2 spawned one `psql` process per query and piped SQL text through stdin. v3 keeps
//! a bounded pool of wire-protocol connections instead: no process per request, no
//! client binary on the runtime host, TLS when the database is not on loopback, and
//! real transactions with parameterized statements on the hot paths.

use std::{
    net::IpAddr,
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};

use postgres::{Client, NoTls, SimpleQueryMessage, config::Config as PgConfig};

use crate::{NodeConfig, NodeError};

/// How the node protects the connection to PostgreSQL (`AIPC_DB_SSLMODE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbTlsMode {
    /// Plaintext. Accepted automatically only for loopback hosts and Unix sockets.
    Disable,
    /// Plaintext to a network host, accepted only when spelled out as `disable-insecure`.
    DisableInsecure,
    /// TLS with certificate chain and host name verification.
    VerifyFull,
}

impl DbTlsMode {
    /// Resolves the mode for `host`: explicit value if given, otherwise plaintext on
    /// loopback and verified TLS everywhere else.
    pub fn resolve(value: Option<&str>, host: &str) -> Result<Self, NodeError> {
        let loopback = is_loopback(host);
        match value.map(str::trim) {
            None | Some("") => Ok(if loopback {
                Self::Disable
            } else {
                Self::VerifyFull
            }),
            Some("disable") if loopback => Ok(Self::Disable),
            Some("disable") => Err(NodeError::Config(format!(
                "AIPC_DB_SSLMODE=disable refused for non-loopback host {host}; use verify-full, or disable-insecure to accept plaintext credentials on the network"
            ))),
            Some("disable-insecure") => Ok(Self::DisableInsecure),
            Some("verify-full") => Ok(Self::VerifyFull),
            Some(other) => Err(NodeError::Config(format!(
                "AIPC_DB_SSLMODE must be disable, verify-full or disable-insecure (got {other})"
            ))),
        }
    }

    fn plaintext(&self) -> bool {
        !matches!(self, Self::VerifyFull)
    }
}

/// True for `localhost`, loopback IP addresses and Unix socket paths.
pub fn is_loopback(host: &str) -> bool {
    if host.starts_with('/') || host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.trim_matches(|c| c == '[' || c == ']')
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Connection parameters shared by the pool and by one-off administrative connections.
#[derive(Clone)]
pub(crate) struct Connector {
    host: String,
    port: u16,
    tls: DbTlsMode,
    root_cert: Option<std::path::PathBuf>,
    connect_timeout: Duration,
}

impl Connector {
    pub(crate) fn from_config(config: &NodeConfig) -> Self {
        Self {
            host: config.db_host.clone(),
            port: config.db_port,
            tls: config.db_tls.clone(),
            root_cert: config.db_root_cert.clone(),
            connect_timeout: Duration::from_secs(10),
        }
    }

    pub(crate) fn connect(
        &self,
        user: &str,
        password: &str,
        database: &str,
    ) -> Result<Client, NodeError> {
        let mut pg = PgConfig::new();
        pg.host(&self.host)
            .port(self.port)
            .user(user)
            .password(password)
            .dbname(database)
            .application_name("aipc-node")
            .connect_timeout(self.connect_timeout);
        let result = if self.tls.plaintext() {
            pg.connect(NoTls)
        } else {
            pg.ssl_mode(postgres::config::SslMode::Require);
            pg.connect(self.tls_connector()?)
        };
        result.map_err(|error| NodeError::Database(describe(&error)))
    }

    fn tls_connector(&self) -> Result<tokio_postgres_rustls::MakeRustlsConnect, NodeError> {
        let mut roots = rustls::RootCertStore::empty();
        match &self.root_cert {
            Some(path) => {
                let pem = std::fs::read(path).map_err(|error| {
                    NodeError::Config(format!(
                        "cannot read AIPC_DB_SSLROOTCERT {}: {error}",
                        path.display()
                    ))
                })?;
                for cert in rustls_pemfile::certs(&mut pem.as_slice()) {
                    let cert = cert.map_err(|error| {
                        NodeError::Config(format!("invalid AIPC_DB_SSLROOTCERT: {error}"))
                    })?;
                    roots.add(cert).map_err(|error| {
                        NodeError::Config(format!("invalid AIPC_DB_SSLROOTCERT: {error}"))
                    })?;
                }
                if roots.is_empty() {
                    return Err(NodeError::Config(
                        "AIPC_DB_SSLROOTCERT holds no certificates".into(),
                    ));
                }
            }
            None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| NodeError::Config(format!("TLS configuration: {error}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(tokio_postgres_rustls::MakeRustlsConnect::new(config))
    }
}

/// Bounded pool of runtime connections (role `AIPC_DB_USER`).
pub(crate) struct Pool {
    connector: Connector,
    user: String,
    password: String,
    database: String,
    max: usize,
    acquire_timeout: Duration,
    state: Mutex<PoolState>,
    available: Condvar,
}

struct PoolState {
    idle: Vec<Client>,
    open: usize,
}

impl Pool {
    pub(crate) fn new(config: &NodeConfig) -> Self {
        Self {
            connector: Connector::from_config(config),
            user: config.db_user.clone(),
            password: config.db_password.clone(),
            database: config.db_name.clone(),
            max: config.db_pool_size.max(1),
            acquire_timeout: Duration::from_secs(15),
            state: Mutex::new(PoolState {
                idle: Vec::new(),
                open: 0,
            }),
            available: Condvar::new(),
        }
    }

    pub(crate) fn get(&self) -> Result<PooledClient<'_>, NodeError> {
        let mut state = self.lock();
        loop {
            while let Some(client) = state.idle.pop() {
                if client.is_closed() {
                    state.open -= 1;
                    continue;
                }
                return Ok(PooledClient {
                    pool: self,
                    client: Some(client),
                });
            }
            if state.open < self.max {
                state.open += 1;
                drop(state);
                return match self
                    .connector
                    .connect(&self.user, &self.password, &self.database)
                {
                    Ok(client) => Ok(PooledClient {
                        pool: self,
                        client: Some(client),
                    }),
                    Err(error) => {
                        self.lock().open -= 1;
                        self.available.notify_one();
                        Err(error)
                    }
                };
            }
            let (next, timeout) = self
                .available
                .wait_timeout(state, self.acquire_timeout)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next;
            if timeout.timed_out() && state.idle.is_empty() && state.open >= self.max {
                return Err(NodeError::Database(format!(
                    "connection pool exhausted ({} connections busy for {:?})",
                    self.max, self.acquire_timeout
                )));
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PoolState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn release(&self, client: Option<Client>) {
        let mut state = self.lock();
        match client {
            Some(client) if !client.is_closed() => state.idle.push(client),
            _ => state.open -= 1,
        }
        drop(state);
        self.available.notify_one();
    }
}

/// A connection on loan from the pool. Dropping it returns it; `discard` closes it.
pub(crate) struct PooledClient<'a> {
    pool: &'a Pool,
    client: Option<Client>,
}

impl PooledClient<'_> {
    pub(crate) fn client(&mut self) -> &mut Client {
        self.client.as_mut().expect("pooled client present")
    }

    /// Closes the connection instead of returning it (unknown transaction state).
    pub(crate) fn discard(mut self) {
        self.client.take();
    }
}

impl Drop for PooledClient<'_> {
    fn drop(&mut self) {
        self.pool.release(self.client.take());
    }
}

/// Runs a SQL script over the simple-query protocol and renders rows the way the v2
/// `psql -t -A` transport did (`|` between columns, newline between rows, NULL as
/// empty), so existing callers keep their parsing. On error the session is rolled
/// back; if that fails too, the caller must discard the connection.
pub(crate) fn simple_script(client: &mut Client, sql: &str) -> Result<String, ScriptError> {
    match client.simple_query(sql) {
        Ok(messages) => {
            let mut rows = Vec::new();
            for message in messages {
                if let SimpleQueryMessage::Row(row) = message {
                    let columns: Vec<&str> = (0..row.len())
                        .map(|index| row.get(index).unwrap_or(""))
                        .collect();
                    rows.push(columns.join("|"));
                }
            }
            Ok(rows.join("\n").trim().to_owned())
        }
        Err(error) => {
            let detail = describe(&error);
            let healthy = !client.is_closed() && client.batch_execute("ROLLBACK").is_ok();
            Err(ScriptError { detail, healthy })
        }
    }
}

pub(crate) struct ScriptError {
    pub(crate) detail: String,
    pub(crate) healthy: bool,
}

/// Formats a driver error with severity, SQLSTATE and server message, e.g.
/// `ERROR 23505: duplicate key value violates unique constraint "decisions_nonce_key"`.
pub(crate) fn describe(error: &postgres::Error) -> String {
    match error.as_db_error() {
        Some(db) => {
            let mut text = format!("{} {}: {}", db.severity(), db.code().code(), db.message());
            if let Some(detail) = db.detail() {
                text.push_str(&format!(" ({detail})"));
            }
            text
        }
        None => {
            // Keep the cause chain: "error performing TLS handshake" alone does not say
            // that the certificate was untrusted.
            let mut text = error.to_string();
            let mut source = std::error::Error::source(error);
            while let Some(cause) = source {
                text.push_str(&format!(": {cause}"));
                source = cause.source();
            }
            text
        }
    }
}

/// True when the server refused a statement for a unique-constraint violation.
pub(crate) fn is_unique_violation(error: &postgres::Error) -> bool {
    error.code() == Some(&postgres::error::SqlState::UNIQUE_VIOLATION)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_detection_covers_names_addresses_and_sockets() {
        for host in [
            "localhost",
            "127.0.0.1",
            "127.8.9.1",
            "::1",
            "[::1]",
            "/var/run/postgresql",
        ] {
            assert!(is_loopback(host), "{host}");
        }
        for host in ["db.internal", "10.0.0.5", "postgres", "2001:db8::1"] {
            assert!(!is_loopback(host), "{host}");
        }
    }

    #[test]
    fn tls_mode_defaults_to_verified_tls_off_loopback() {
        assert_eq!(
            DbTlsMode::resolve(None, "127.0.0.1").unwrap(),
            DbTlsMode::Disable
        );
        assert_eq!(
            DbTlsMode::resolve(None, "db.internal").unwrap(),
            DbTlsMode::VerifyFull
        );
        assert!(DbTlsMode::resolve(Some("disable"), "db.internal").is_err());
        assert_eq!(
            DbTlsMode::resolve(Some("disable-insecure"), "db.internal").unwrap(),
            DbTlsMode::DisableInsecure
        );
        assert_eq!(
            DbTlsMode::resolve(Some("verify-full"), "localhost").unwrap(),
            DbTlsMode::VerifyFull
        );
        assert!(DbTlsMode::resolve(Some("prefer"), "localhost").is_err());
    }
}
