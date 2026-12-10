//! HTTP transport of the Node: TLS listener, bounded request parsing, responses, errors.

use super::*;

pub(crate) struct ConnectionGuard {
    pub(crate) active: Arc<AtomicUsize>,
}

impl ConnectionGuard {
    pub(crate) fn try_acquire(active: &Arc<AtomicUsize>) -> Option<Self> {
        active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < MAX_CONCURRENT_CONNECTIONS).then_some(current + 1)
            })
            .ok()
            .map(|_| Self {
                active: Arc::clone(active),
            })
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A byte stream carrying one HTTP exchange: a plain TCP socket or a TLS session.
pub(crate) trait Connection: Read + Write {}

impl<T: Read + Write> Connection for T {}

/// How the API listener protects connections.
///
/// `AIPC_NODE_TLS_CERT_FILE` + `AIPC_NODE_TLS_KEY_FILE` (PEM) turn TLS on. Without
/// them the Node serves plaintext only on a loopback bind address; any other address
/// needs TLS, or `AIPC_NODE_TLS=disable-insecure` for deployments that terminate TLS
/// in front of the Node, because bearer tokens and payloads would cross the network
/// in the clear.
pub(crate) fn listener_tls(bind: &str) -> Result<Option<Arc<rustls::ServerConfig>>, String> {
    let setting = |name: &str| {
        std::env::var(name)
            .ok()
            .filter(|value| !value.trim().is_empty())
    };
    listener_tls_from(
        bind,
        setting("AIPC_NODE_TLS_CERT_FILE"),
        setting("AIPC_NODE_TLS_KEY_FILE"),
        setting("AIPC_NODE_TLS"),
    )
}

pub(crate) fn listener_tls_from(
    bind: &str,
    cert: Option<String>,
    key: Option<String>,
    mode: Option<String>,
) -> Result<Option<Arc<rustls::ServerConfig>>, String> {
    match (cert, key) {
        (Some(cert), Some(key)) => {
            let cert_pem = std::fs::read(&cert)
                .map_err(|error| format!("cannot read AIPC_NODE_TLS_CERT_FILE {cert}: {error}"))?;
            let key_pem = std::fs::read(&key)
                .map_err(|error| format!("cannot read AIPC_NODE_TLS_KEY_FILE {key}: {error}"))?;
            server_tls_config(&cert_pem, &key_pem).map(Some)
        }
        (None, None) => {
            let host = bind.rsplit_once(':').map_or(bind, |(host, _)| host);
            if aipc_node_core::is_loopback(host) {
                return Ok(None);
            }
            match mode.as_deref() {
                Some("disable-insecure") => {
                    eprintln!(
                        "warning: serving plaintext HTTP on {bind}; session tokens and payloads are readable on the network unless TLS is terminated in front of the Node"
                    );
                    Ok(None)
                }
                _ => Err(format!(
                    "refusing to serve plaintext HTTP on non-loopback address {bind}: set AIPC_NODE_TLS_CERT_FILE and AIPC_NODE_TLS_KEY_FILE, or AIPC_NODE_TLS=disable-insecure"
                )),
            }
        }
        _ => Err("AIPC_NODE_TLS_CERT_FILE and AIPC_NODE_TLS_KEY_FILE must be set together".into()),
    }
}

/// Builds the server TLS configuration (TLS 1.2 and 1.3, no client certificates;
/// callers authenticate with session tokens).
pub(crate) fn server_tls_config(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<rustls::ServerConfig>, String> {
    let certs = rustls_pemfile::certs(&mut &*cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("invalid TLS certificate file: {error}"))?;
    if certs.is_empty() {
        return Err("TLS certificate file holds no certificates".into());
    }
    let key = rustls_pemfile::private_key(&mut &*key_pem)
        .map_err(|error| format!("invalid TLS key file: {error}"))?
        .ok_or("TLS key file holds no private key")?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("TLS configuration: {error}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|error| {
            format!("TLS certificate and key do not form a usable identity: {error}")
        })?;
    Ok(Arc::new(config))
}

pub(crate) struct ApiError {
    pub(crate) status: u16,
    pub(crate) message: String,
}

impl ApiError {
    pub(crate) fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
    pub(crate) fn bad_request(message: impl Into<String>) -> Self {
        Self::new(400, message)
    }
    pub(crate) fn forbidden(message: impl Into<String>) -> Self {
        Self::new(403, message)
    }
    pub(crate) fn conflict(message: impl Into<String>) -> Self {
        Self::new(409, message)
    }
    pub(crate) fn unprocessable(message: impl Into<String>) -> Self {
        Self::new(422, message)
    }
    pub(crate) fn internal(message: impl Into<String>) -> Self {
        Self::new(500, message)
    }
}

pub(crate) fn map_node_error(error: NodeError) -> ApiError {
    match error {
        NodeError::Conflict(detail) => ApiError::conflict(detail),
        NodeError::Contract(detail) => ApiError::unprocessable(detail),
        other => ApiError::internal(other.to_string()),
    }
}

pub(crate) fn parse_json<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(body).map_err(|error| ApiError::unprocessable(error.to_string()))
}

pub(crate) fn http_json<T: serde::Serialize>(
    stream: &mut dyn Connection,
    status: u16,
    value: &T,
) -> Result<(), ApiError> {
    let body =
        serde_json::to_string(value).map_err(|error| ApiError::internal(error.to_string()))?;
    http_response(stream, status, &body).map_err(|error| ApiError::internal(error.to_string()))
}

pub(crate) struct HttpHead {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) content_length: usize,
    pub(crate) initial_body: Vec<u8>,
}

pub(crate) struct HttpRequest {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) body: Vec<u8>,
}

/// Reads and parses the request head. Framing is decided here and only here: the head
/// is parsed by `httparse` (strict token and whitespace rules), a request has either no
/// body or exactly one `Content-Length`, and `Transfer-Encoding` is refused, so there is
/// a single interpretation of where a request ends.
pub(crate) fn read_http_headers(
    stream: &mut dyn Connection,
    deadline: Instant,
) -> Result<HttpHead, ApiError> {
    let mut buffer = Vec::with_capacity(2048);
    let mut temporary = [0u8; 4096];
    loop {
        if Instant::now() > deadline {
            return Err(ApiError::new(408, "request header deadline exceeded"));
        }
        let read = stream
            .read(&mut temporary)
            .map_err(|error| ApiError::bad_request(error.to_string()))?;
        if read == 0 {
            return Err(ApiError::bad_request("connection closed before headers"));
        }
        buffer.extend_from_slice(&temporary[..read]);
        match parse_http_head(&buffer)? {
            Some(head) => return Ok(head),
            None if buffer.len() > MAX_HEADER_BYTES => {
                return Err(ApiError::new(431, "request headers exceed 16 KiB limit"));
            }
            None => {}
        }
    }
}

/// Parses a complete request head from `buffer`, or returns `None` when more bytes are
/// needed. Bytes after the head are kept as the start of the body.
pub(crate) fn parse_http_head(buffer: &[u8]) -> Result<Option<HttpHead>, ApiError> {
    let mut storage = [httparse::EMPTY_HEADER; MAX_HEADER_COUNT];
    let mut request = httparse::Request::new(&mut storage);
    let header_end = match request.parse(buffer) {
        Ok(httparse::Status::Complete(length)) => length,
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(httparse::Error::TooManyHeaders) => {
            return Err(ApiError::new(431, "too many request headers"));
        }
        Err(error) => return Err(ApiError::bad_request(format!("malformed request: {error}"))),
    };
    if header_end > MAX_HEADER_BYTES {
        return Err(ApiError::new(431, "request headers exceed 16 KiB limit"));
    }
    if request.version != Some(1) {
        return Err(ApiError::new(505, "only HTTP/1.1 is supported"));
    }
    let method = request.method.unwrap_or_default().to_owned();
    let path = request.path.unwrap_or_default().to_owned();
    if !path.starts_with('/') {
        return Err(ApiError::bad_request(
            "request target must be an origin-form path",
        ));
    }
    let mut headers = Vec::with_capacity(request.headers.len());
    let mut content_length: Option<usize> = None;
    for header in request.headers.iter() {
        let value = std::str::from_utf8(header.value)
            .map_err(|_| ApiError::bad_request("header value is not UTF-8"))?
            .trim();
        if header.name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(ApiError::new(501, "Transfer-Encoding is not supported"));
        }
        if header.name.eq_ignore_ascii_case("content-length") {
            // Digits only: `usize::from_str` would also accept a leading `+`.
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(ApiError::bad_request("invalid Content-Length header"));
            }
            let length = value
                .parse::<usize>()
                .map_err(|_| ApiError::bad_request("invalid Content-Length header"))?;
            if content_length.is_some_and(|previous| previous != length) {
                return Err(ApiError::bad_request("conflicting Content-Length headers"));
            }
            content_length = Some(length);
        }
        headers.push((header.name.to_owned(), value.to_owned()));
    }
    Ok(Some(HttpHead {
        method,
        path,
        headers,
        content_length: content_length.unwrap_or(0),
        initial_body: buffer[header_end..].to_vec(),
    }))
}

pub(crate) fn read_http_body(
    stream: &mut dyn Connection,
    mut initial_body: Vec<u8>,
    content_length: usize,
    deadline: Instant,
) -> Result<Vec<u8>, ApiError> {
    if content_length > MAX_BODY_BYTES {
        return Err(ApiError::new(413, "request payload exceeds 1 MiB limit"));
    }
    if content_length == 0 {
        return Ok(Vec::new());
    }
    if initial_body.len() >= content_length {
        initial_body.truncate(content_length);
        return Ok(initial_body);
    }
    let mut body = Vec::with_capacity(content_length);
    body.extend_from_slice(&initial_body);
    let mut temporary = [0u8; 8192];
    while body.len() < content_length {
        if Instant::now() > deadline {
            return Err(ApiError::new(408, "request body deadline exceeded"));
        }
        let remaining = content_length - body.len();
        let to_read = remaining.min(temporary.len());
        let read = stream
            .read(&mut temporary[..to_read])
            .map_err(|error| ApiError::bad_request(error.to_string()))?;
        if read == 0 {
            return Err(ApiError::bad_request("connection closed before full body"));
        }
        body.extend_from_slice(&temporary[..read]);
    }
    Ok(body)
}

pub(crate) fn http_response(
    stream: &mut dyn Connection,
    status: u16,
    body: &str,
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        505 => "HTTP Version Not Supported",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}
