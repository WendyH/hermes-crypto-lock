//! Local IPC between the lease broker and its callers (`--token`, `--secrets`
//! and the Hermes secret-source plugin).
//!
//! One request per connection, newline-delimited JSON. The transport is a named
//! pipe (Windows) or a `0600` Unix socket (POSIX) — never TCP.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::guard::SensitiveBytes;

/// Bumped together with the wire contract; a mismatch is an explicit error.
pub const IPC_VERSION: u8 = 1;
/// Must stay in sync with the plugin's limit; a larger response is refused
/// before anything secret leaves the broker.
///
/// Raised from 64 KiB to 256 KiB for `GET /catalog`: a model catalog is
/// metadata bounded by the server config, and a large deployment (100+ models
/// with thinking levels) does not fit into 64 KiB. Old callers only ever *send*
/// short lines, so this stays backward compatible in both directions.
pub const MAX_LINE: usize = 256 * 1024;

pub const ERROR_LEASE_EXPIRED: &str = "lease_expired_or_revoked";
/// The lease ran out its clock: a new approval is the way back.
pub const ERROR_LEASE_EXPIRED_ONLY: &str = "lease_expired";
/// The server invalidated the lease early (restart, token rotation, revoke):
/// the token may need attention, so this is not the same as "expired".
pub const ERROR_LEASE_REVOKED: &str = "lease_revoked";
pub const ERROR_ROUTE_NOT_ALLOWED: &str = "route_not_allowed";
pub const ERROR_VERSION_MISMATCH: &str = "ipc_version_mismatch";
pub const ERROR_DENIED: &str = "denied";
pub const ERROR_UNANSWERED: &str = "unanswered";
pub const ERROR_INTERNAL: &str = "internal";
/// The requested name is not listed in `platform_secrets` for this client.
pub const ERROR_PLATFORM_SECRET_NOT_ALLOWED: &str = "platform_secret_not_allowed";
/// The name is configured, but the current lease did not deliver it (yet).
pub const ERROR_PLATFORM_SECRET_UNAVAILABLE: &str = "platform_secret_unavailable";

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    Token {
        route: String,
    },
    Secrets,
    Health,
    Renew,
    /// A new message in the agent's chat. The broker may use it to start one
    /// new approval after an unanswered request; it never mints a token.
    Activity,
    /// The client's model catalog (`GET /api/v1/models`), fetched by the broker
    /// with its live lease. Metadata only — the generator projects it into the
    /// Hermes config and never writes a secret.
    Catalog,
    /// A startup credential (a bot token) that stays readable for the whole
    /// lease. Unlike `Secrets` this does not consume the value: a gateway
    /// restart must not need a new approval just to read it again.
    PlatformSecret {
        name: String,
    },
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("malformed request line")]
    Malformed,
    #[error("unsupported IPC version")]
    VersionMismatch,
}

impl Request {
    /// Parses `METHOD /path?key=value...` where every call carries `v=1`.
    pub fn parse(line: &str) -> Result<Self, ProtocolError> {
        let line = line.trim_end_matches(['\r', '\n']);
        let (method, target) = line.split_once(' ').ok_or(ProtocolError::Malformed)?;
        let (path, query) = match target.split_once('?') {
            Some((path, query)) => (path, query),
            None => (target, ""),
        };
        let mut params = BTreeMap::new();
        for pair in query.split('&').filter(|pair| !pair.is_empty()) {
            let (key, value) = pair.split_once('=').ok_or(ProtocolError::Malformed)?;
            if params.insert(key, value).is_some() {
                return Err(ProtocolError::Malformed);
            }
        }
        if params.remove("v") != Some("1") {
            return Err(ProtocolError::VersionMismatch);
        }
        match (method, path) {
            ("GET", "/token") => {
                let route = params.remove("route").ok_or(ProtocolError::Malformed)?;
                if params.pop_first().is_some()
                    || route.is_empty()
                    || route.len() > 64
                    || !route.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')
                    })
                {
                    return Err(ProtocolError::Malformed);
                }
                Ok(Self::Token {
                    route: route.to_string(),
                })
            }
            ("GET", "/secrets") if params.is_empty() => Ok(Self::Secrets),
            ("GET", "/platform-secret") => {
                let name = params.remove("name").ok_or(ProtocolError::Malformed)?;
                let bytes = name.as_bytes();
                let valid = !bytes.is_empty()
                    && bytes.len() <= 64
                    && (bytes[0].is_ascii_uppercase() || bytes[0] == b'_')
                    && bytes
                        .iter()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_');
                if params.pop_first().is_some() || !valid {
                    return Err(ProtocolError::Malformed);
                }
                Ok(Self::PlatformSecret {
                    name: name.to_string(),
                })
            }
            ("GET", "/health") if params.is_empty() => Ok(Self::Health),
            ("GET", "/catalog") if params.is_empty() => Ok(Self::Catalog),
            ("POST", "/renew") if params.is_empty() => Ok(Self::Renew),
            ("POST", "/activity") if params.is_empty() => Ok(Self::Activity),
            _ => Err(ProtocolError::Malformed),
        }
    }

    pub fn to_line(&self) -> String {
        match self {
            Self::Token { route } => {
                format!("GET /token?route={route}&v={IPC_VERSION}")
            }
            Self::Secrets => format!("GET /secrets?v={IPC_VERSION}"),
            Self::PlatformSecret { name } => {
                format!("GET /platform-secret?name={name}&v={IPC_VERSION}")
            }
            Self::Health => format!("GET /health?v={IPC_VERSION}"),
            Self::Renew => format!("POST /renew?v={IPC_VERSION}"),
            Self::Activity => format!("POST /activity?v={IPC_VERSION}"),
            Self::Catalog => format!("GET /catalog?v={IPC_VERSION}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
pub struct PlatformSecretResponse {
    pub v: u8,
    pub name: String,
    pub value: String,
}

#[derive(Serialize, Deserialize)]
pub struct TokenResponse {
    pub v: u8,
    pub access_token: String,
    /// Whole seconds left before the lease expires.
    pub expires_in: u64,
}

/// The only object `vault-client --token` writes to stdout, exactly as
/// Hermes' `key_cmd` contract expects.
#[derive(Serialize)]
pub struct TokenOutput {
    pub access_token: String,
    pub expires_in: u64,
}

#[derive(Serialize, Deserialize)]
pub struct SecretsResponse {
    pub v: u8,
    pub secrets: BTreeMap<String, String>,
}

/// Answer to `GET /health`. Deserializable as well: the CLI reads it back over
/// IPC to report the routes a lease actually carries. `state` is an owned
/// `String` for that reason — a `&'static str` only deserializes borrowing from
/// a `'static` input, which a line read from the broker is not.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HealthResponse {
    pub v: u8,
    pub ok: bool,
    /// `active`, `pending`, `unanswered`, `denied` or `expired`.
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_expires_at: Option<String>,
    pub routes: Vec<String>,
    pub revoked: bool,
}

/// Answer to `POST /activity`. The plugin turns `requested`/`pending`/`denied`
/// into a short chat reply instead of letting the agent call the provider
/// without a lease.
#[derive(Serialize)]
pub struct ActivityResponse {
    pub v: u8,
    pub ok: bool,
    /// `active`, `pending`, `requested` or `denied`.
    pub state: &'static str,
}

impl ActivityResponse {
    pub fn new(state: &'static str) -> Self {
        Self {
            v: IPC_VERSION,
            ok: state == "active" || state == "requested" || state == "pending",
            state,
        }
    }
}

#[derive(Serialize)]
pub struct RenewResponse {
    pub v: u8,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_expires_at: Option<String>,
}

/// Answer to `GET /catalog`: the server's catalog document, verbatim.
#[derive(Serialize, Deserialize)]
pub struct CatalogResponse {
    pub v: u8,
    pub catalog: serde_json::Value,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub v: u8,
    pub ok: bool,
    pub error: ErrorBody,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
}

impl ErrorResponse {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            v: IPC_VERSION,
            ok: false,
            error: ErrorBody {
                code: code.to_string(),
                message: message.into(),
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

pub struct Listener(platform::Listener);

pub struct Connection(platform::Connection);

impl Listener {
    pub async fn bind(path: &Path) -> io::Result<Self> {
        platform::Listener::bind(path).await.map(Self)
    }

    pub async fn accept(&mut self) -> io::Result<Connection> {
        self.0.accept().await.map(Connection)
    }
}

impl Connection {
    pub async fn read_line(&mut self) -> io::Result<Option<String>> {
        self.0.read_line(MAX_LINE).await
    }

    pub async fn write_line(&mut self, line: &[u8]) -> io::Result<()> {
        self.0.write_line(line).await
    }
}

/// Connects, sends one request and returns the first response line.
pub async fn request(
    path: &Path,
    line: &str,
    connect_wait: Duration,
    response_wait: Duration,
) -> io::Result<SensitiveBytes> {
    let connected = tokio::time::timeout(
        connect_wait,
        platform::Connection::connect(path, connect_wait),
    )
    .await
    .map_err(|_| timeout_error("broker did not accept the connection"))??;
    let mut connection = Connection(connected);
    connection.write_line(line.as_bytes()).await?;
    let response = tokio::time::timeout(response_wait, connection.read_line())
        .await
        .map_err(|_| timeout_error("broker did not answer"))??;
    let response = response
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "broker closed the pipe"))?;
    Ok(SensitiveBytes::new(response.into_bytes()))
}

fn timeout_error(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, message)
}

async fn read_line<S>(stream: &mut S, max: usize) -> io::Result<Option<String>>
where
    S: AsyncRead + Unpin,
{
    let mut buffer = Vec::with_capacity(256);
    let mut chunk = [0u8; 1024];
    loop {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            if buffer.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(position) = chunk[..read].iter().position(|byte| *byte == b'\n') {
            buffer.extend_from_slice(&chunk[..position]);
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ipc line is too long",
            ));
        }
    }
    if buffer.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ipc line is too long",
        ));
    }
    let text = String::from_utf8(buffer)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ipc line is not UTF-8"))?;
    Ok(Some(text.trim_end_matches('\r').to_string()))
}

async fn write_line<S>(stream: &mut S, line: &[u8]) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let mut payload = Vec::with_capacity(line.len() + 1);
    payload.extend_from_slice(line);
    payload.push(b'\n');
    stream.write_all(&payload).await?;
    stream.flush().await
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::path::PathBuf;
    use tokio::net::{UnixListener, UnixStream};

    pub struct Listener {
        listener: UnixListener,
        path: PathBuf,
    }

    pub struct Connection(UnixStream);

    impl Listener {
        pub async fn bind(path: &Path) -> io::Result<Self> {
            // A live listener must win: never unlink another broker's socket.
            if path.exists() {
                match UnixStream::connect(path).await {
                    Ok(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::AddrInUse,
                            format!(
                                "another broker is already listening on `{}`",
                                path.display()
                            ),
                        ));
                    }
                    Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                        let meta = std::fs::symlink_metadata(path)?;
                        if !meta.file_type().is_socket() {
                            return Err(io::Error::new(
                                io::ErrorKind::AddrInUse,
                                format!("`{}` exists and is not a socket", path.display()),
                            ));
                        }
                        std::fs::remove_file(path)?;
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => return Err(err),
                }
            }
            let listener = UnixListener::bind(path)?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
            Ok(Self {
                listener,
                path: path.to_owned(),
            })
        }

        pub async fn accept(&mut self) -> io::Result<Connection> {
            self.listener
                .accept()
                .await
                .map(|(stream, _)| Connection(stream))
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    impl Connection {
        pub async fn connect(path: &Path, _wait: Duration) -> io::Result<Self> {
            UnixStream::connect(path).await.map(Self)
        }

        pub async fn read_line(&mut self, max: usize) -> io::Result<Option<String>> {
            read_line(&mut self.0, max).await
        }

        pub async fn write_line(&mut self, line: &[u8]) -> io::Result<()> {
            super::write_line(&mut self.0, line).await
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::path::PathBuf;
    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };

    const ERROR_PIPE_BUSY: i32 = 231;

    pub struct Listener {
        path: PathBuf,
        next: Option<NamedPipeServer>,
    }

    pub enum Connection {
        Server(NamedPipeServer),
        Client(NamedPipeClient),
    }

    impl Listener {
        pub async fn bind(path: &Path) -> io::Result<Self> {
            let next = ServerOptions::new()
                .first_pipe_instance(true)
                .create(path)?;
            Ok(Self {
                path: path.to_owned(),
                next: Some(next),
            })
        }

        pub async fn accept(&mut self) -> io::Result<Connection> {
            if self.next.is_none() {
                self.next = Some(ServerOptions::new().create(&self.path)?);
            }
            let server = self
                .next
                .take()
                .ok_or_else(|| io::Error::other("named pipe instance is missing"))?;
            server.connect().await?;
            // Queue the next instance immediately; a client that arrives in
            // between sees ERROR_PIPE_BUSY and retries inside `connect`.
            self.next = Some(ServerOptions::new().create(&self.path)?);
            Ok(Connection::Server(server))
        }
    }

    impl Connection {
        pub async fn connect(path: &Path, wait: Duration) -> io::Result<Self> {
            let deadline = tokio::time::Instant::now() + wait;
            loop {
                match ClientOptions::new().open(path) {
                    Ok(client) => return Ok(Self::Client(client)),
                    Err(err)
                        if err.raw_os_error() == Some(ERROR_PIPE_BUSY)
                            || err.kind() == io::ErrorKind::NotFound =>
                    {
                        if tokio::time::Instant::now() >= deadline {
                            return Err(err);
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        pub async fn read_line(&mut self, max: usize) -> io::Result<Option<String>> {
            match self {
                Self::Server(stream) => read_line(stream, max).await,
                Self::Client(stream) => read_line(stream, max).await,
            }
        }

        pub async fn write_line(&mut self, line: &[u8]) -> io::Result<()> {
            match self {
                Self::Server(stream) => super::write_line(stream, line).await,
                Self::Client(stream) => super::write_line(stream, line).await,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_supported_request() {
        assert_eq!(
            Request::parse("GET /token?route=openai&v=1").unwrap(),
            Request::Token {
                route: "openai".to_string()
            }
        );
        assert_eq!(
            Request::parse("GET /secrets?v=1").unwrap(),
            Request::Secrets
        );
        assert_eq!(Request::parse("GET /health?v=1").unwrap(), Request::Health);
        assert_eq!(Request::parse("POST /renew?v=1").unwrap(), Request::Renew);
        assert_eq!(
            Request::parse("POST /activity?v=1").unwrap(),
            Request::Activity
        );
        assert_eq!(
            Request::parse("GET /catalog?v=1").unwrap(),
            Request::Catalog
        );
        assert_eq!(
            Request::parse("GET /platform-secret?name=TELEGRAM_BOT_TOKEN&v=1").unwrap(),
            Request::PlatformSecret {
                name: "TELEGRAM_BOT_TOKEN".to_string()
            }
        );
    }

    #[test]
    fn version_mismatch_is_not_silently_accepted() {
        assert_eq!(
            Request::parse("GET /token?route=openai&v=2"),
            Err(ProtocolError::VersionMismatch)
        );
        assert_eq!(
            Request::parse("GET /secrets"),
            Err(ProtocolError::VersionMismatch)
        );
    }

    #[test]
    fn malformed_requests_are_rejected() {
        assert_eq!(Request::parse(""), Err(ProtocolError::Malformed));
        assert_eq!(
            Request::parse("GET /token?v=1"),
            Err(ProtocolError::Malformed)
        );
        assert_eq!(
            Request::parse("GET /token?route=../etc&v=1"),
            Err(ProtocolError::Malformed)
        );
        assert_eq!(
            Request::parse("DELETE /secrets?v=1"),
            Err(ProtocolError::Malformed)
        );
        assert_eq!(
            Request::parse("GET /secrets?v=1&v=1"),
            Err(ProtocolError::Malformed)
        );
        // A platform secret is an environment-variable name, not free text:
        // it reaches a query string and then a process environment.
        for bad in [
            "GET /platform-secret?name=&v=1",
            "GET /platform-secret?name=lower&v=1",
            "GET /platform-secret?name=A-B&v=1",
            "GET /platform-secret?name=A&extra=1&v=1",
            "GET /platform-secret?v=1",
        ] {
            assert_eq!(Request::parse(bad), Err(ProtocolError::Malformed), "{bad}");
        }
    }

    #[test]
    fn round_trips_through_the_request_line() {
        for request in [
            Request::Token {
                route: "open-ai_1".to_string(),
            },
            Request::Secrets,
            Request::Health,
            Request::Renew,
            Request::Activity,
            Request::Catalog,
            Request::PlatformSecret {
                name: "TELEGRAM_BOT_TOKEN".to_string(),
            },
        ] {
            assert_eq!(Request::parse(&request.to_line()).unwrap(), request);
        }
    }
}
