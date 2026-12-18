//! One error type for every fleet operation. No variant carries a credential.
use std::fmt;

/// Why a fleet operation failed. Each variant is a bounded failure mode, so a
/// caller can decide to retry, fall back or stop without parsing text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FleetError {
    /// `BRIGADE_HOME` is relative, so the working directory would choose the
    /// hub and its credentials. Python: `RelativeBrigadeHomeError`.
    RelativeBrigadeHome,
    /// No hub, no token, or an unreadable `fleet.toml`.
    Config(String),
    /// A configured token file failed validation. Python: `FleetTokenFileError`
    /// (`code = "token-file-refused"`).
    TokenFile(String),
    /// A message credential was refused or changed mid-operation. `code` is
    /// one of `token_file_invalid`, `admin_token_refused`,
    /// `token_scope_changed`. Nothing was sent, or the answer was discarded.
    Credential { code: &'static str, message: String },
    /// A node identity file exists but is unreadable or invalid.
    Identity(String),
    /// The caller passed a value the wire contract refuses. Nothing was sent.
    InvalidArgument(String),
    /// A cleartext hub that is not loopback. Nothing was sent.
    InsecureHub,
    /// The request did not finish inside its deadline. The hub may have
    /// committed it.
    Timeout { seconds_millis: u64 },
    /// The connection could not be opened. Nothing reached the hub.
    Connect(String),
    /// The connection failed after the request may have been sent.
    Transport(String),
    /// The hub answered with a non-success status.
    Http {
        status: u16,
        /// The hub's machine-readable code, when it sent a well-formed one.
        code: Option<String>,
        /// The hub's `error` text with control characters removed.
        message: Option<String>,
    },
    /// The response body ran past its byte limit.
    ResponseTooLarge { limit: usize },
    /// The hub answered 2xx with a body that breaks the contract.
    InvalidResponse(String),
}

/// A coarse class for callers that only branch on the failure family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    Config,
    Credential,
    InvalidArgument,
    Timeout,
    Connection,
    Auth,
    Client,
    Server,
    Protocol,
}

impl FleetError {
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::RelativeBrigadeHome | Self::Config(_) | Self::Identity(_) | Self::InsecureHub => {
                ErrorKind::Config
            }
            Self::TokenFile(_) | Self::Credential { .. } => ErrorKind::Credential,
            Self::InvalidArgument(_) => ErrorKind::InvalidArgument,
            Self::Timeout { .. } => ErrorKind::Timeout,
            Self::Connect(_) | Self::Transport(_) => ErrorKind::Connection,
            Self::Http {
                status: 401 | 403, ..
            } => ErrorKind::Auth,
            Self::Http { status, .. } if *status >= 500 => ErrorKind::Server,
            Self::Http { .. } => ErrorKind::Client,
            Self::ResponseTooLarge { .. } | Self::InvalidResponse(_) => ErrorKind::Protocol,
        }
    }

    /// The HTTP status, when the hub answered.
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Http { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// The hub's machine-readable code, when it sent one.
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Http { code, .. } => code.as_deref(),
            Self::RelativeBrigadeHome => Some("relative_brigade_home"),
            Self::TokenFile(_) => Some("token-file-refused"),
            Self::Credential { code, .. } => Some(code),
            _ => None,
        }
    }

    /// Whether sending the same request again can succeed. Timeouts,
    /// connection failures, 5xx, 408 and 429 are retryable. A retry is only
    /// safe for a read or a request that carries an idempotency token.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Timeout { .. } | Self::Connect(_) | Self::Transport(_) => true,
            Self::Http { status, .. } => *status >= 500 || matches!(status, 408 | 429),
            _ => false,
        }
    }

    /// Whether the hub may have applied the request although the caller saw a
    /// failure. A connect failure is not ambiguous. A timeout is.
    pub fn outcome_unknown(&self) -> bool {
        matches!(self, Self::Timeout { .. } | Self::Transport(_))
            || matches!(self, Self::Http { status, .. } if *status >= 500)
    }
}

impl fmt::Display for FleetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RelativeBrigadeHome => f.write_str(crate::home::RELATIVE_HOME_REFUSAL),
            Self::Config(m)
            | Self::TokenFile(m)
            | Self::Identity(m)
            | Self::InvalidArgument(m)
            | Self::InvalidResponse(m) => f.write_str(m),
            Self::Credential { message, .. } => f.write_str(message),
            Self::InsecureHub => {
                f.write_str("fleet hub URL must use https (http is allowed only for loopback)")
            }
            Self::Timeout { seconds_millis } => write!(
                f,
                "fleet hub request exceeded {}s",
                *seconds_millis as f64 / 1000.0
            ),
            Self::Connect(m) => write!(f, "fleet hub connection failed: {m}"),
            Self::Transport(m) => write!(f, "fleet hub request failed: {m}"),
            Self::Http {
                status, message, ..
            } => match message {
                Some(m) => write!(f, "fleet hub returned HTTP {status}: {m}"),
                None => write!(f, "fleet hub returned HTTP {status}"),
            },
            Self::ResponseTooLarge { limit } => {
                write!(f, "fleet hub response exceeded {limit} bytes")
            }
        }
    }
}

impl std::error::Error for FleetError {}

pub type Result<T> = std::result::Result<T, FleetError>;
