use thiserror::Error;

#[derive(Debug, Error)]
pub enum TlsError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("Certificate error: {0}")]
    Certificate(String),

    #[error("Handshake error: {0}")]
    Handshake(String),

    #[error("Invalid configuration: {0}")]
    InvalidConfig(String),
}

pub type Result<T> = std::result::Result<T, TlsError>;

impl From<courierust::courierust_tls::TlsError> for TlsError {
    fn from(error: courierust::courierust_tls::TlsError) -> Self {
        use courierust::courierust_tls::TlsError as Cause;
        use std::io::{Error, ErrorKind};
        match error {
            Cause::Certificate(message) => Self::Certificate(message),
            Cause::UnexpectedEof => Self::Io(ErrorKind::UnexpectedEof.into()),
            Cause::Timeout => Self::Io(ErrorKind::TimedOut.into()),
            Cause::WouldBlock => Self::Io(ErrorKind::WouldBlock.into()),
            Cause::Io(message) => Self::Io(Error::other(message)),
            other => Self::Handshake(other.to_string()),
        }
    }
}
