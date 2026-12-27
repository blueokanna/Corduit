use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_HANDLE_EOF, WIN32_ERROR};
use wintun_bindings::Error;

fn has_code(error: &Error, code: WIN32_ERROR) -> bool {
    matches!(error, Error::Io(error) if error.raw_os_error() == Some(code.0 as i32))
}

pub(super) fn session_ended(error: &Error) -> bool {
    matches!(error, Error::ShuttingDown) || has_code(error, ERROR_HANDLE_EOF)
}

pub(super) fn ring_full(error: &Error) -> bool {
    has_code(error, ERROR_BUFFER_OVERFLOW)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn classifies_driver_status_without_rendering_localized_errors() {
        let eof = Error::from(io::Error::from_raw_os_error(ERROR_HANDLE_EOF.0 as i32));
        let overflow = Error::from(io::Error::from_raw_os_error(ERROR_BUFFER_OVERFLOW.0 as i32));
        assert!(session_ended(&eof));
        assert!(session_ended(&Error::ShuttingDown));
        assert!(!session_ended(&overflow));
        assert!(ring_full(&overflow));
        assert!(!ring_full(&eof));
        assert!(!ring_full(&Error::from("ERROR_BUFFER_OVERFLOW")));
    }
}
