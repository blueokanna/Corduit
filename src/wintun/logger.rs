//! Attach operation context while retaining the original Win32 status.

pub(super) fn error_code(code: u32, operation: impl AsRef<str>) -> u32 {
    let operation = operation.as_ref();
    tracing::error!(error = %super::os_error(code), "{operation}");
    #[cfg(test)]
    eprintln!("{operation}: {}", super::os_error(code));
    code
}

pub(super) fn last_error(operation: &str) -> u32 {
    error_code(super::sys::last_error(), operation)
}
