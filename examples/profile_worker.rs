//! Disposable desktop worker for one reviewed WASM policy. No host imports.
//! Keep stdin open until the worker exits. EOF cancels a runaway transform even
//! if the editor has crashed. Never pass modules from remote subscriptions.

use corduit::engine::script::{ScriptError, TrustedProfileScript};
use std::io::{self, Read, Write};
use std::process::ExitCode;

fn request(mut reader: impl Read) -> io::Result<(Vec<u8>, String)> {
    let mut header = [0; 8];
    reader.read_exact(&mut header)?;
    let module_size = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
    let text_size = u32::from_le_bytes(header[4..].try_into().unwrap()) as usize;
    if !(1..=16 << 20).contains(&module_size) || !(1..=16 << 20).contains(&text_size) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut module = vec![0; module_size];
    reader.read_exact(&mut module)?;
    let mut text = vec![0; text_size];
    reader.read_exact(&mut text)?;
    let source = String::from_utf8(text).map_err(|_| io::ErrorKind::InvalidData)?;
    Ok((module, source))
}

fn main() -> ExitCode {
    if std::env::args_os().nth(1).as_deref() != Some(std::ffi::OsStr::new("--reviewed-stdio-v1")) {
        return ExitCode::from(2);
    }
    let Ok((bytes, source)) = request(io::stdin().lock()) else {
        return ExitCode::from(2);
    };
    std::thread::spawn(|| {
        let _ = io::stdin().read_exact(&mut [0]);
        std::process::exit(3);
    });
    let result = TrustedProfileScript::compile(&bytes).and_then(|script| {
        drop(bytes);
        script.apply_json(&source, (), |_, _| Ok(()))
    });
    match result {
        Ok(text) => {
            let mut out = io::stdout().lock();
            if out
                .write_all(text.as_bytes())
                .and_then(|_| out.flush())
                .is_ok()
            {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(ScriptError::Output) => ExitCode::from(4),
        Err(ScriptError::Execution) => ExitCode::from(5),
        Err(_) => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_lengths_and_invalid_utf8_before_compilation() {
        let mut data = vec![1, 0, 0, 0, 2, 0, 0, 0, 9, b'{', b'}'];
        assert_eq!(request(&data[..]).unwrap(), (vec![9], "{}".into()));
        assert!(request(&data[..10]).is_err());
        data[10] = 255;
        assert!(request(&data[..]).is_err());
        data[7] = 128;
        assert!(request(&data[..]).is_err());
    }
}
