//! Publish complete credentials and cached profiles in one same-directory rename.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;

pub(super) fn replace(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing parent directory"))?;
    fs::create_dir_all(parent)?;
    let nonce = getrandom::u64().map_err(io::Error::other)?;
    let temp = parent.join(format!(".corduit-{nonce}.tmp"));
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.write(true).create_new(true).open(&temp)?;
    let written = write(&mut file);
    drop(file);
    if let Err(error) = written.and_then(|()| fs::rename(&temp, path)) {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn private_file_keeps_the_original_until_a_complete_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        fs::write(&path, b"original").unwrap();
        let result = replace(&path, |file| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(file.metadata()?.permissions().mode() & 0o077, 0);
            }
            file.write_all(b"partial")?;
            assert_eq!(fs::read(&path)?, b"original");
            Err(io::Error::other("write interrupted"))
        });
        assert!(result.is_err());
        assert_eq!(fs::read(&path).unwrap(), b"original");
        replace(&path, |file| file.write_all(b"complete")).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"complete");
        let blocked = dir.path().join("directory");
        fs::create_dir(&blocked).unwrap();
        assert!(replace(&blocked, |file| file.write_all(b"data")).is_err());
        assert!(blocked.is_dir());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }
}
