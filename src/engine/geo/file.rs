//! Share immutable file contents between live routers and DNS resolvers.
//! A path or timestamp alone cannot identify a database after an update.

use super::MAX_DATABASE_BYTES;
use crate::engine::error::{Error, Result};
use parking_lot::Mutex;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

// Keep the Vec allocation. Converting a Vec into Arc<[u8]> copies its contents.
pub(crate) type Bytes = Arc<Vec<u8>>;

struct Entry {
    path: PathBuf,
    bytes: Mutex<Weak<Vec<u8>>>,
}

struct RecentFiles(Mutex<Vec<Arc<Entry>>>);

impl RecentFiles {
    const fn new() -> Self {
        Self(Mutex::new(Vec::new()))
    }

    fn entry(&self, path: &Path) -> Arc<Entry> {
        let mut recent = self.0.lock();
        if let Some(entry) = recent.iter().find(|entry| entry.path == path) {
            return Arc::clone(entry);
        }
        // Room for the three default files. Eviction never invalidates a reader.
        if recent.len() == 3 {
            recent.remove(0);
        }
        let entry = Arc::new(Entry {
            path: path.to_owned(),
            bytes: Mutex::new(Weak::new()),
        });
        recent.push(Arc::clone(&entry));
        entry
    }

    fn read(&self, path: &Path) -> io::Result<Bytes> {
        // Serialize simultaneous cold reads of this file only. The directory
        // of recent paths is never locked during I/O or comparisons.
        let entry = self.entry(path);
        let mut live = entry.bytes.lock();
        let file = File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.len() > MAX_DATABASE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "expected a regular Geo database file of at most {MAX_DATABASE_BYTES} bytes"
                ),
            ));
        }
        let len = meta.len() as usize;
        let previous = live.upgrade().filter(|bytes| bytes.len() == len);
        let bytes = read_snapshot(file, len, previous.as_ref())?;
        *live = Arc::downgrade(&bytes);
        Ok(bytes)
    }
}

pub(crate) fn read(path: &Path) -> Result<Bytes> {
    static RECENT: RecentFiles = RecentFiles::new();
    RECENT.read(path).map_err(|error| {
        Error::config(format!(
            "Cannot read Geo database '{}': {error}",
            path.display()
        ))
    })
}

fn read_snapshot(mut file: impl Read, len: usize, previous: Option<&Bytes>) -> io::Result<Bytes> {
    let mut data = Vec::new();
    if let Some(old) = previous {
        let mut offset = 0;
        let mut scratch = vec![0u8; len.min(32 * 1024)];
        while offset < len {
            let count = scratch.len().min(len - offset);
            let chunk = &mut scratch[..count];
            file.read_exact(chunk)?;
            if *chunk != old[offset..offset + count] {
                // Only materialize a replacement on the first difference. The
                // prefix has already been verified against this open handle.
                data.try_reserve_exact(len).map_err(io::Error::other)?;
                data.extend_from_slice(&old[..offset]);
                data.extend_from_slice(chunk);
                break;
            }
            offset += count;
        }
        if offset == len {
            require_eof(file)?;
            return Ok(Arc::clone(old));
        }
    } else {
        data.try_reserve_exact(len).map_err(io::Error::other)?;
    }
    let remaining = len - data.len();
    (&mut file).take(remaining as u64).read_to_end(&mut data)?;
    if data.len() != len {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    require_eof(file)?;
    Ok(Arc::new(data))
}

fn require_eof(mut file: impl Read) -> io::Result<()> {
    let mut extra = [0];
    match file.read_exact(&mut extra) {
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Ok(()),
        Err(err) => Err(err),
        Ok(()) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Geo database grew during read",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readers_share_exact_contents_and_release_the_last_snapshot() {
        let recent = RecentFiles::new();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("geo.dat");
        let mut source = vec![42; 100_003];
        std::fs::write(&path, &source).unwrap();
        let (first, other) = std::thread::scope(|scope| {
            let reader = scope.spawn(|| recent.read(&path).unwrap());
            (recent.read(&path).unwrap(), reader.join().unwrap())
        });
        assert!(Arc::ptr_eq(&first, &other));
        let weak = Arc::downgrade(&first);
        let mut current = Arc::clone(&first);
        for index in [65_537, 0, 100_002] {
            source[index] += 1;
            std::fs::write(&path, &source).unwrap();
            let next = recent.read(&path).unwrap();
            assert_eq!(*next, source);
            assert!(!Arc::ptr_eq(&next, &current));
            assert_eq!(first[index], 42);
            current = next;
        }
        let latest = Arc::downgrade(&current);
        drop(current);
        assert!(latest.upgrade().is_none());
        std::fs::remove_file(&path).unwrap();
        assert!(recent.read(&path).is_err());
        drop(first);
        assert!(weak.upgrade().is_some());
        drop(other);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn length_changes_are_rejected_on_cold_and_shared_reads() {
        let old = Arc::new(vec![1, 2, 3]);
        for previous in [None, Some(&old)] {
            for bytes in [&[1, 2][..], &[1, 2, 3, 4], &[0, 2, 3, 4], &[0]] {
                assert!(read_snapshot(bytes, 3, previous).is_err());
            }
        }
    }
}
