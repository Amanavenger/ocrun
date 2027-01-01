//! Keep the lock on a stable sibling inode across atomic replacements.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

fn private_file() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

pub fn lock(path: &Path) -> Result<File, String> {
    let acquire = || -> io::Result<File> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = private_file()
            .create(true)
            .truncate(false)
            .open(path.with_extension("lock"))?;
        file.lock()?;
        Ok(file)
    };
    acquire().map_err(|e| format!("could not lock {}: {e}", path.display()))
}

pub fn replace(path: &Path, bytes: &[u8]) -> Result<(), String> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    loop {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("{}-{seq}.tmp", std::process::id()));
        let mut file = match private_file().create_new(true).open(&tmp) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("could not create {}: {e}", tmp.display())),
        };
        return file
            .write_all(bytes)
            .and_then(|()| fs::rename(&tmp, path))
            .map_err(|e| {
                let _ = fs::remove_file(&tmp);
                format!("could not replace {}: {e}", path.display())
            });
    }
}

#[test]
fn failed_rename_leaves_target_and_unrelated_temps_alone() {
    let dir = std::env::temp_dir().join(format!("ocrun-replace-{}", std::process::id()));
    let target = dir.join("ledger.json");
    fs::create_dir_all(&target).unwrap();
    let sentinel = target.with_extension("json.tmp");
    fs::write(&sentinel, b"other writer").unwrap();
    assert!(replace(&target, b"new").unwrap_err().contains("replace"));
    assert!(target.is_dir());
    assert_eq!(fs::read(&sentinel).unwrap(), b"other writer");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    fs::remove_dir_all(dir).unwrap();
}
