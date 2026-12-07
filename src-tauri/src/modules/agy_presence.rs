//! Corroborate native CLI presence with scalar, read-only conversation metadata.
use super::native::{self, Identity};
use crate::modules::automation_protocol::AgyPresenceLock;
use rusqlite::{config::DbConfig, Connection, OpenFlags};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

pub(super) enum Observation {
    None,
    Unique(AgyPresenceLock),
    Ambiguous,
    Unavailable,
}

impl Observation {
    pub fn state(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Unique(_) => "unique",
            Self::Ambiguous => "ambiguous",
            Self::Unavailable => "unavailable",
        }
    }
    pub fn lock(&self) -> Option<&AgyPresenceLock> {
        if let Self::Unique(lock) = self {
            Some(lock)
        } else {
            None
        }
    }
}

pub(super) fn canonical_uuid(id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok_and(|uuid| uuid.to_string() == id)
}

pub(super) fn cli_dir() -> Option<PathBuf> {
    let home = dirs::home_dir()?;
    let default = home.join(".gemini/antigravity-cli");
    #[cfg(feature = "agy-pool-test-host")]
    if crate::agy_pool_test_host::is_host() {
        let data = crate::agy_pool_test_host::guard().ok()?;
        let home = home.canonicalize().ok()?;
        let raw = std::env::var_os("CT_AGY_GEMINI_DIR")
            .map(PathBuf::from)
            .unwrap_or(default);
        if !raw.is_absolute() {
            return None;
        }
        let path = if raw.file_name().is_some_and(|v| v == "antigravity-cli") {
            raw
        } else {
            raw.join("antigravity-cli")
        };
        let resolved = path.canonicalize().ok()?;
        // Allow sibling fixture roots beneath the same explicit isolation marker.
        let isolated = |root: &Path| {
            root.ancestors()
                .find(|path| {
                    path.file_name()
                        .is_some_and(|n| n.to_string_lossy().contains("agy-pool-test"))
                })
                .map(Path::to_path_buf)
        };
        if !resolved.starts_with(&home)
            && !resolved.starts_with(&data)
            && !isolated(&data).is_some_and(|root| resolved.starts_with(&root))
            && !isolated(&home).is_some_and(|root| resolved.starts_with(&root))
        {
            return None;
        }
        return Some(resolved);
    }
    Some(default)
}

#[cfg(unix)]
fn current_lock(dir: &Path, id: &str, dev: u64, ino: u64) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(dir.join(format!("{id}.lock")))
        .is_ok_and(|meta| meta.is_file() && meta.dev() == dev && meta.ino() == ino)
}
#[cfg(not(unix))]
fn current_lock(_: &Path, _: &str, _: u64, _: u64) -> bool {
    false
}

pub(super) fn observe(dir: Option<&Path>, row: &Identity) -> Observation {
    let Some(dir) = dir else {
        return Observation::Unavailable;
    };
    let dir = match dir.canonicalize() {
        Ok(path) => path,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Observation::None,
        _ => return Observation::Unavailable,
    };
    let expected = dir.join("presence");
    let path = match expected.canonicalize() {
        Ok(path) if path == expected && path.is_dir() => path,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Observation::None,
        _ => return Observation::Unavailable,
    };
    let Some(open) = native::presence_fds(row, &path) else {
        return Observation::Unavailable;
    };
    let mut distinct = open.into_iter().collect::<BTreeSet<_>>().into_iter();
    let Some((id, dev, ino)) = distinct.next() else {
        return Observation::None;
    };
    if distinct.next().is_some() {
        return Observation::Ambiguous;
    }
    if current_lock(&path, &id, dev, ino) {
        Observation::Unique(AgyPresenceLock {
            conversation_id: id,
            device: dev.to_string(),
            inode: ino.to_string(),
        })
    } else {
        // A removed or replaced path cannot support automatic or manual adoption yet.
        Observation::Unavailable
    }
}

fn matches_workspace(uris: &str, cwd: &Path) -> bool {
    let Ok(uris) = serde_json::from_str::<Vec<String>>(uris) else {
        return false;
    };
    let Ok(cwd) = cwd.canonicalize() else {
        return false;
    };
    uris.iter().any(|uri| {
        url::Url::parse(uri)
            .ok()
            .filter(|url| {
                url.scheme() == "file" && url.query().is_none() && url.fragment().is_none()
            })
            .and_then(|url| url.to_file_path().ok())
            .and_then(|path| path.canonicalize().ok())
            .is_some_and(|path| path == cwd && path.is_dir())
    })
}

/// Some("") is an existing, valid unnamed row, not a missing conversation.
pub(super) fn title(dir: Option<&Path>, id: &str, cwd: &str) -> Option<String> {
    if !canonical_uuid(id) {
        return None;
    }
    let path = dir?.canonicalize().ok()?.join("conversation_summaries.db");
    let meta = fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || meta.len() < 100 {
        return None;
    }
    let mut uri = url::Url::from_file_path(&path).ok()?;
    // SQLite's Unix VFS otherwise attempts a writable O_CREAT on WAL shared memory,
    // even with a RO main handle. Keep locks (no immutable cache) and don't checkpoint.
    uri.set_query(Some("mode=ro&readonly_shm=1"));
    let db = Connection::open_with_flags(
        uri.as_str(),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .ok()?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
        .ok()?;
    db.busy_timeout(std::time::Duration::ZERO).ok()?;
    let (title, uris): (String, String) = db.query_row(
        "SELECT substr(title,1,256), workspace_uris FROM conversation_summaries WHERE conversation_id = ?1 AND length(workspace_uris) <= 65536",
        [id], |row| Ok((row.get(0)?, row.get(1)?)),
    ).ok()?;
    matches_workspace(&uris, Path::new(cwd)).then_some(title)
}

pub(super) fn verify(
    row: &Identity,
    resume: &str,
    expected: Option<&AgyPresenceLock>,
) -> Result<(), String> {
    let dir = cli_dir();
    match observe(dir.as_deref(), row) {
        Observation::None if expected.is_none() => (),
        Observation::Unique(lock) if Some(&lock) == expected && lock.conversation_id == resume => {
            ()
        }
        _ => return Err("AGY_DETECTED_CHANGED".into()),
    }
    title(dir.as_deref(), resume, &row.cwd)
        .ok_or_else(|| "AGY_DETECTED_RESUME_NOT_VERIFIED".into())
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wal_read_does_not_rewrite_or_create_sidecars() {
        let temp = tempfile::tempdir().unwrap();
        let id = "12345678-1234-4000-8000-123456789abc";
        let file = temp.path().join("conversation_summaries.db");
        let writer = Connection::open(&file).unwrap();
        writer.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE conversation_summaries (conversation_id TEXT, title TEXT, workspace_uris TEXT)").unwrap();
        let uri = url::Url::from_file_path(temp.path()).unwrap();
        let workspace = serde_json::json!([uri.as_str()]).to_string();
        writer
            .execute(
                "INSERT INTO conversation_summaries VALUES(?1,'fixture',?2)",
                [id, &workspace],
            )
            .unwrap();
        let snapshot = || {
            std::fs::read_dir(temp.path())
                .unwrap()
                .map(|e| {
                    let e = e.unwrap();
                    let meta = e.metadata().unwrap();
                    (e.file_name(), (meta.len(), meta.modified().unwrap()))
                })
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        let before = snapshot();
        assert_eq!(
            title(Some(temp.path()), id, temp.path().to_str().unwrap()).as_deref(),
            Some("fixture")
        );
        assert_eq!(snapshot(), before);
    }

    #[test]
    fn exact_decoded_workspace_and_empty_title_are_valid() {
        let temp = tempfile::tempdir().unwrap();
        let child = temp.path().join("超图");
        fs::create_dir(&child).unwrap();
        let id = "12345678-1234-4000-8000-123456789abc";
        let conn = Connection::open(temp.path().join("conversation_summaries.db")).unwrap();
        conn.execute_batch("CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, workspace_uris TEXT, raw_summary BLOB)").unwrap();
        let uri = url::Url::from_file_path(&child).unwrap();
        assert!(uri.as_str().contains("%E8%B6%85%E5%9B%BE"));
        let uris = serde_json::json!(["file:///nonexistent", uri.as_str()]).to_string();
        conn.execute(
            "INSERT INTO conversation_summaries VALUES (?1,'',?2,zeroblob(100))",
            [id, &uris],
        )
        .unwrap();
        drop(conn);
        assert_eq!(
            title(Some(temp.path()), id, child.to_str().unwrap()),
            Some(String::new())
        );
        assert_eq!(
            title(Some(temp.path()), id, temp.path().to_str().unwrap()),
            None
        );
        #[cfg(unix)]
        {
            let alias = temp.path().join("alias");
            std::os::unix::fs::symlink(&child, &alias).unwrap();
            assert_eq!(
                title(Some(temp.path()), id, alias.to_str().unwrap()),
                Some(String::new())
            );
        }
        let path = temp.path().join("conversation_summaries.db");
        let before = fs::metadata(&path).unwrap().modified().unwrap();
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("BEGIN EXCLUSIVE").unwrap();
        let start = std::time::Instant::now();
        assert_eq!(title(Some(temp.path()), id, child.to_str().unwrap()), None);
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
        conn.execute_batch("ROLLBACK").unwrap();
        drop(conn);
        assert_eq!(fs::metadata(path).unwrap().modified().unwrap(), before);
        assert_eq!(
            fs::read_dir(temp.path()).unwrap().count(),
            if cfg!(unix) { 3 } else { 2 }
        );
    }
}
