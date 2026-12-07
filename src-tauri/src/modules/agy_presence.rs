//! Corroborate native CLI presence with scalar, read-only conversation metadata.
use super::native::{self, Identity};

#[path = "agy_annotation_title.rs"]
mod annotation;
use crate::modules::automation_protocol::AgyPresenceLock;
use annotation::resolve_conversation_title;
use rusqlite::{config::DbConfig, ffi, Connection, OpenFlags, OptionalExtension};
use std::{
    collections::{BTreeMap, BTreeSet},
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

// SQLite's WAL open uses SQLITE_OPEN_CREATE even on a read-only connection.
// Prevent creation at xOpen too: a writer can close and remove its sidecars
// after the metadata probe. readonly_shm=1 handles SHM separately inside SQLite.
const SUMMARY_VFS: &str = "cockpit_summary_ro";

unsafe extern "C" fn no_create_wal(
    vfs: *mut ffi::sqlite3_vfs,
    name: ffi::sqlite3_filename,
    file: *mut ffi::sqlite3_file,
    flags: std::ffi::c_int,
    out: *mut std::ffi::c_int,
) -> std::ffi::c_int {
    let original = (*vfs).pAppData.cast::<ffi::sqlite3_vfs>();
    let flags = if flags & ffi::SQLITE_OPEN_WAL != 0 {
        (flags & !(ffi::SQLITE_OPEN_CREATE | ffi::SQLITE_OPEN_READWRITE))
            | ffi::SQLITE_OPEN_READONLY
    } else {
        flags
    };
    match (*original).xOpen {
        Some(open) => open(original, name, file, flags, out),
        None => ffi::SQLITE_CANTOPEN,
    }
}

fn summary_vfs() -> Option<&'static str> {
    static REGISTERED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    REGISTERED
        .get_or_init(|| unsafe {
            let original = ffi::sqlite3_vfs_find(std::ptr::null());
            if original.is_null() || (*original).xOpen.is_none() {
                return false;
            }
            // Built-in VFS remains valid for the lifetime of SQLite. Keep this
            // non-default VFS registered process-wide for active connections.
            let mut vfs = Box::new(std::ptr::read(original));
            vfs.zName = c"cockpit_summary_ro".as_ptr();
            vfs.pNext = std::ptr::null_mut();
            vfs.pAppData = original.cast();
            vfs.xOpen = Some(no_create_wal);
            if ffi::sqlite3_vfs_register(vfs.as_mut(), 0) != ffi::SQLITE_OK {
                return false;
            }
            let _ = Box::leak(vfs);
            true
        })
        .then_some(SUMMARY_VFS)
}

#[cfg(unix)]
fn unlocked(file: &fs::File) -> bool {
    use std::os::fd::AsRawFd;
    // SQLite PENDING_BYTE, RESERVED_BYTE and the entire shared lock region.
    let mut lock = unsafe { std::mem::zeroed::<libc::flock>() };
    lock.l_type = libc::F_RDLCK as _;
    lock.l_whence = libc::SEEK_SET as _;
    lock.l_start = 0x4000_0000;
    lock.l_len = 0x201;
    (unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut lock) }) != -1
        && lock.l_type == libc::F_UNLCK as libc::c_short
}

#[cfg(unix)]
fn file_signature(meta: &fs::Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    use std::os::unix::fs::MetadataExt;
    (
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    )
}

#[cfg(unix)]
fn wal_sidecars(path: &Path) -> Option<(bool, bool)> {
    let exists = |suffix| match fs::symlink_metadata(path.with_extension(suffix)) {
        Ok(meta) if meta.is_file() => Some(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Some(false),
        _ => None,
    };
    Some((exists("db-wal")?, exists("db-shm")?))
}

#[cfg(unix)]
struct Preflight {
    file: fs::File,
    initial: fs::Metadata,
    at_rest: bool,
}

#[cfg(unix)]
impl Preflight {
    fn open(path: &Path) -> Option<Self> {
        use std::os::unix::fs::{FileExt, OpenOptionsExt};
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .ok()?;
        let initial = file.metadata().ok()?;
        if !initial.is_file() || initial.len() < 100 || !unlocked(&file) {
            return None;
        }
        let mut header = [0; 20];
        file.read_exact_at(&mut header, 0).ok()?;
        if &header[..16] != b"SQLite format 3\0" {
            return None;
        }
        let at_rest = if header[18] == 2 || header[19] == 2 {
            match wal_sidecars(path)? {
                (false, false) => true,
                (true, true) => false,
                // This includes WAL exclusive mode. Never ignore a live WAL,
                // and never attempt to initialize a missing companion file.
                _ => return None,
            }
        } else {
            false
        };
        let probe = Self {
            file,
            initial,
            at_rest,
        };
        (!at_rest || probe.still_at_rest(path)).then_some(probe)
    }

    fn still_at_rest(&self, path: &Path) -> bool {
        // An immutable reader takes no locks. Return no result if a writer
        // appeared, the file was replaced/modified, or WAL sidecars appeared.
        unlocked(&self.file)
            && wal_sidecars(path) == Some((false, false))
            && fs::symlink_metadata(path).is_ok_and(|meta| {
                meta.is_file() && file_signature(&meta) == file_signature(&self.initial)
            })
    }
}

fn open_summary_db(path: &Path, immutable: bool) -> Option<Connection> {
    let mut uri = url::Url::from_file_path(path).ok()?;
    uri.set_query(Some(if immutable {
        "mode=ro&immutable=1"
    } else {
        "mode=ro&readonly_shm=1"
    }));
    let db = Connection::open_with_flags_and_vfs(
        uri.as_str(),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        summary_vfs()?,
    )
    .ok()?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
        .ok()?;
    db.busy_timeout(std::time::Duration::ZERO).ok()?;
    Some(db)
}

fn read_summary<T>(dir: Option<&Path>, read: impl FnOnce(&Connection) -> Option<T>) -> Option<T> {
    let path = dir?.canonicalize().ok()?.join("conversation_summaries.db");
    #[cfg(unix)]
    let guard = crate::utils::agy_summary_lock(&path)?;
    #[cfg(unix)]
    let _read = guard.try_lock().ok()?;
    #[cfg(unix)]
    let probe = Preflight::open(&path)?;
    #[cfg(unix)]
    let immutable = probe.at_rest;
    #[cfg(not(unix))]
    let immutable = false;
    let db = open_summary_db(&path, immutable)?;
    let output = read(&db)?;
    drop(db);
    #[cfg(unix)]
    if immutable && !probe.still_at_rest(&path) {
        return None;
    }
    Some(output)
}

/// Some("") is an existing, valid unnamed row, not a missing conversation.
pub(super) fn title(dir: Option<&Path>, id: &str, cwd: &str) -> Option<String> {
    if !canonical_uuid(id) {
        return None;
    }
    let (title, uris): (String, String) = read_summary(dir, |db| {
        db.query_row(
        "SELECT coalesce(substr(title,1,256),''), workspace_uris FROM conversation_summaries WHERE conversation_id = ?1 AND length(workspace_uris) <= 65536",
        [id], |row| Ok((row.get(0)?, row.get(1)?)),
    ).ok()
    })?;
    matches_workspace(&uris, Path::new(cwd)).then(|| resolve_conversation_title(dir, id, title))
}

pub(in crate::modules) fn conversation_titles(ids: &[String]) -> BTreeMap<String, String> {
    titles_in(cli_dir().as_deref(), ids)
}

fn titles_in(dir: Option<&Path>, ids: &[String]) -> BTreeMap<String, String> {
    let ids = ids
        .iter()
        .take(256)
        .filter(|id| canonical_uuid(id))
        .collect::<BTreeSet<_>>();
    if ids.is_empty() {
        return BTreeMap::new();
    }
    read_summary(dir, |db| {
        let mut query = db.prepare("SELECT coalesce(substr(trim(title),1,256),'') FROM conversation_summaries WHERE conversation_id = ?1").ok()?;
        let mut titles = BTreeMap::new();
        for id in ids {
            if let Some(title) = query.query_row([id], |row| row.get::<_, String>(0)).optional().ok()? {
                titles.insert(id.clone(), title);
            }
        }
        Some(titles)
    }).unwrap_or_default().into_iter().map(|(id, db_title)| {
        let title = resolve_conversation_title(dir, &id, db_title);
        (id, title)
    }).collect()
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

    const ID: &str = "12345678-1234-4000-8000-123456789abc";

    #[cfg(unix)]
    fn fixture(dir: &Path, wal: bool) -> PathBuf {
        let path = dir.join("conversation_summaries.db");
        let db = Connection::open(&path).unwrap();
        if wal {
            db.execute_batch("PRAGMA journal_mode=WAL").unwrap();
        }
        db.execute_batch("CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, workspace_uris TEXT)").unwrap();
        let uri = url::Url::from_file_path(dir).unwrap();
        db.execute(
            "INSERT INTO conversation_summaries VALUES (?1,'fixture',?2)",
            [ID, &serde_json::json!([uri.as_str()]).to_string()],
        )
        .unwrap();
        if wal {
            db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
        }
        path
    }

    #[cfg(unix)]
    #[test]
    fn checkpointed_wal_reads_without_creating_sidecars() {
        let temp = tempfile::tempdir().unwrap();
        let path = fixture(temp.path(), true);
        let original = file_signature(&fs::metadata(&path).unwrap());
        assert_eq!(wal_sidecars(&path), Some((false, false)));
        assert_eq!(
            title(Some(temp.path()), ID, temp.path().to_str().unwrap()).as_deref(),
            Some("fixture")
        );
        assert_eq!(wal_sidecars(&path), Some((false, false)));
        assert_eq!(file_signature(&fs::metadata(&path).unwrap()), original);

        // Simulate both sidecars disappearing between active-WAL preflight and
        // SQLite's open. Even this path must not recreate either sidecar.
        let db = open_summary_db(&path.canonicalize().unwrap(), false).unwrap();
        let _ = db.query_row("SELECT title FROM conversation_summaries", [], |row| {
            row.get::<_, String>(0)
        });
        drop(db);
        assert_eq!(wal_sidecars(&path), Some((false, false)));
        assert_eq!(file_signature(&fs::metadata(&path).unwrap()), original);
    }

    #[cfg(unix)]
    #[test]
    fn managed_titles_select_exact_ids_from_checkpointed_wal_without_sidecars() {
        let temp = tempfile::tempdir().unwrap();
        let path = fixture(temp.path(), true);
        let empty = "22345678-1234-4000-8000-123456789abc";
        let omitted = "32345678-1234-4000-8000-123456789abc";
        let writer = Connection::open(&path).unwrap();
        writer
            .execute(
                "INSERT INTO conversation_summaries VALUES (?1,'','[]'), (?2,'other title','[]')",
                [empty, omitted],
            )
            .unwrap();
        writer
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
            .unwrap();
        drop(writer);
        let before = file_signature(&fs::metadata(&path).unwrap());
        assert_eq!(wal_sidecars(&path), Some((false, false)));
        assert_eq!(
            titles_in(
                Some(temp.path()),
                &[
                    ID.into(),
                    ID.to_uppercase(),
                    empty.into(),
                    ID.into(),
                    "42345678-1234-4000-8000-123456789abc".into()
                ]
            ),
            BTreeMap::from([(ID.into(), "fixture".into()), (empty.into(), String::new())]),
        );
        assert_eq!(wal_sidecars(&path), Some((false, false)));
        assert_eq!(file_signature(&fs::metadata(&path).unwrap()), before);
    }

    #[cfg(unix)]
    #[test]
    fn annotation_enhances_title_without_satisfying_db_or_workspace_proof() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let db = fixture(dir, true);
        let annotations = dir.join("annotations");
        fs::create_dir(&annotations).unwrap();
        let unknown = "22345678-1234-4000-8000-123456789abc";
        let name = annotations.join(format!("{ID}.pbtxt"));
        fs::write(&name, "title: 'new title'").unwrap();
        fs::write(
            annotations.join(format!("{unknown}.pbtxt")),
            "title: 'no DB evidence'",
        )
        .unwrap();
        let update = Connection::open(&db).unwrap();
        update
            .execute(
                "UPDATE conversation_summaries SET title='' WHERE conversation_id=?1",
                [ID],
            )
            .unwrap();
        drop(update);
        let before = file_signature(&fs::metadata(&db).unwrap());
        let cwd = dir.to_str().unwrap();
        assert_eq!(title(Some(dir), ID, cwd).as_deref(), Some("new title"));
        assert_eq!(
            titles_in(Some(dir), &[ID.into(), unknown.into()]),
            BTreeMap::from([(ID.into(), "new title".into())])
        );
        assert_eq!(title(Some(dir), unknown, cwd), None);
        assert_eq!(title(Some(dir), ID, annotations.to_str().unwrap()), None);
        assert_eq!(wal_sidecars(&db), Some((false, false)));
        assert_eq!(file_signature(&fs::metadata(db).unwrap()), before);
        fs::write(&name, "title: 'unclosed").unwrap();
        assert_eq!(title(Some(dir), ID, cwd).as_deref(), Some(""));
    }

    #[cfg(unix)]
    #[test]
    fn subprocess_holds_summary_lock() {
        let Some(mode) = std::env::var_os("COCKPIT_TEST_SUMMARY_LOCK_MODE") else {
            return;
        };
        let path = PathBuf::from(std::env::var_os("COCKPIT_TEST_SUMMARY_LOCK_FILE").unwrap());
        let ready = path.with_extension("ready");
        let wait = || {
            use std::io::Read;
            fs::write(ready, b"1").unwrap();
            let _ = std::io::stdin().read(&mut [0]);
        };
        if mode == "at_rest" {
            // An at-rest fixture with an external exclusive file lock but no WAL
            // sidecars. Actual SQLite BEGIN EXCLUSIVE may create those itself.
            use std::os::fd::AsRawFd;
            let file = fs::OpenOptions::new().write(true).open(path).unwrap();
            let mut lock = unsafe { std::mem::zeroed::<libc::flock>() };
            lock.l_type = libc::F_WRLCK as _;
            lock.l_whence = libc::SEEK_SET as _;
            lock.l_start = 0x4000_0002;
            lock.l_len = 510;
            assert_eq!(
                unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &lock) },
                0
            );
            wait();
        } else {
            let db = Connection::open(path).unwrap();
            if mode == "wal_exclusive" {
                db.execute_batch("PRAGMA locking_mode=EXCLUSIVE; PRAGMA wal_autocheckpoint=0; BEGIN EXCLUSIVE; UPDATE conversation_summaries SET workspace_uris='[]'; COMMIT; BEGIN EXCLUSIVE").unwrap();
            } else {
                assert_eq!(mode, "rollback");
                db.execute_batch("BEGIN EXCLUSIVE").unwrap();
            }
            wait();
        }
    }

    #[cfg(unix)]
    #[test]
    fn external_exclusive_locks_fail_fast_without_creating_sidecars() {
        use std::{
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        for (mode, sidecars) in [
            ("at_rest", (false, false)),
            ("rollback", (false, false)),
            ("wal_exclusive", (true, false)),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let path = fixture(temp.path(), mode != "rollback");
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    concat!(module_path!(), "::subprocess_holds_summary_lock")
                        .split_once("::")
                        .unwrap()
                        .1,
                    "--exact",
                ])
                .env("COCKPIT_TEST_SUMMARY_LOCK_MODE", mode)
                .env("COCKPIT_TEST_SUMMARY_LOCK_FILE", &path)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let stdin = child.stdin.take().unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            while !path.with_extension("ready").is_file() {
                assert!(
                    child.try_wait().unwrap().is_none() && Instant::now() < deadline,
                    "{mode} did not acquire the test lock"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(wal_sidecars(&path), Some(sidecars), "{mode}");
            let before = file_signature(&fs::metadata(&path).unwrap());
            let start = Instant::now();
            assert_eq!(
                title(Some(temp.path()), ID, temp.path().to_str().unwrap()),
                None,
                "{mode}"
            );
            assert!(
                titles_in(Some(temp.path()), &[ID.into()]).is_empty(),
                "{mode}"
            );
            assert!(start.elapsed() < Duration::from_millis(500), "{mode}");
            assert_eq!(wal_sidecars(&path), Some(sidecars), "{mode}");
            assert_eq!(
                file_signature(&fs::metadata(&path).unwrap()),
                before,
                "{mode}"
            );
            drop(stdin);
            assert!(child.wait().unwrap().success(), "{mode}");
        }
    }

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
