pub mod http;
pub mod protobuf;

// Closing any FD for an inode may release this process's POSIX locks on it.
// Serialize raw preflights with SQLite readers of the native summaries file.
#[cfg(unix)]
pub(crate) fn agy_summary_lock(
    path: &std::path::Path,
) -> Option<std::sync::Arc<std::sync::Mutex<()>>> {
    use std::{
        collections::HashMap,
        os::unix::fs::MetadataExt,
        sync::{Arc, LazyLock, Mutex, Weak},
    };

    type Readers = HashMap<(u64, u64), Weak<Mutex<()>>>;
    static READERS: LazyLock<Mutex<Readers>> = LazyLock::new(|| Mutex::new(HashMap::new()));
    let metadata = std::fs::metadata(path).ok()?;
    let key = (metadata.dev(), metadata.ino());
    let mut readers = READERS.lock().ok()?;
    if let Some(lock) = readers.get(&key).and_then(Weak::upgrade) {
        return Some(lock);
    }
    readers.retain(|_, lock| lock.strong_count() != 0);
    let lock = Arc::new(Mutex::new(()));
    readers.insert(key, Arc::downgrade(&lock));
    Some(lock)
}
