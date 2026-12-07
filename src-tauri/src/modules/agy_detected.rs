//! Admission for a real, untracked native process. Its reservation is never a lease.
use super::{native, presence, *};
use crate::modules::automation_protocol::{
    AgyDetectedFingerprint as Fingerprint, AgyDetectedPhase, AgyPresenceLock,
};
use sha2::{Digest, Sha256};

const CHANGED: &str = "AGY_DETECTED_CHANGED";
const BUSY: &str = "AGY_DETECTED_BUSY";
const READY_MS: i64 = 60_000;
const PREPARING_MS: i64 = 150_000;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Reservation {
    fingerprint: Fingerprint,
    pub(super) account_id: String,
    launch_id: String,
    expires_at: i64,
    ready: bool,
    armed: bool,
    direct: bool,
    pane_parent_pid: u32,
    tty_device: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resume_conversation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    presence_lock: Option<AgyPresenceLock>,
}

impl Reservation {
    pub(super) fn is_live(&self) -> bool {
        self.expires_at > now()
    }

    fn verify_resume(&self, old: &native::Identity) -> Result<(), String> {
        match &self.resume_conversation_id {
            Some(id) => presence::verify(old, id, self.presence_lock.as_ref()),
            None => Ok(()),
        }
    }
}

fn now() -> i64 {
    chrono::Utc::now().timestamp_millis()
}
fn digest(token: &str) -> Result<String, String> {
    if uuid::Uuid::parse_str(token)
        .ok()
        .is_none_or(|id| id.to_string() != token)
    {
        return Err(SWITCH_FAILED.into());
    }
    Ok(format!("{:x}", Sha256::digest(token.as_bytes())))
}

fn socket_owned(f: &Fingerprint) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let path = std::path::Path::new(&f.socket);
        path.is_absolute()
            && path.canonicalize().is_ok_and(|p| p == path)
            && fs::symlink_metadata(path).is_ok_and(|s| {
                s.file_type().is_socket()
                    && s.uid() == f.uid
                    && s.dev().to_string() == f.socket_dev
                    && s.ino().to_string() == f.socket_ino
            })
    }
    #[cfg(not(unix))]
    {
        let _ = f;
        false
    }
}

fn tty_device(tty: &str) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let suffix = tty.strip_prefix("/dev/tty")?;
        if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return None;
        }
        let s = fs::symlink_metadata(tty).ok()?;
        s.file_type().is_char_device().then_some(s.rdev() as u32)
    }
    #[cfg(not(unix))]
    {
        let _ = tty;
        None
    }
}

fn tracked(p: &Pool, pid: u32) -> bool {
    p.leases
        .values()
        .any(|l| l.launcher_pid == pid || l.child_pid == Some(pid))
}

fn verify_old(f: &Fingerprint) -> Result<(native::Identity, bool, u32), String> {
    if f.uid != native::uid()
        || !socket_owned(f)
        || f.pane_id
            .strip_prefix('%')
            .is_none_or(|x| x.is_empty() || !x.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(CHANGED.into());
    }
    let tty = tty_device(&f.tty).ok_or(CHANGED)?;
    let old = native::native(f.old_pid).ok_or(CHANGED)?;
    if old.start_time != f.old_start_time
        || old.uid != f.uid
        || old.exe != f.exe
        || old.cwd != f.cwd
        || old.tty_device != Some(tty)
        || !old.foreground()
        || old.fg_pgid != f.fg_pgid
    {
        return Err(CHANGED.into());
    }
    let pane = native::get(f.pane_pid)
        .filter(|p| {
            p.start_time == f.pane_start_time && p.uid == f.uid && p.tty_device == Some(tty)
        })
        .ok_or(CHANGED)?;
    let direct = pane.pid == old.pid
        || (old.ppid == pane.pid && pane.pgid == old.pgid && native::shell(&pane.exe));
    if !direct
        && (!native::shell(&pane.exe)
            || pane.pgid == old.pgid
            || !native::parents(&old).iter().any(|p| p.pid == pane.pid))
    {
        return Err(CHANGED.into());
    }
    Ok((old, direct, tty))
}

fn old_absent(pid: u32) -> bool {
    #[cfg(unix)]
    {
        if pid <= 1 || pid > libc::pid_t::MAX as u32 {
            return false;
        }
        // Fail closed even if PID has since been recycled or a read is restricted.
        (unsafe { libc::kill(pid as libc::pid_t, 0) }) == -1
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

fn shell_ready(r: &Reservation) -> bool {
    let f = &r.fingerprint;
    !r.direct
        && r.armed
        && old_absent(f.old_pid)
        && socket_owned(f)
        && native::get(f.pane_pid).is_some_and(|shell| {
            shell.start_time == f.pane_start_time
                && shell.tty_device == Some(r.tty_device)
                && native::shell(&shell.exe)
                && shell.foreground()
        })
}

fn rank(rows: &[Account], choices: &mut [Candidate]) {
    let time = chrono::Utc::now().timestamp();
    let remaining: BTreeMap<_, _> = rows
        .iter()
        .filter_map(|row| Some((&row.id, eligibility(row, time).ok()?.gemini?)))
        .collect();
    choices.sort_by_key(|candidate| {
        std::cmp::Reverse(remaining.get(&candidate.id).copied().unwrap_or_default())
    });
}

pub(in super::super) async fn detected_processes() -> Result<Value, String> {
    let scan = tokio::task::spawn_blocking(|| {
        let (_, _, mut pool) = read_pool()?;
        pool.leases.retain(|_, lease| lease.running());
        let cli_dir = presence::cli_dir();
        Ok::<_, String>(
            native::list()
                .into_iter()
                .filter_map(|row| {
                    let ancestors = native::parents(&row);
                    if tracked(&pool, row.pid) || ancestors.iter().any(|p| tracked(&pool, p.pid)) {
                        return None;
                    }
                    let parent_pids: Vec<_> = ancestors.iter().map(|p| p.pid).collect();
                    let observed = presence::observe(cli_dir.as_deref(), &row);
                    let title = observed.lock().and_then(|lock| presence::title(cli_dir.as_deref(), &lock.conversation_id, &row.cwd));
                    let mut dto = json!(row);
                    dto["presence_state"] = json!(observed.state());
                    dto["presence_lock"] = json!(observed.lock().map(|lock| json!({
                        "conversation_id": lock.conversation_id, "device": lock.device, "inode": lock.inode,
                    })));
                    dto["conversation_id"] = json!(observed.lock().filter(|_| title.is_some()).map(|lock| &lock.conversation_id));
                    dto["conversation_title"] = json!(title);
                    dto["parent_pids"] = json!(parent_pids);
                    dto["ancestors"] = json!(ancestors);
                    Some(dto)
                })
                .collect::<Vec<_>>(),
        )
    })
    .await
    .map_err(|_| STORAGE.to_owned())??;
    if scan.is_empty() {
        return Ok(json!({"processes":scan,"recommended_account_ids":[]}));
    }
    let rows = load_accounts().await?;
    let (_, _, p) = read_pool()?;
    let mut choices = candidates(&p, &rows, |_| true).unwrap_or_default();
    rank(&rows, &mut choices);
    let mut recommended = Vec::new();
    for c in choices {
        if inspect_proxy(&c.id).await.1 {
            recommended.push(c.id);
        }
    }
    Ok(json!({"processes":scan,"recommended_account_ids":recommended}))
}

pub(in super::super) async fn detected_prepare(
    fingerprint: Fingerprint,
    target: Option<String>,
    exclude: Vec<String>,
    resume_conversation_id: Option<String>,
    presence_lock: Option<AgyPresenceLock>,
) -> Result<Value, String> {
    let (old, direct, tty_device) = verify_old(&fingerprint)?;
    if let Some(id) = &resume_conversation_id {
        if !presence::canonical_uuid(id) {
            return Err("AGY_DETECTED_INVALID_RESUME".into());
        }
        presence::verify(&old, id, presence_lock.as_ref())?;
    } else if presence_lock.is_some() {
        return Err("AGY_DETECTED_INVALID_RESUME".into());
    }
    let pane_parent_pid = native::get(fingerprint.pane_pid)
        .filter(|pane| pane.start_time == fingerprint.pane_start_time)
        .ok_or(CHANGED)?
        .ppid;
    if exclude.len() > 128 {
        return Err(SWITCH_FAILED.into());
    }
    let rows = load_accounts().await?;
    let token = uuid::Uuid::new_v4().to_string();
    let key = digest(&token)?;
    let launch_id = uuid::Uuid::new_v4().to_string();
    let choices = transaction(|pool| {
        if tracked(pool, old.pid) {
            return Err(CHANGED.into());
        }
        if pool.detected_replacements.values().any(|r| {
            r.fingerprint.old_pid == old.pid && r.fingerprint.old_start_time == old.start_time
        }) {
            return Err(BUSY.into());
        }
        let mut choices = candidates(pool, &rows, |id| {
            target.as_deref().is_none_or(|t| t == id) && !exclude.iter().any(|x| x == id)
        })?;
        rank(&rows, &mut choices);
        pool.detected_replacements.insert(
            key.clone(),
            Reservation {
                fingerprint: fingerprint.clone(),
                account_id: choices[0].id.clone(),
                launch_id: launch_id.clone(),
                expires_at: now() + PREPARING_MS,
                ready: false,
                armed: false,
                direct,
                pane_parent_pid,
                tty_device,
                resume_conversation_id: resume_conversation_id.clone(),
                presence_lock: presence_lock.clone(),
            },
        );
        Ok(choices)
    })?;
    let result = tokio::time::timeout(Duration::from_millis((PREPARING_MS - 1000) as u64), async {
        let (id, _) = first_ready_candidate(choices, |c| transaction(|pool| {
            if tracked(pool, old.pid) { return Err(CHANGED.into()); }
            let used = pool.used_slots(&c.id);
            let r = pool.detected_replacements.get_mut(&key).ok_or(CHANGED)?;
            if r.account_id != c.id && used >= c.capacity { return Ok(false); }
            r.account_id.clone_from(&c.id);
            Ok(true)
        }), prepare_candidate).await?;
        let (current, _, _) = verify_old(&fingerprint)?;
        if let Some(id) = &resume_conversation_id { presence::verify(&current, id, presence_lock.as_ref())?; }
        let expires_at = transaction(|pool| {
            if tracked(pool, old.pid) { return Err(CHANGED.into()); }
            let r = pool.detected_replacements.get_mut(&key).ok_or(CHANGED)?;
            r.ready = true;
            r.expires_at = now()+READY_MS;
            Ok(r.expires_at)
        })?;
        Ok(json!({"replace_token":token,"launch_id":launch_id,"account_id":id,"expires_at":expires_at,"pane_mode":if direct {"direct"} else {"shell"}}))
    }).await.unwrap_or_else(|_| Err(SWITCH_FAILED.into()));
    if result.is_err() {
        let _ = detected_abort(&token);
    }
    result
}

pub(in super::super) fn detected_abort(token: &str) -> Result<Value, String> {
    let Ok(key) = digest(token) else {
        return Ok(json!({"aborted": false}));
    };
    transaction(|pool| Ok(json!({"aborted": pool.detected_replacements.remove(&key).is_some()})))
}

pub(in super::super) fn detected_validate(
    token: &str,
    phase: AgyDetectedPhase,
) -> Result<Value, String> {
    let key = digest(token)?;
    transaction(|pool| {
        let peer = pool
            .detected_replacements
            .get(&key)
            .filter(|r| r.ready)
            .cloned()
            .ok_or(CHANGED)?;
        if tracked(pool, peer.fingerprint.old_pid) {
            return Err(CHANGED.into());
        }
        match phase {
            AgyDetectedPhase::BeforeStop => {
                let (current, direct, tty) = verify_old(&peer.fingerprint)?;
                if direct != peer.direct || tty != peer.tty_device {
                    return Err(CHANGED.into());
                }
                peer.verify_resume(&current)?;
                pool.detected_replacements
                    .get_mut(&key)
                    .ok_or(CHANGED)?
                    .armed = true;
                Ok(json!({"ready": true}))
            }
            AgyDetectedPhase::ShellReady => Ok(json!({"ready":shell_ready(&peer)})),
        }
    })
}

pub(in super::super) fn detected_stop(token: &str) -> Result<Value, String> {
    let key = digest(token)?;
    transaction(|pool| {
        let peer = pool
            .detected_replacements
            .get(&key)
            .filter(|r| r.armed && r.ready && !r.direct)
            .ok_or(CHANGED)?;
        if tracked(pool, peer.fingerprint.old_pid) {
            return Err(CHANGED.into());
        }
        let (old, direct, tty) = verify_old(&peer.fingerprint)?;
        if direct || tty != peer.tty_device {
            return Err(CHANGED.into());
        }
        peer.verify_resume(&old)?;
        #[cfg(unix)]
        if (unsafe { libc::kill(old.pid as libc::pid_t, libc::SIGTERM) }) == 0 {
            return Ok(json!({"signalled":true}));
        }
        let _ = old;
        Err(CHANGED.into())
    })
}

fn require_old_gone(r: &Reservation) -> Result<(), String> {
    if old_absent(r.fingerprint.old_pid) {
        return Ok(());
    }
    if native::get(r.fingerprint.old_pid)
        .is_some_and(|p| p.start_time == r.fingerprint.old_start_time && p.exe == r.fingerprint.exe)
    {
        return Err(STARTING.into());
    }
    Err(CHANGED.into())
}

// respawn-pane allocates a new PTY. Verify the live PID on the *same pane*
// rather than requiring a kernel device that belonged to the old process.
async fn direct_tty(r: &Reservation, pid: u32) -> Result<u32, String> {
    let exe = [
        "/opt/homebrew/bin/tmux",
        "/usr/local/bin/tmux",
        "/usr/bin/tmux",
    ]
    .into_iter()
    .find(|p| std::path::Path::new(p).is_file())
    .ok_or(CHANGED)?;
    let mut command = tokio::process::Command::new(exe);
    let output = tokio::time::timeout(
        Duration::from_secs(2),
        command
            .args([
                "-S",
                &r.fingerprint.socket,
                "display-message",
                "-p",
                "-t",
                &r.fingerprint.pane_id,
                "#{pane_pid}|#{pane_tty}",
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| CHANGED)?
    .map_err(|_| CHANGED)?;
    if !output.status.success() {
        return Err(CHANGED.into());
    }
    let text = std::str::from_utf8(&output.stdout).map_err(|_| CHANGED)?;
    let (pane_pid, tty) = text.trim().split_once('|').ok_or(CHANGED)?;
    if pane_pid.parse::<u32>().ok() != Some(pid) {
        return Err(CHANGED.into());
    }
    tty_device(tty).ok_or(CHANGED.into())
}

fn verify_new(r: &Reservation, pid: u32, expected_tty: u32) -> bool {
    if !r.armed || !socket_owned(&r.fingerprint) {
        return false;
    }
    let Some(p) = native::get(pid) else {
        return false;
    };
    if p.tty_device != Some(expected_tty)
        || p.uid != r.fingerprint.uid
        || p.cwd != r.fingerprint.cwd
        || !p.foreground()
        || p.start_time <= r.fingerprint.old_start_time
    {
        return false;
    }
    if r.direct {
        p.ppid == r.pane_parent_pid
    } else {
        native::parents(&p).iter().any(|shell| {
            shell.pid == r.fingerprint.pane_pid && shell.start_time == r.fingerprint.pane_start_time
        })
    }
}

pub(in super::super) async fn detected_claim(
    pid: u32,
    token: &str,
    metadata: Option<AgyLaunchMetadata>,
) -> Result<Value, String> {
    let key = digest(token)?;
    let started = start_time(pid).ok_or(CHANGED)?;
    let requested = metadata
        .as_ref()
        .filter(|m| m.initial_bypass == Some(true))
        .ok_or(SWITCH_FAILED)?
        .initial_conversation_id
        .as_deref();
    let reservation = transaction(|p| {
        p.detected_replacements
            .get(&key)
            .filter(|r| r.ready && r.armed)
            .cloned()
            .ok_or(SWITCH_FAILED.into())
    })?;
    if requested != reservation.resume_conversation_id.as_deref() {
        return Err(SWITCH_FAILED.into());
    }
    if !socket_owned(&reservation.fingerprint) {
        return Err(CHANGED.into());
    }
    let expected_tty = if reservation.direct {
        direct_tty(&reservation, pid).await?
    } else {
        reservation.tty_device
    };
    require_old_gone(&reservation)?;
    if !verify_new(&reservation, pid, expected_tty) {
        return Err(CHANGED.into());
    }
    let rows = load_accounts().await?;
    let permit = switch_permit()?;
    let expected_tty = if reservation.direct {
        direct_tty(&reservation, pid).await?
    } else {
        expected_tty
    };
    let (id, candidate) = transaction(|p| {
        let r = p
            .detected_replacements
            .get(&key)
            .filter(|r| r.ready && r.armed)
            .ok_or(SWITCH_FAILED)?;
        require_old_gone(r)?;
        if !verify_new(r, pid, expected_tty) {
            return Err(CHANGED.into());
        }
        if p.starting() {
            return Err(STARTING.into());
        }
        let row = rows
            .iter()
            .find(|row| row.id == r.account_id)
            .ok_or("AGY_POOL_NO_ELIGIBLE_ACCOUNT")?;
        let quota = eligibility(row, chrono::Utc::now().timestamp())
            .map_err(|_| "AGY_POOL_UNKNOWN_CAPACITY")?;
        if !quota.available() {
            return Err("AGY_POOL_NO_ELIGIBLE_ACCOUNT".into());
        }
        let capacity = quota.capacity();
        if p.used_slots(&r.account_id) > capacity {
            return Err("AGY_POOL_SATURATED".into());
        }
        let r = p.detected_replacements.remove(&key).ok_or(SWITCH_FAILED)?;
        p.leases.insert(
            r.launch_id.clone(),
            Lease::new(r.account_id.clone(), pid, started, metadata),
        );
        Ok((
            r.launch_id,
            Candidate {
                id: r.account_id,
                capacity,
            },
        ))
    })?;
    let result = prepare(&id, vec![candidate], permit).await;
    if result.is_err() {
        let _ = release(&id);
    }
    result
}
