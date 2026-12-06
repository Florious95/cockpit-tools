//! Native agy admission. Every child uses the original HOME; only startup is serialized.
use super::{account, antigravity_proxy, antigravity_shared_switch, atomic_write};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, io::Read, path::PathBuf, sync::Mutex};
use sysinfo::{Pid, ProcessStatus, ProcessesToUpdate, System};
use tokio::sync::OwnedSemaphorePermit;

const MAX_QUOTA_AGE: i64 = 900;
const STARTING: &str = "AGY_POOL_STARTING";
const STORAGE: &str = "AGY_POOL_STORAGE";
const SWITCH_FAILED: &str = "AGY_POOL_SWITCH_FAILED";
const PROXY_NOT_READY: &str = "AGY_POOL_PROXY_NOT_READY";
static STATE: Mutex<()> = Mutex::new(());
static SWITCH: Mutex<Option<(String, OwnedSemaphorePermit)>> = Mutex::new(None);

#[derive(Default, Serialize, Deserialize)]
struct Pool {
    cursor: Option<String>,
    leases: BTreeMap<String, Lease>,
}

#[derive(Serialize, Deserialize)]
struct Lease {
    account_id: String,
    launcher_pid: u32,
    launcher_start_time: u64,
    child_pid: Option<u32>,
    pid_start_time: Option<u64>,
    #[serde(default)]
    authenticated: bool,
}

impl Lease {
    fn launcher_alive(&self) -> bool {
        alive(self.launcher_pid, self.launcher_start_time)
    }
}

fn process_identity(pid: u32) -> Option<(u64, Option<u32>, ProcessStatus)> {
    let pid = Pid::from_u32(pid);
    let mut system = System::new();
    system.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
    system.process(pid).map(|p| {
        (
            p.start_time(),
            p.parent().map(|parent| parent.as_u32()),
            p.status(),
        )
    })
}

fn start_time(pid: u32) -> Option<u64> {
    process_identity(pid)
        .filter(|(_, _, status)| *status != ProcessStatus::Zombie)
        .map(|(started, _, _)| started)
}

fn alive(pid: u32, started: u64) -> bool {
    if let Some((actual, _, status)) = process_identity(pid) {
        return actual == started && status != ProcessStatus::Zombie;
    }
    // A missing snapshot alone is not affirmative evidence that the process exited.
    #[cfg(unix)]
    {
        if pid == 0 || pid > libc::pid_t::MAX as u32 {
            return false;
        }
        return unsafe { libc::kill(pid as libc::pid_t, 0) } == 0
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH);
    }
    #[cfg(not(unix))]
    false
}

fn transaction<T>(action: impl FnOnce(&mut Pool) -> Result<T, String>) -> Result<T, String> {
    let _guard = STATE.lock().map_err(|_| STORAGE.to_owned())?;
    let path = account::resolve_data_dir()?.join("agy_launch_pool.json");
    let contents = match fs::read(&path) {
        Ok(contents) => Some(contents),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err(STORAGE.into()),
    };
    let mut pool: Pool = contents
        .as_ref()
        .map(|bytes| serde_json::from_slice(bytes))
        .transpose()
        .map_err(|_| STORAGE.to_owned())?
        .unwrap_or_default();
    let mut removed = Vec::new();
    pool.leases.retain(|id, lease| {
        let running = match (lease.child_pid, lease.pid_start_time) {
            (Some(pid), Some(started)) => alive(pid, started),
            _ => lease.launcher_alive(),
        };
        if !running {
            removed.push(id.clone());
        } else if lease.child_pid.is_some() && !lease.authenticated && !lease.launcher_alive() {
            // No supervisor remains to confirm startup. The child still owns its
            // account slot, but this lease can no longer own the startup gate.
            finish_switch(id);
        }
        running
    });
    let result = action(&mut pool);
    let encoded = serde_json::to_string(&pool).map_err(|_| STORAGE.to_owned())?;
    if contents.as_deref() != Some(encoded.as_bytes()) {
        atomic_write::write_secret_string_atomic(&path, &encoded)
            .map_err(|_| STORAGE.to_owned())?;
    }
    for id in removed {
        finish_switch(&id);
        clean_startup(&id);
    }
    result
}

fn startup_dir(id: &str) -> Result<PathBuf, String> {
    if uuid::Uuid::parse_str(id)
        .ok()
        .filter(|uuid| uuid.to_string() == id)
        .is_none()
    {
        return Err("AGY_POOL_INVALID_LEASE".into());
    }
    Ok(account::resolve_data_dir()?
        .join("agy-launch-startup")
        .join(id))
}

fn clean_startup(id: &str) {
    if let Ok(path) = startup_dir(id) {
        let _ = fs::remove_dir_all(path);
    }
}

fn finish_switch(id: &str) {
    if let Ok(mut guard) = SWITCH.lock() {
        if guard.as_ref().is_some_and(|(held, _)| held == id) {
            guard.take();
        }
    }
}

fn tier_is_pro(raw: &str) -> bool {
    let slug = raw
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .to_ascii_lowercase();
    // The UI's exact labels take precedence over its fallback `pro` pattern.
    let stripped = [
        "antigravity-",
        "google-one-ai-",
        "google-one-",
        "google-ai-",
        "g1-",
    ]
    .iter()
    .find_map(|&prefix| slug.strip_prefix(prefix))
    .unwrap_or(&slug);
    let stripped = stripped.strip_suffix("-tier").unwrap_or(stripped);
    if stripped == "edu-pro"
        || matches!(
            slug.as_str(),
            "gcp-ge-edu-pro-tier" | "gcp-ge-edu-pro-emerging-tier"
        )
    {
        return false;
    }
    !slug.split('-').any(|s| s == "ultra") && slug.split('-').any(|s| s == "pro")
}

fn classify(quota: &crate::models::quota::QuotaData, now: i64) -> Option<(usize, bool)> {
    let fresh = |updated| (0..=MAX_QUOTA_AGE).contains(&now.saturating_sub(updated));
    if quota.quota_data_stale
        || quota.quota_summary_stale
        || quota.is_forbidden
        || !fresh(quota.last_updated)
        || quota
            .quota_summary_updated_at
            .is_some_and(|updated| !fresh(updated))
    {
        return None;
    }
    let windows = super::quota::antigravity_quota_windows();
    let mut claude = false;
    let mut gemini = false;
    let mut available = false;
    let mut record = |metric: &str, remaining: i32| {
        if !(0..=100).contains(&remaining) {
            return;
        }
        if let Some(window) = windows.iter().find(|w| w.matches_metric(metric)) {
            if window.id.starts_with("claude:") {
                claude = true;
            }
            if window.id.starts_with("gemini:") {
                gemini = true;
                available |= remaining > 0;
            }
        }
    };
    if let Some(groups) = quota.quota_summary_groups.as_ref() {
        for window in groups.iter().flat_map(|group| &group.windows) {
            let canonical = window.canonical_id();
            let recognized = windows.iter().any(|spec| spec.matches_metric(&canonical));
            record(
                if recognized { &canonical } else { &window.id },
                window.percentage,
            );
        }
    } else {
        for model in &quota.models {
            record(&model.name, model.percentage);
        }
    }
    (gemini || claude).then_some((if claude { 2 } else { 1 }, available))
}

fn reserve(
    p: &mut Pool,
    rows: Vec<crate::models::Account>,
    launcher_pid: u32,
    started: u64,
    id: &str,
) -> Result<Vec<String>, String> {
    let mut candidates = Vec::new();
    let mut unknown = false;
    let mut saturated = false;
    let now = chrono::Utc::now().timestamp();
    for row in rows
        .into_iter()
        .filter(|row| !row.disabled && !row.pending_oauth && !row.token.refresh_token.is_empty())
    {
        let Some(quota) = row.quota.as_ref() else {
            unknown = true;
            continue;
        };
        let Some(tier) = quota
            .subscription_tier
            .as_deref()
            .map(str::trim)
            .filter(|tier| !tier.is_empty() && !tier.eq_ignore_ascii_case("unknown"))
        else {
            unknown = true;
            continue;
        };
        if !tier_is_pro(tier) {
            continue;
        }
        let Some((capacity, available)) = classify(quota, now) else {
            unknown = true;
            continue;
        };
        if !available {
            continue;
        }
        if p.leases
            .values()
            .filter(|lease| lease.account_id == row.id)
            .count()
            >= capacity
        {
            saturated = true;
        } else {
            candidates.push(row.id);
        }
    }
    if candidates.is_empty() {
        return Err(if saturated {
            "AGY_POOL_SATURATED"
        } else if unknown {
            "AGY_POOL_UNKNOWN_CAPACITY"
        } else {
            "AGY_POOL_NO_ELIGIBLE_ACCOUNT"
        }
        .into());
    }
    if p.leases
        .values()
        .any(|lease| !lease.authenticated && lease.launcher_alive())
    {
        return Err(STARTING.into());
    }
    candidates.sort();
    if let Some(cursor) = &p.cursor {
        let start = candidates.partition_point(|id| id <= cursor) % candidates.len();
        candidates.rotate_left(start);
    }
    p.leases.insert(
        id.to_owned(),
        Lease {
            account_id: candidates[0].clone(),
            launcher_pid,
            launcher_start_time: started,
            child_pid: None,
            pid_start_time: None,
            authenticated: false,
        },
    );
    Ok(candidates)
}

pub async fn acquire(launcher_pid: u32) -> Result<Value, String> {
    let started = start_time(launcher_pid).ok_or("AGY_POOL_INVALID_LAUNCHER")?;
    let rows = tokio::task::spawn_blocking(account::list_accounts)
        .await
        .map_err(|_| STORAGE.to_owned())??;
    let id = uuid::Uuid::new_v4().to_string();
    let candidates = transaction(|pool| reserve(pool, rows, launcher_pid, started, &id))?;
    let result = prepare(&id, candidates).await;
    if result.is_err() {
        let _ = release(&id);
    }
    result
}

async fn prepare(id: &str, candidates: Vec<String>) -> Result<Value, String> {
    let permit = account::try_begin_antigravity_switch(&account::ANTIGRAVITY_SWITCH_GATE)
        .map_err(|_| STARTING.to_owned())?;
    SWITCH
        .lock()
        .map_err(|_| STORAGE.to_owned())?
        .replace((id.to_owned(), permit));
    for account_id in candidates {
        transaction(|pool| {
            pool.leases
                .get_mut(id)
                .ok_or("AGY_POOL_INVALID_LEASE")?
                .account_id
                .clone_from(&account_id);
            Ok(())
        })?;
        let route = match antigravity_proxy::launch_proxy(&account_id).await {
            Ok(
                route @ (antigravity_proxy::LaunchProxy::Follow
                | antigravity_proxy::LaunchProxy::Direct
                | antigravity_proxy::LaunchProxy::Entry(_)),
            ) => route,
            _ => continue,
        };
        let row = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            account::prepare_account_for_injection(&account_id),
        )
        .await
        .map_err(|_| SWITCH_FAILED.to_owned())?
        .map_err(|_| SWITCH_FAILED.to_owned())?;
        let proxy = match route {
            antigravity_proxy::LaunchProxy::Entry(port) => json!({"entry": port}),
            antigravity_proxy::LaunchProxy::Direct => json!({"direct": true}),
            _ => Value::Null,
        };
        let dir = startup_dir(id)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dir)
                .map_err(|_| STORAGE.to_owned())?;
        }
        #[cfg(not(unix))]
        fs::create_dir_all(&dir).map_err(|_| STORAGE.to_owned())?;
        tokio::task::spawn_blocking(move || {
            antigravity_shared_switch::switch(
                &row,
                antigravity_shared_switch::SwitchTarget::Cli,
                false,
                crate::commands::system::antigravity_ide_uses_shared_credentials(),
                &route,
            )
        })
        .await
        .map_err(|_| SWITCH_FAILED.to_owned())?
        .map_err(|_| SWITCH_FAILED.to_owned())?;
        transaction(|pool| {
            pool.cursor = Some(account_id);
            Ok(())
        })?;
        return Ok(json!({"lease_id": id, "startup_dir": dir, "proxy": proxy}));
    }
    Err(PROXY_NOT_READY.into())
}

pub fn activate(id: &str, child_pid: u32) -> Result<Value, String> {
    let (started, parent, _) = process_identity(child_pid)
        .filter(|(_, _, status)| *status != ProcessStatus::Zombie)
        .ok_or("AGY_POOL_INVALID_CHILD")?;
    transaction(|pool| {
        let lease = pool.leases.get_mut(id).ok_or("AGY_POOL_INVALID_LEASE")?;
        if lease.child_pid.is_some()
            || parent != Some(lease.launcher_pid)
            || !alive(lease.launcher_pid, lease.launcher_start_time)
        {
            return Err("AGY_POOL_INVALID_LEASE".into());
        }
        lease.child_pid = Some(child_pid);
        lease.pid_start_time = Some(started);
        Ok(Value::Null)
    })
}

pub fn confirm(id: &str) -> Result<Value, String> {
    let path = startup_dir(id)?.join("identity.log");
    let result = transaction(|pool| {
        let lease = pool.leases.get_mut(id).ok_or("AGY_POOL_INVALID_LEASE")?;
        if lease.authenticated {
            return Ok(json!({"ready": true}));
        }
        if lease.child_pid.is_none() {
            return Err("AGY_POOL_INVALID_LEASE".into());
        }
        let mut log = String::new();
        if let Ok(file) = fs::File::open(&path) {
            let _ = file.take(1024 * 1024).read_to_string(&mut log);
        }
        let Some(identity) =
            super::t3code_provider_bindings::antigravity_identity::parse_identity(&log)
        else {
            return Ok(json!({"ready": false}));
        };
        let row = account::load_account(&lease.account_id).map_err(|_| SWITCH_FAILED.to_owned())?;
        if !identity.email.eq_ignore_ascii_case(&row.email) {
            return Err(SWITCH_FAILED.into());
        }
        lease.authenticated = true;
        Ok(json!({"ready": true}))
    });
    if result.as_ref().is_ok_and(|v| v["ready"] == true) {
        finish_switch(id);
    }
    result
}

pub fn release(id: &str) -> Result<Value, String> {
    startup_dir(id)?;
    transaction(|pool| {
        if let Some(lease) = pool.leases.get(id) {
            if let (Some(pid), Some(started)) = (lease.child_pid, lease.pid_start_time) {
                if alive(pid, started) {
                    return Err("AGY_POOL_CHILD_RUNNING".into());
                }
            }
        }
        pool.leases.remove(id);
        Ok(Value::Null)
    })?;
    finish_switch(id);
    clean_startup(id);
    Ok(Value::Null)
}

pub fn status() -> Result<Value, String> {
    transaction(|pool| serde_json::to_value(pool).map_err(|_| STORAGE.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_window_presence_including_zero_sets_two_slots() {
        let mut quota = crate::models::quota::QuotaData::new();
        let now = quota.last_updated;
        quota.add_model("gemini-5h".into(), None, 25, String::new());
        assert_eq!(classify(&quota, now), Some((1, true)));
        quota.add_model("3p-weekly".into(), None, 0, String::new());
        assert_eq!(classify(&quota, now), Some((2, true)));
        quota.quota_summary_stale = true;
        assert_eq!(classify(&quota, now), None);
        quota.quota_summary_stale = false;
        assert_eq!(classify(&quota, now + MAX_QUOTA_AGE + 1), None);
    }

    #[test]
    fn orphaned_live_child_occupies_capacity_without_blocking_admission() {
        let pid = std::process::id();
        let started = start_time(pid).unwrap();
        let mut pool = Pool::default();
        pool.leases.insert(
            "orphan".into(),
            Lease {
                account_id: "a".into(),
                launcher_pid: pid,
                launcher_start_time: started.wrapping_add(1), // PID reused; no live supervisor.
                child_pid: Some(pid),
                pid_start_time: Some(started),
                authenticated: false,
            },
        );
        let row = |id: &str| {
            let mut quota = crate::models::quota::QuotaData::new();
            quota.subscription_tier = Some("g1-pro-tier".into());
            quota.add_model("gemini-5h".into(), None, 20, String::new());
            let mut account = crate::models::Account::new(
                id.into(),
                "fixture@example.test".into(),
                crate::models::TokenData::new(
                    "access".into(),
                    "refresh".into(),
                    3600,
                    None,
                    None,
                    None,
                ),
            );
            account.quota = Some(quota);
            account
        };
        assert_eq!(
            reserve(&mut pool, vec![row("a")], pid, started, "new"),
            Err("AGY_POOL_SATURATED".into()),
        );
        assert_eq!(
            reserve(&mut pool, vec![row("a"), row("b")], pid, started, "new"),
            Ok(vec!["b".to_owned()]),
        );
        assert!(!pool.leases["orphan"].authenticated);
        assert_eq!(pool.leases["orphan"].child_pid, Some(pid));
        assert_eq!(
            reserve(&mut pool, vec![row("c")], pid, started, "racing"),
            Err(STARTING.into()),
        );
    }

    #[test]
    fn only_the_literal_pro_badge_enters_the_pool() {
        assert!(tier_is_pro("g1-pro-tier"));
        for raw in [
            "gcp-ge-edu-pro-tier",
            "g1-plus-tier",
            "trial-tier",
            "ultra-pro",
            "",
        ] {
            assert!(!tier_is_pro(raw), "{raw}");
        }
    }
}
