//! Native agy admission. Every child uses the original HOME; only startup is serialized.
use super::{
    account, antigravity_proxy, antigravity_shared_switch, atomic_write,
    automation_protocol::AgyLaunchMetadata,
};
use crate::models::{Account, QuotaData};

#[path = "agy_detected.rs"]
mod detected;
#[path = "agy_native_process.rs"]
mod native;
#[path = "agy_presence.rs"]
mod presence;
#[path = "agy_launch_pool_web.rs"]
mod web;
pub(super) use detected::{
    detected_abort, detected_claim, detected_prepare, detected_processes, detected_stop,
    detected_validate,
};
pub(super) use presence::conversation_titles;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap, fs, future::Future, io::Read, path::PathBuf, sync::Mutex, time::Duration,
};
use sysinfo::{Pid, ProcessStatus, ProcessesToUpdate, System};
use tokio::sync::OwnedSemaphorePermit;
pub(super) use web::{replace_abort, replace_claim, replace_prepare, view};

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
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    replacements: BTreeMap<String, web::Replacement>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    detected_replacements: BTreeMap<String, detected::Reservation>,
}

impl Pool {
    fn used_slots(&self, account_id: &str) -> usize {
        self.leases
            .values()
            .filter(|l| l.account_id == account_id)
            .count()
            + self
                .replacements
                .values()
                .filter(|r| r.account_id == account_id && r.is_live())
                .count()
            + self
                .detected_replacements
                .values()
                .filter(|r| r.account_id == account_id && r.is_live())
                .count()
    }

    fn starting(&self) -> bool {
        self.leases
            .values()
            .any(|l| !l.authenticated && l.launcher_alive())
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Lease {
    account_id: String,
    launcher_pid: u32,
    launcher_start_time: u64,
    child_pid: Option<u32>,
    pid_start_time: Option<u64>,
    #[serde(default)]
    authenticated: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    manual_override: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    started_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    log_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    initial_bypass: Option<bool>,
    #[serde(default)]
    initial_conversation_id: Option<String>,
}

impl Lease {
    fn new(
        account_id: String,
        launcher_pid: u32,
        launcher_start_time: u64,
        metadata: Option<AgyLaunchMetadata>,
    ) -> Self {
        let meta = metadata.unwrap_or_default();
        Self {
            account_id,
            launcher_pid,
            launcher_start_time,
            child_pid: None,
            pid_start_time: None,
            authenticated: false,
            manual_override: false,
            cwd: meta.cwd.filter(|cwd| {
                cwd.len() <= 4096
                    && !cwd.chars().any(char::is_control)
                    && std::path::Path::new(cwd).is_absolute()
            }),
            started_at: Some(chrono::Utc::now().timestamp_millis()),
            log_file: None,
            initial_bypass: meta.initial_bypass,
            initial_conversation_id: meta
                .initial_conversation_id
                .and_then(|id| uuid::Uuid::parse_str(&id).ok())
                .map(|id| id.to_string()),
        }
    }

    fn running(&self) -> bool {
        match self.child_pid.zip(self.pid_start_time) {
            Some((pid, started)) => alive(pid, started),
            None => self.launcher_alive(),
        }
    }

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

pub(super) fn start_time(pid: u32) -> Option<u64> {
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

fn read_pool() -> Result<(PathBuf, Option<Vec<u8>>, Pool), String> {
    let path = account::resolve_data_dir()?.join("agy_launch_pool.json");
    let contents = match fs::read(&path) {
        Ok(contents) => Some(contents),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err(STORAGE.into()),
    };
    let pool = contents
        .as_ref()
        .map(|bytes| serde_json::from_slice(bytes))
        .transpose()
        .map_err(|_| STORAGE.to_owned())?
        .unwrap_or_default();
    Ok((path, contents, pool))
}

fn transaction<T>(action: impl FnOnce(&mut Pool) -> Result<T, String>) -> Result<T, String> {
    let _guard = STATE.lock().map_err(|_| STORAGE.to_owned())?;
    let (path, contents, mut pool) = read_pool()?;
    pool.replacements
        .retain(|_, reservation| reservation.is_live());
    pool.detected_replacements.retain(|_, r| r.is_live());
    let mut removed = Vec::new();
    pool.leases.retain(|id, lease| {
        let running = lease.running();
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

#[derive(Serialize)]
struct QuotaCell<'a> {
    pct: i32,
    reset_text: Option<&'a str>,
    reset_at: Option<i64>,
}

#[derive(Default, Serialize)]
struct QuotaWindows<'a> {
    gemini_5h: Option<QuotaCell<'a>>,
    gemini_weekly: Option<QuotaCell<'a>>,
    claude_5h: Option<QuotaCell<'a>>,
    claude_weekly: Option<QuotaCell<'a>>,
}

impl QuotaWindows<'_> {
    fn capacity(&self) -> usize {
        if self.claude().is_some() {
            2
        } else {
            1
        }
    }

    fn gemini(&self) -> Option<i32> {
        self.gemini_5h
            .as_ref()
            .map(|w| w.pct)
            .max(self.gemini_weekly.as_ref().map(|w| w.pct))
    }

    fn claude(&self) -> Option<i32> {
        self.claude_5h
            .as_ref()
            .map(|w| w.pct)
            .max(self.claude_weekly.as_ref().map(|w| w.pct))
    }

    fn available(&self) -> bool {
        self.gemini().is_some_and(|pct| pct > 0)
    }
}

fn quota_windows<'a>(quota: &'a QuotaData) -> QuotaWindows<'a> {
    let windows = super::quota::antigravity_quota_windows();
    let mut result = QuotaWindows::default();
    let mut record = |metric: &str, pct: i32, reset: &'a str| {
        if !(0..=100).contains(&pct) {
            return;
        }
        let Some(spec) = windows.iter().find(|w| w.matches_metric(metric)) else {
            return;
        };
        let target = match spec.id.as_str() {
            "gemini:5h" => &mut result.gemini_5h,
            "gemini:weekly" => &mut result.gemini_weekly,
            "claude:5h" => &mut result.claude_5h,
            "claude:weekly" => &mut result.claude_weekly,
            _ => return,
        };
        if target
            .as_ref()
            .is_none_or(|old: &QuotaCell<'_>| old.pct < pct)
        {
            *target = Some(QuotaCell {
                pct,
                reset_text: (!reset.is_empty()).then_some(reset),
                reset_at: chrono::DateTime::parse_from_rfc3339(reset)
                    .ok()
                    .map(|t| t.timestamp()),
            });
        }
    };
    if let Some(groups) = quota.quota_summary_groups.as_ref() {
        for window in groups.iter().flat_map(|group| &group.windows) {
            let canonical = window.canonical_id();
            let recognized = windows.iter().any(|spec| spec.matches_metric(&canonical));
            record(
                if recognized { &canonical } else { &window.id },
                window.percentage,
                &window.reset_time,
            );
        }
    } else {
        for model in &quota.models {
            record(&model.name, model.percentage, &model.reset_time);
        }
    }
    result
}

fn quota_is_stale(quota: &QuotaData) -> bool {
    quota.quota_data_stale || quota.quota_summary_stale
}

fn trusted_account(row: &Account) -> Result<(), &'static str> {
    if row.disabled {
        return Err("disabled");
    }
    if row.pending_oauth {
        return Err("pending_oauth");
    }
    if row.token.refresh_token.is_empty() {
        return Err("missing_refresh_token");
    }
    if row.quota.as_ref().is_some_and(|q| q.is_forbidden) {
        return Err("forbidden");
    }
    Ok(())
}

fn pro_quota(quota: &QuotaData, windows: &QuotaWindows<'_>) -> Result<usize, &'static str> {
    if quota.is_forbidden {
        return Err("forbidden");
    }
    let tier = quota
        .subscription_tier
        .as_deref()
        .map(str::trim)
        .filter(|tier| !tier.is_empty() && !tier.eq_ignore_ascii_case("unknown"))
        .ok_or("unknown_capacity")?;
    if !tier_is_pro(tier) {
        return Err("not_pro");
    }
    if windows.gemini().is_none() && windows.claude().is_none() {
        return Err("unknown_capacity");
    }
    Ok(windows.capacity())
}

#[cfg(test)]
fn classify(quota: &QuotaData) -> Option<(usize, bool)> {
    let windows = quota_windows(quota);
    (!quota_is_stale(quota)).then_some((pro_quota(quota, &windows).ok()?, windows.available()))
}

fn eligibility(row: &Account) -> Result<QuotaWindows<'_>, &'static str> {
    trusted_account(row)?;
    let quota = row.quota.as_ref().ok_or("unknown_capacity")?;
    let windows = quota_windows(quota);
    pro_quota(quota, &windows)?;
    if quota_is_stale(quota) {
        return Err("stale");
    }
    Ok(windows)
}

fn quota_error_code(reason: &str) -> &'static str {
    if matches!(reason, "unknown_capacity" | "stale" | "forbidden") {
        "AGY_POOL_UNKNOWN_CAPACITY"
    } else {
        "AGY_POOL_NO_ELIGIBLE_ACCOUNT"
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Candidate {
    id: String,
    capacity: usize,
}

fn candidates(
    p: &Pool,
    rows: &[Account],
    include: impl Fn(&str) -> bool,
) -> Result<Vec<Candidate>, String> {
    let mut candidates = Vec::new();
    let mut unknown = false;
    let mut saturated = false;
    for row in rows.iter().filter(|row| include(&row.id)) {
        let windows = match eligibility(row) {
            Ok(windows) => windows,
            Err(reason) => {
                unknown |= quota_error_code(reason) == "AGY_POOL_UNKNOWN_CAPACITY";
                continue;
            }
        };
        if !windows.available() {
            continue;
        }
        let capacity = windows.capacity();
        if p.used_slots(&row.id) >= capacity {
            saturated = true;
        } else {
            candidates.push(Candidate {
                id: row.id.clone(),
                capacity,
            });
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
    candidates.sort_by(|a, b| a.id.cmp(&b.id));
    if let Some(cursor) = &p.cursor {
        let start = candidates.partition_point(|account| &account.id <= cursor) % candidates.len();
        candidates.rotate_left(start);
    }
    Ok(candidates)
}

fn claim_candidate(p: &Pool, row: &Account, manual: bool) -> Result<Candidate, String> {
    let capacity = if manual {
        trusted_account(row).map_err(quota_error_code)?;
        row.quota
            .as_ref()
            .and_then(|q| pro_quota(q, &quota_windows(q)).ok())
            .unwrap_or(0)
    } else {
        let quota = eligibility(row).map_err(quota_error_code)?;
        if !quota.available() {
            return Err("AGY_POOL_NO_ELIGIBLE_ACCOUNT".into());
        }
        let capacity = quota.capacity();
        // The pending reservation is included in this count.
        if p.used_slots(&row.id) > capacity {
            return Err("AGY_POOL_SATURATED".into());
        }
        capacity
    };
    Ok(Candidate {
        id: row.id.clone(),
        capacity,
    })
}

fn replacement_candidates(
    pool: &Pool,
    rows: &[Account],
    target: Option<&str>,
    manual: bool,
    include: impl Fn(&str) -> bool,
) -> Result<Vec<Candidate>, String> {
    if manual {
        let row = rows
            .iter()
            .find(|row| target == Some(row.id.as_str()) && include(&row.id))
            .ok_or("AGY_POOL_NO_ELIGIBLE_ACCOUNT")?;
        return Ok(vec![claim_candidate(pool, row, true)?]);
    }
    candidates(pool, rows, |id| {
        target.is_none_or(|want| want == id) && include(id)
    })
}

fn reserve(
    p: &mut Pool,
    rows: &[Account],
    launcher_pid: u32,
    started: u64,
    id: &str,
    metadata: Option<AgyLaunchMetadata>,
) -> Result<Vec<Candidate>, String> {
    let candidates = candidates(p, rows, |_| true)?;
    if p.starting() {
        return Err(STARTING.into());
    }
    p.leases.insert(
        id.to_owned(),
        Lease::new(candidates[0].id.clone(), launcher_pid, started, metadata),
    );
    Ok(candidates)
}

async fn load_accounts() -> Result<Vec<Account>, String> {
    tokio::task::spawn_blocking(account::list_accounts)
        .await
        .map_err(|_| STORAGE.to_owned())?
}

pub async fn acquire(
    launcher_pid: u32,
    metadata: Option<AgyLaunchMetadata>,
) -> Result<Value, String> {
    let started = start_time(launcher_pid).ok_or("AGY_POOL_INVALID_LAUNCHER")?;
    let rows = load_accounts().await?;
    let id = uuid::Uuid::new_v4().to_string();
    let choices = transaction(|pool| reserve(pool, &rows, launcher_pid, started, &id, metadata))?;
    let result = async { prepare(&id, choices, switch_permit()?).await }.await;
    if result.is_err() {
        let _ = release(&id);
    }
    result
}

fn switch_permit() -> Result<OwnedSemaphorePermit, String> {
    account::try_begin_antigravity_switch(&account::ANTIGRAVITY_SWITCH_GATE)
        .map_err(|_| STARTING.to_owned())
}

async fn proxy_route(account_id: &str) -> Result<antigravity_proxy::LaunchProxy, String> {
    match antigravity_proxy::agy_launch_proxy(account_id).await {
        Ok(
            route @ (antigravity_proxy::LaunchProxy::Follow
            | antigravity_proxy::LaunchProxy::Direct
            | antigravity_proxy::LaunchProxy::Entry(_)),
        ) => Ok(route),
        _ => Err(PROXY_NOT_READY.into()),
    }
}

// Local inspection matches AgyPoolView; a valid cold Entry is not a failure.
#[derive(Clone, Copy)]
struct ProxyStatus {
    mode: &'static str,
    stage: Option<&'static str>,
}

impl ProxyStatus {
    fn ready(self) -> bool {
        self.stage.is_none()
    }
    fn enabled(self) -> bool {
        matches!(self.mode, "entry" | "legacy")
    }
}

async fn inspect_proxy(account_id: &str) -> ProxyStatus {
    let (mode, stage) = match antigravity_proxy::get(account_id.to_owned()).await {
        Ok(proxy) if proxy.disabled => ("direct", None),
        Ok(proxy) if proxy.legacy_bound => ("legacy", Some("validate")),
        Ok(proxy) if proxy.error.is_some() => ("entry", Some("validate")),
        Ok(proxy) if proxy.binding.is_some() => ("entry", None),
        Ok(_) => ("follow", None),
        Err(_) => ("entry", Some("validate")),
    };
    ProxyStatus { mode, stage }
}

async fn inspect_proxies(rows: &[Account]) -> BTreeMap<String, ProxyStatus> {
    let mut out = BTreeMap::new();
    for row in rows {
        out.insert(row.id.clone(), inspect_proxy(&row.id).await);
    }
    out
}

fn rank_replacements(
    rows: &[Account],
    proxies: &BTreeMap<String, ProxyStatus>,
    choices: &mut [Candidate],
) {
    let remaining: BTreeMap<_, _> = rows
        .iter()
        .filter_map(|row| Some((&row.id, eligibility(row).ok()?.gemini()?)))
        .collect();
    // Stable sort preserves the cursor ordering for equal quota and proxy preference.
    choices.sort_by_key(|c| {
        std::cmp::Reverse((
            remaining.get(&c.id).copied().unwrap_or_default(),
            proxies.get(&c.id).is_some_and(|p| p.ready() && p.enabled()),
        ))
    });
}

fn recommended_ids(
    pool: &Pool,
    rows: &[Account],
    proxies: &BTreeMap<String, ProxyStatus>,
) -> Vec<String> {
    let mut choices =
        candidates(pool, rows, |id| proxies.get(id).is_some_and(|p| p.ready())).unwrap_or_default();
    rank_replacements(rows, proxies, &mut choices);
    choices.into_iter().map(|c| c.id).collect()
}

async fn prepare_candidate(
    account_id: String,
) -> Result<(antigravity_proxy::LaunchProxy, Account), String> {
    if !inspect_proxy(&account_id).await.ready() {
        return Err(PROXY_NOT_READY.into());
    }
    let route = proxy_route(&account_id).await?;
    // Use the already-prepared exit for host OAuth/metadata too: opening another
    // account entry here would create a second, GUI-owned copy of the agy route.
    let client = antigravity_proxy::http_client_for_launch_proxy(&route, 15)
        .map_err(|_| PROXY_NOT_READY.to_owned())?;
    let row = tokio::time::timeout(
        Duration::from_secs(60),
        account::prepare_account_for_injection_using_client(&account_id, Some(client)),
    )
    .await
    .map_err(|_| SWITCH_FAILED.to_owned())?
    .map_err(|_| SWITCH_FAILED.to_owned())?;
    Ok((route, row))
}

async fn first_ready_candidate<T, F: Future<Output = Result<T, String>>>(
    choices: Vec<Candidate>,
    mut hold: impl FnMut(&Candidate) -> Result<bool, String>,
    mut prepare: impl FnMut(String) -> F,
) -> Result<(String, T), String> {
    let mut proxy_failed = false;
    for candidate in choices {
        if !hold(&candidate)? {
            continue;
        }
        match prepare(candidate.id.clone()).await {
            Ok(ready) => return Ok((candidate.id, ready)),
            Err(error) if error == PROXY_NOT_READY => {
                super::logger::log_info("[AgyPool] Skipped candidate: proxy_not_ready");
                proxy_failed = true;
            }
            Err(error) => return Err(error),
        }
    }
    Err(if proxy_failed {
        PROXY_NOT_READY
    } else {
        "AGY_POOL_SATURATED"
    }
    .into())
}

async fn prepare(
    id: &str,
    candidates: Vec<Candidate>,
    permit: OwnedSemaphorePermit,
) -> Result<Value, String> {
    SWITCH
        .lock()
        .map_err(|_| STORAGE.to_owned())?
        .replace((id.to_owned(), permit));
    let (account_id, (route, row)) = first_ready_candidate(
        candidates,
        |Candidate {
             id: account_id,
             capacity,
         }| {
            transaction(|pool| {
                let used = pool.used_slots(account_id);
                let lease = pool.leases.get_mut(id).ok_or("AGY_POOL_INVALID_LEASE")?;
                if lease.account_id != *account_id && used >= *capacity {
                    return Ok(false);
                }
                lease.account_id.clone_from(account_id);
                Ok(true)
            })
        },
        prepare_candidate,
    )
    .await?;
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
        let lease = pool.leases.get_mut(id).ok_or("AGY_POOL_INVALID_LEASE")?;
        lease.log_file = Some(dir.join("identity.log"));
        pool.cursor = Some(account_id);
        Ok(())
    })?;
    Ok(json!({"lease_id": id, "startup_dir": dir, "proxy": proxy}))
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
    transaction(|pool| Ok(json!({"cursor":pool.cursor,"leases":pool.leases})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_windows_keep_capacity_without_age_gate() {
        let mut quota = QuotaData::new();
        quota.subscription_tier = Some("PRO".into());
        quota.last_updated = 1;
        quota.quota_summary_updated_at = Some(i64::MAX);
        quota.add_model("gemini-5h".into(), None, 25, "2026-12-08T20:11:00Z".into());
        assert_eq!(classify(&quota), Some((1, true)));
        quota.add_model("3p-weekly".into(), None, 0, String::new());
        assert_eq!(classify(&quota), Some((2, true)));
        let windows = quota_windows(&quota);
        assert!(windows.gemini_5h.as_ref().unwrap().reset_at.is_some());
        assert_eq!(windows.claude_weekly.as_ref().unwrap().pct, 0);

        quota.quota_summary_stale = true;
        assert_eq!(classify(&quota), None);
        assert_eq!(pro_quota(&quota, &quota_windows(&quota)), Ok(2));
        quota.quota_summary_stale = false;
        quota.quota_data_stale = true;
        assert_eq!(classify(&quota), None);
        quota.quota_data_stale = false;
        quota.is_forbidden = true;
        assert_eq!(classify(&quota), None);
        assert_eq!(quota_windows(&quota).gemini(), Some(25));
    }

    #[test]
    fn orphaned_live_child_occupies_capacity_without_blocking_admission() {
        let pid = std::process::id();
        let started = start_time(pid).unwrap();
        let mut pool = Pool::default();
        let mut orphan = Lease::new("a".into(), pid, started.wrapping_add(1), None);
        orphan.child_pid = Some(pid);
        orphan.pid_start_time = Some(started);
        pool.leases.insert("orphan".into(), orphan);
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
            reserve(&mut pool, &[row("a")], pid, started, "new", None),
            Err("AGY_POOL_SATURATED".into()),
        );
        assert_eq!(
            reserve(&mut pool, &[row("a"), row("b")], pid, started, "new", None),
            Ok(vec![Candidate {
                id: "b".to_owned(),
                capacity: 1
            }]),
        );
        assert!(!pool.leases["orphan"].authenticated);
        assert_eq!(pool.leases["orphan"].child_pid, Some(pid));
        assert_eq!(
            reserve(&mut pool, &[row("c")], pid, started, "racing", None),
            Err(STARTING.into()),
        );
    }

    #[tokio::test]
    async fn admission_skips_only_proxy_failures_in_candidate_order() {
        let candidates = |ids: &[&str]| {
            ids.iter()
                .map(|id| Candidate {
                    id: (*id).to_owned(),
                    capacity: 1,
                })
                .collect()
        };
        let prepare = |id: String| async move {
            match id.as_str() {
                "bad-proxy" => Err(PROXY_NOT_READY.into()),
                "bad-credentials" => Err(SWITCH_FAILED.into()),
                _ => Ok(()),
            }
        };
        let mut tried = Vec::new();
        assert_eq!(
            first_ready_candidate(
                candidates(&["bad-proxy", "good", "later"]),
                |candidate| {
                    tried.push(candidate.id.clone());
                    Ok(true)
                },
                prepare
            )
            .await,
            Ok(("good".to_owned(), ()))
        );
        assert_eq!(tried, ["bad-proxy", "good"]);
        assert_eq!(
            first_ready_candidate(
                candidates(&["bad-proxy", "full"]),
                |c| Ok(c.id != "full"),
                prepare
            )
            .await,
            Err(PROXY_NOT_READY.into())
        );
        assert_eq!(
            first_ready_candidate(candidates(&["full"]), |_| Ok(false), prepare).await,
            Err("AGY_POOL_SATURATED".into())
        );
        assert_eq!(
            first_ready_candidate(
                candidates(&["bad-credentials", "good"]),
                |_| Ok(true),
                prepare
            )
            .await,
            Err(SWITCH_FAILED.into())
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
