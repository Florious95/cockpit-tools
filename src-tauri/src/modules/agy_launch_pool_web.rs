//! Local web API. A replacement reserves capacity before the UI stops the old child;
//! only the subsequently admitted launcher may write the new shared credentials.
use super::*;
use sha2::{Digest, Sha256};

const PREPARING_MS: i64 = 150_000;
const READY_MS: i64 = 60_000;

#[derive(Serialize, Deserialize)]
pub(super) struct Replacement {
    old_launch_id: String,
    launch_id: String,
    pub(super) account_id: String,
    expires_at: i64,
    ready: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    manual_override: bool,
}

impl Replacement {
    pub(super) fn is_live(&self) -> bool {
        self.expires_at > now()
    }
}

fn now() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn secret_digest(token: &str) -> Option<String> {
    let id = uuid::Uuid::parse_str(token).ok()?;
    (id.to_string() == token).then(|| format!("{:x}", Sha256::digest(token.as_bytes())))
}

pub(in super::super) async fn view() -> Result<Value, String> {
    let rows = load_accounts().await?;
    let (_, _, mut pool) = read_pool()?;
    pool.leases.retain(|_, lease| lease.running());
    let current = tokio::task::spawn_blocking(account::get_current_account_id)
        .await
        .map_err(|_| STORAGE.to_owned())??;
    let proxies = inspect_proxies(&rows).await;
    let recommended = recommended_ids(&pool, &rows, &proxies);
    let accounts: Vec<_> = rows.iter().map(|row| {
        let quota = row.quota.as_ref();
        let windows = quota.map(quota_windows).unwrap_or_default();
        let max_slots = quota.and_then(|q| pro_quota(q, &windows).ok()).unwrap_or(0);
        let mut reasons = eligibility(row).err().into_iter().collect::<Vec<_>>();
        let used_slots = pool.used_slots(&row.id);
        let saturated = max_slots > 0 && used_slots >= max_slots;
        if reasons.is_empty() {
            if !windows.available() { reasons.push("depleted"); }
            if saturated { reasons.push("saturated"); }
        }
        let proxy = proxies[&row.id];
        if !proxy.ready() { reasons.push("proxy_not_ready"); }
        let label = super::super::logger::mask_email(&row.email);
        json!({
            "id": row.id, "account_id": row.id, "email": label, "email_label": label,
            "tier": quota.and_then(|q| q.subscription_tier.as_deref()),
            "tier_kind": match max_slots { 2 => "native_pro", 1 => "trial_pro", _ => "unknown" },
            "is_current": current.as_ref() == Some(&row.id),
            "proxy_enabled": proxy.enabled(), "proxy_mode": proxy.mode, "proxy_not_ready": !proxy.ready(), "proxy_stage": proxy.stage,
            "max_slots": max_slots, "used_slots": used_slots, "saturated": saturated,
            "eligible": reasons.is_empty(), "ineligible_reason": reasons.first(), "ineligible_reasons": reasons,
            "recommended": recommended.contains(&row.id),
            "quota_updated_at": quota.map(|q| q.last_updated),
            "quota_fresh": quota.is_some_and(|q| !quota_is_stale(q)),
            "summary_stale": quota.is_some_and(|q| q.quota_summary_stale),
            "quota_data_stale": quota.is_some_and(|q| q.quota_data_stale),
            "forbidden": quota.is_some_and(|q| q.is_forbidden),
            "gemini_quota_pct": windows.gemini(), "gemini_remaining_pct": windows.gemini(),
            "claude_quota_pct": windows.claude(), "claude_remaining_pct": windows.claude(),
            "gemini_5h": windows.gemini_5h, "gemini_weekly": windows.gemini_weekly,
            "claude_5h": windows.claude_5h, "claude_weekly": windows.claude_weekly,
            "ai_credits": quota.map(|q| q.credits.as_slice()).unwrap_or_default(),
        })
    }).collect();
    let leases: Vec<_> = pool
        .leases
        .into_iter()
        .map(|(id, mut lease)| {
            // Recover metadata for already-running leases that predate the web API.
            if lease.log_file.is_none() {
                lease.log_file = startup_dir(&id).ok().map(|dir| dir.join("identity.log"));
            }
            let mut row = json!(lease);
            row["launch_id"] = json!(id);
            row
        })
        .collect();
    Ok(
        json!({"cursor": pool.cursor, "accounts": accounts, "leases": leases, "recommended_account_ids": recommended}),
    )
}

fn reserve_replacement(
    pool: &mut Pool,
    rows: &[Account],
    key: &str,
    old_launch_id: &str,
    launch_id: &str,
    target: Option<&str>,
    exclude: &[String],
    manual: bool,
    proxies: &BTreeMap<String, ProxyStatus>,
) -> Result<Vec<Candidate>, String> {
    let old = pool
        .leases
        .get(old_launch_id)
        .filter(|lease| lease.child_pid.is_some() && lease.authenticated)
        .ok_or(SWITCH_FAILED)?;
    if pool
        .replacements
        .values()
        .any(|r| r.old_launch_id == old_launch_id)
    {
        return Err("AGY_POOL_SATURATED".into());
    }
    let mut choices = replacement_candidates(pool, rows, target, manual, |id| {
        id != old.account_id && !exclude.iter().any(|bad| bad == id)
    })?;
    if target.is_none() {
        rank_replacements(rows, proxies, &mut choices);
    }
    pool.replacements.insert(
        key.to_owned(),
        Replacement {
            old_launch_id: old_launch_id.to_owned(),
            launch_id: launch_id.to_owned(),
            account_id: choices[0].id.clone(),
            expires_at: now() + PREPARING_MS,
            ready: false,
            manual_override: manual,
        },
    );
    Ok(choices)
}

pub(in super::super) async fn replace_prepare(
    old_launch_id: String,
    target_account_id: Option<String>,
    exclude_account_ids: Vec<String>,
    allow_manual_override: bool,
) -> Result<Value, String> {
    let rows = load_accounts()
        .await
        .map_err(|_| SWITCH_FAILED.to_owned())?;
    let proxies = if target_account_id.is_none() {
        inspect_proxies(&rows).await
    } else {
        BTreeMap::new()
    };
    let token = uuid::Uuid::new_v4().to_string();
    let launch_id = uuid::Uuid::new_v4().to_string();
    let key = secret_digest(&token).ok_or(SWITCH_FAILED)?;
    let choices = transaction(|pool| {
        reserve_replacement(
            pool,
            &rows,
            &key,
            &old_launch_id,
            &launch_id,
            target_account_id.as_deref(),
            &exclude_account_ids,
            allow_manual_override,
            &proxies,
        )
    })?;
    let result = tokio::time::timeout(Duration::from_millis((PREPARING_MS - 1000) as u64), async {
        let (id, _) = first_ready_candidate(
            choices,
            |Candidate { id, capacity }| transaction(|pool| {
                if !pool.leases.contains_key(&old_launch_id) { return Err(SWITCH_FAILED.into()); }
                let used = pool.used_slots(id);
                let reservation = pool.replacements.get_mut(&key).ok_or(SWITCH_FAILED)?;
                if reservation.account_id != *id && used >= *capacity { return Ok(false); }
                reservation.account_id.clone_from(id);
                Ok(true)
            }),
            prepare_candidate,
        ).await?;
        let expires_at = transaction(|pool| {
            if !pool.leases.contains_key(&old_launch_id) { return Err(SWITCH_FAILED.into()); }
            let r = pool.replacements.get_mut(&key).ok_or(SWITCH_FAILED)?;
            r.ready = true;
            r.expires_at = now() + READY_MS;
            Ok(r.expires_at)
        })?;
        Ok(json!({"replace_token":token,"launch_id":launch_id,"account_id":id,"expires_at":expires_at}))
    }).await.unwrap_or_else(|_| Err(SWITCH_FAILED.into()));
    if result.is_err() {
        let _ = replace_abort(&token);
    }
    result
}

pub(in super::super) fn replace_abort(token: &str) -> Result<Value, String> {
    let Some(key) = secret_digest(token) else {
        return Ok(json!({"aborted":false}));
    };
    transaction(|pool| Ok(json!({ "aborted": pool.replacements.remove(&key).is_some() })))
}

fn claim(
    pool: &mut Pool,
    key: &str,
    rows: &[Account],
    launcher_pid: u32,
    started: u64,
    metadata: Option<AgyLaunchMetadata>,
) -> Result<(String, Candidate), String> {
    let r = pool
        .replacements
        .get(key)
        .filter(|r| r.ready && r.is_live())
        .ok_or(SWITCH_FAILED)?;
    // Cleanup observes the original child identity, never merely a successful signal.
    if pool.leases.contains_key(&r.old_launch_id) || pool.starting() {
        return Err(STARTING.into());
    }
    let row = rows
        .iter()
        .find(|row| row.id == r.account_id)
        .ok_or("AGY_POOL_NO_ELIGIBLE_ACCOUNT")?;
    let candidate = claim_candidate(pool, row, r.manual_override)?;
    let r = pool.replacements.remove(key).ok_or(SWITCH_FAILED)?;
    let mut lease = Lease::new(r.account_id, launcher_pid, started, metadata);
    lease.manual_override = r.manual_override;
    pool.leases.insert(r.launch_id.clone(), lease);
    Ok((r.launch_id, candidate))
}

pub(in super::super) async fn replace_claim(
    launcher_pid: u32,
    token: &str,
    metadata: Option<AgyLaunchMetadata>,
) -> Result<Value, String> {
    let key = secret_digest(token).ok_or(SWITCH_FAILED)?;
    let started = start_time(launcher_pid).ok_or(SWITCH_FAILED)?;
    // Fail invalid/replayed tokens before contending for the startup gate.
    transaction(|pool| {
        pool.replacements
            .get(&key)
            .filter(|r| r.ready)
            .map(|_| ())
            .ok_or(SWITCH_FAILED.into())
    })?;
    let rows = load_accounts()
        .await
        .map_err(|_| SWITCH_FAILED.to_owned())?;
    let permit = switch_permit()?;
    let (id, candidate) =
        transaction(|pool| claim(pool, &key, &rows, launcher_pid, started, metadata))?;
    let result = prepare(&id, vec![candidate], permit).await;
    if result.is_err() {
        let _ = release(&id);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(id: &str) -> Account {
        let mut account = Account::new(
            id.into(),
            "account@example.invalid".into(),
            crate::models::TokenData::new("fake".into(), "fake".into(), 3600, None, None, None),
        );
        let mut q = QuotaData::new();
        q.subscription_tier = Some("g1-pro-tier".into());
        q.add_model("gemini:5h".into(), None, 50, String::new());
        account.quota = Some(q);
        account
    }

    #[tokio::test]
    async fn replacement_skips_bad_proxy_only_without_an_explicit_target() {
        let rows = [account("a"), account("b"), account("c")];
        let prepare = |id: String| async move {
            if id == "b" {
                Err(PROXY_NOT_READY.into())
            } else {
                Ok(())
            }
        };
        for (target, expected) in [
            (None, Ok(("c".to_owned(), ()))),
            (Some("b"), Err(PROXY_NOT_READY.into())),
        ] {
            let mut pool = Pool::default();
            let mut old = Lease::new("a".into(), 1, 1, None);
            old.authenticated = true;
            old.child_pid = Some(2);
            pool.leases.insert("old".into(), old);
            let choices = reserve_replacement(
                &mut pool,
                &rows,
                "key",
                "old",
                "new",
                target,
                &[],
                false,
                &BTreeMap::new(),
            )
            .unwrap();
            assert_eq!(
                first_ready_candidate(choices, |_| Ok(true), prepare).await,
                expected
            );
            assert!(pool.leases.contains_key("old"));
        }
    }

    #[test]
    fn explicit_manual_admission_accounts_for_overcommit_without_allowing_unsafe_targets() {
        let mut rows = [account("a"), account("b"), account("c")];
        let mut pool = Pool::default();
        let mut old = Lease::new("a".into(), 1, 1, None);
        old.authenticated = true;
        old.child_pid = Some(2);
        pool.leases.insert("old".into(), old);
        pool.leases
            .insert("busy".into(), Lease::new("b".into(), 3, 3, None));

        let reserve = |pool: &mut Pool, rows: &[Account], target, manual| {
            reserve_replacement(
                pool,
                rows,
                "key",
                "old",
                "new",
                target,
                &[],
                manual,
                &BTreeMap::new(),
            )
        };
        assert_eq!(
            reserve(&mut pool, &rows, Some("b"), false).unwrap_err(),
            "AGY_POOL_SATURATED"
        );
        for target in [None, Some("a"), Some("missing")] {
            assert_eq!(
                reserve(&mut pool, &rows, target, true).unwrap_err(),
                "AGY_POOL_NO_ELIGIBLE_ACCOUNT"
            );
        }
        rows[1].quota.as_mut().unwrap().is_forbidden = true;
        assert_eq!(
            reserve(&mut pool, &rows, Some("b"), true).unwrap_err(),
            "AGY_POOL_UNKNOWN_CAPACITY"
        );
        rows[1].quota = None;
        rows[1].disabled = true;
        assert_eq!(
            reserve(&mut pool, &rows, Some("b"), true).unwrap_err(),
            "AGY_POOL_NO_ELIGIBLE_ACCOUNT"
        );
        rows[1].disabled = false;
        assert_eq!(
            reserve(&mut pool, &rows, Some("b"), true).unwrap()[0].id,
            "b"
        );
        pool.replacements.get_mut("key").unwrap().ready = true;
        assert_eq!(
            claim(&mut pool, "key", &rows, 4, 4, None).unwrap_err(),
            STARTING
        );
        pool.leases.remove("old");
        let (id, selected) = claim(&mut pool, "key", &rows, 4, 4, None).unwrap();
        assert_eq!(selected.id, "b");
        assert_eq!(pool.used_slots("b"), 2);
        assert_eq!(json!(pool.leases[&id])["manual_override"], true);
        assert!(json!(pool.leases["busy"]).get("manual_override").is_none());
    }

    #[test]
    fn replacement_holds_b_while_a_runs_and_cannot_be_reused() {
        let rows = [account("a"), account("b")];
        let mut pool = Pool::default();
        let mut old = Lease::new("a".into(), 1, 1, None);
        old.authenticated = true;
        old.child_pid = Some(2);
        pool.leases.insert("old".into(), old);
        assert_eq!(
            reserve_replacement(
                &mut pool,
                &rows,
                "key",
                "old",
                "new",
                None,
                &[],
                false,
                &BTreeMap::new()
            )
            .unwrap()[0]
                .id,
            "b"
        );
        assert_eq!(pool.used_slots("a"), 1);
        assert_eq!(pool.used_slots("b"), 1);
        assert!(pool.leases.contains_key("old"));
        assert_eq!(
            candidates(&pool, &rows, |_| true).unwrap_err(),
            "AGY_POOL_SATURATED"
        );
        pool.replacements.get_mut("key").unwrap().ready = true;
        assert_eq!(
            claim(&mut pool, "key", &rows, 3, 3, None).unwrap_err(),
            STARTING
        );
        pool.leases.remove("old");
        let (id, selected) = claim(&mut pool, "key", &rows, 3, 3, None).unwrap();
        assert_eq!((id.as_str(), selected.id.as_str()), ("new", "b"));
        assert_eq!(pool.used_slots("b"), 1);
        assert_eq!(
            claim(&mut pool, "key", &rows, 3, 3, None).unwrap_err(),
            SWITCH_FAILED
        );
    }
}
