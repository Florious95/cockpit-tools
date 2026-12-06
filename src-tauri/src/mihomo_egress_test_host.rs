//! Feature-gated, token-free fixture for the real resource engine and Entry transport.
use crate::modules::{
    codex_proxy_catalog, codex_proxy_catalog_binding, codex_proxy_desktop_router,
    codex_proxy_engine, codex_proxy_network::NetworkOptions, codex_proxy_probe,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    io::{BufRead, Read},
    path::PathBuf,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Input {
    mode: Mode,
    snapshot: String,
    target_url: String,
    network: NetworkOptions,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Probe,
    Entry,
    Latency,
}

fn root() -> Result<PathBuf, String> {
    let path = std::env::var_os("COCKPIT_TOOLS_DATA_DIR")
        .map(PathBuf::from)
        .ok_or("PROXY_TEST_DATA_DIR_REQUIRED")?;
    if !path.is_absolute() {
        return Err("PROXY_TEST_DATA_DIR_REQUIRED".into());
    }
    let path = path
        .canonicalize()
        .map_err(|_| "PROXY_TEST_DATA_DIR_REQUIRED")?;
    if !path.is_dir()
        || !path.components().any(|part| {
            part.as_os_str()
                .to_string_lossy()
                .contains("mihomo-egress-test")
        })
    {
        return Err("PROXY_TEST_DATA_DIR_REQUIRED".into());
    }
    Ok(path)
}

pub(crate) fn engine() -> Result<Option<PathBuf>, String> {
    if !std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--mihomo-egress-test-host")
    {
        return Ok(None);
    }
    let Some(path) = std::env::var_os("COCKPIT_TEST_MIHOMO_BIN").map(PathBuf::from) else {
        return Ok(None);
    };
    if !path.is_absolute() {
        return Err("PROXY_TEST_ENGINE_INVALID".into());
    }
    let path = path
        .canonicalize()
        .map_err(|_| "PROXY_TEST_ENGINE_INVALID")?;
    if !path.starts_with(root()?) || !path.is_file() {
        return Err("PROXY_TEST_ENGINE_INVALID".into());
    }
    Ok(Some(path))
}

fn target(text: &str) -> Result<url::Url, String> {
    let url = url::Url::parse(text).map_err(|_| "PROXY_TEST_TARGET_INVALID")?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_private() || ip.is_loopback())
    {
        return Err("PROXY_TEST_TARGET_INVALID".into());
    }
    Ok(url)
}

async fn execute(input: Input) -> Result<Value, String> {
    let target = target(&input.target_url)?;
    let through_entry = match input.mode {
        Mode::Probe => false,
        Mode::Entry => true,
        Mode::Latency => {
            let result = codex_proxy_catalog::latency_test_snapshot(
                input.snapshot,
                target.into(),
                input.network,
            )
            .await?;
            return Ok(json!({"latencyMs": result.latency_ms, "checkedAt": result.checked_at}));
        }
    };

    let binding = codex_proxy_catalog_binding::with_network(&input.snapshot, input.network)?;
    let tunnel = codex_proxy_engine::start(&binding).await?;
    let result = if through_entry {
        codex_proxy_desktop_router::test_entry(tunnel.proxy_url().to_owned(), &target).await
    } else {
        codex_proxy_probe::probe_test_target(tunnel.proxy_url(), &target).await
    };
    let result = tunnel.diagnose_probe(result).await;
    let _ = tunnel.stop().await;
    result.map(|status| json!({"status": status}))
}

fn stage(code: &str) -> &'static str {
    match code {
        "PROXY_DNS_FAILED" | "PROXY_ECH_DNS" => "node_dns",
        "PROXY_CONNECTION_REFUSED"
        | "PROXY_CONNECT_TIMEOUT"
        | "PROXY_ENGINE_TIMEOUT"
        | "PROXY_INTERFACE_FAILED"
        | "PROXY_ENTRY_PORT_UNAVAILABLE" => "node_connect",
        "PROXY_TLS_FAILED" | "PROXY_HANDSHAKE_FAILED" | "PROXY_CONNECT_FAILED" => "proxy_handshake",
        "PROXY_PROBE_FAILED"
        | "PROXY_PROBE_TIMEOUT"
        | "PROXY_TARGET_FAILED"
        | "PROXY_PROBE_RESPONSE" => "target_probe",
        _ => "validate",
    }
}

pub fn run() -> i32 {
    let result = root().and_then(|_| {
        let mut line = Vec::new();
        std::io::stdin()
            .lock()
            .take(1024 * 1024 + 1)
            .read_until(b'\n', &mut line)
            .map_err(|_| "PROXY_TEST_INPUT_INVALID")?;
        if line.len() > 1024 * 1024 || !line.ends_with(b"\n") {
            return Err("PROXY_TEST_INPUT_INVALID".into());
        }
        let input = serde_json::from_slice(&line).map_err(|_| "PROXY_TEST_INPUT_INVALID")?;
        tokio::runtime::Runtime::new()
            .map_err(|_| "PROXY_TEST_RUNTIME")?
            .block_on(execute(input))
    });
    match result {
        Ok(result) => {
            println!(
                "{}",
                json!({"ok": true, "stage":"target_probe", "result":result})
            );
            0
        }
        Err(error) => {
            let code = if error.starts_with("PROXY_")
                && error.len() < 90
                && error
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            {
                &error
            } else {
                "PROXY_PROBE_FAILED"
            };
            println!("{}", json!({"ok": false, "stage":stage(code), "code":code}));
            1
        }
    }
}
