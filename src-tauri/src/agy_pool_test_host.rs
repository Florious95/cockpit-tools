//! Explicitly enabled isolated Automation host; never initializes Tauri or a GUI singleton.
use std::path::PathBuf;

fn test_root() -> Result<PathBuf, String> {
    let path = std::env::var_os("COCKPIT_TOOLS_DATA_DIR")
        .map(PathBuf::from)
        .ok_or("AGY_POOL_TEST_DATA_DIR_REQUIRED")?;
    if !path.is_absolute() {
        return Err("AGY_POOL_TEST_DATA_DIR_REQUIRED".into());
    }
    let path = path
        .canonicalize()
        .map_err(|_| "AGY_POOL_TEST_DATA_DIR_REQUIRED")?;
    if !path.is_dir()
        || !path
            .components()
            .any(|part| part.as_os_str().to_string_lossy().contains("agy-pool-test"))
    {
        return Err("AGY_POOL_TEST_DATA_DIR_REQUIRED".into());
    }
    Ok(path)
}

pub(crate) fn is_host() -> bool {
    std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--agy-pool-test-host")
}

pub(crate) fn engine() -> Result<Option<PathBuf>, String> {
    if !is_host() && !crate::modules::agy_proxy_daemon::is_test_daemon() {
        return Ok(None);
    }
    let Some(path) = std::env::var_os("COCKPIT_TEST_MIHOMO_BIN").map(PathBuf::from) else {
        return Ok(None);
    };
    if !path.is_absolute() {
        return Err("AGY_POOL_TEST_ENGINE_INVALID".into());
    }
    let path = path
        .canonicalize()
        .map_err(|_| "AGY_POOL_TEST_ENGINE_INVALID")?;
    if !path.starts_with(test_root()?) || !path.is_file() {
        return Err("AGY_POOL_TEST_ENGINE_INVALID".into());
    }
    Ok(Some(path))
}

#[cfg(target_os = "macos")]
fn verify_isolated_credentials() -> Result<(), String> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .and_then(|p| p.canonicalize().ok());
    if !home.as_ref().is_some_and(|p| {
        p.components()
            .any(|c| c.as_os_str().to_string_lossy().contains("agy-pool-test"))
    }) {
        return Err("AGY_POOL_TEST_HOME_REQUIRED".into());
    }
    let security = std::env::var_os("PATH")
        .and_then(|path| {
            std::env::split_paths(&path)
                .map(|p| p.join("security"))
                .find(|p| p.is_file())
        })
        .and_then(|p| p.canonicalize().ok());
    if !security.as_ref().is_some_and(|p| {
        p.components()
            .any(|c| c.as_os_str().to_string_lossy().contains("agy-pool-test"))
    }) {
        return Err("AGY_POOL_TEST_SECURITY_STUB_REQUIRED".into());
    }
    Ok(())
}

pub(crate) fn guard() -> Result<PathBuf, String> {
    let root = test_root()?;
    #[cfg(target_os = "macos")]
    verify_isolated_credentials()?;
    Ok(root)
}

async fn serve() -> Result<(), String> {
    let host = crate::modules::websocket::run_agy_test_listener();
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|_| "AGY_POOL_TEST_SIGNAL")?;
        tokio::select! {
            result = host => result,
            _ = term.recv() => {
                crate::modules::codex_proxy_engine::shutdown_all();
                Ok(())
            }
        }
    }
    #[cfg(not(unix))]
    host.await
}

pub fn run() -> i32 {
    let result = guard().and_then(|_| {
        tokio::runtime::Runtime::new()
            .map_err(|_| "AGY_POOL_TEST_RUNTIME".to_owned())?
            .block_on(serve())
    });
    if let Err(err) = result {
        eprintln!("{err}");
        1
    } else {
        0
    }
}
