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

pub(crate) fn engine() -> Result<Option<PathBuf>, String> {
    if !std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--agy-pool-test-host")
    {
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

pub fn run() -> i32 {
    let result = test_root().and_then(|_| {
        #[cfg(target_os = "macos")]
        verify_isolated_credentials()?;
        tokio::runtime::Runtime::new()
            .map_err(|_| "AGY_POOL_TEST_RUNTIME".to_owned())?
            .block_on(crate::modules::websocket::run_agy_test_listener())
    });
    if let Err(err) = result {
        eprintln!("{err}");
        1
    } else {
        0
    }
}
