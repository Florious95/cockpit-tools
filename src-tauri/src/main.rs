// Normal startup and the early Windows workers must never allocate a console.
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

fn main() {
    if let Some(code) = antigravity_cockpit_tools_lib::try_run_agy_proxy_daemon() {
        std::process::exit(code);
    }
    #[cfg(feature = "agy-pool-test-host")]
    if std::env::args_os().nth(1).is_some_and(|arg| arg == "--agy-pool-test-host") {
        std::process::exit(antigravity_cockpit_tools_lib::run_agy_pool_test_host());
    }
    #[cfg(windows)]
    if let Some(code) = antigravity_cockpit_tools_lib::try_run_antigravity_background_worker() {
        std::process::exit(code);
    }
    #[cfg(target_os = "windows")]
    if let Some(code) = antigravity_cockpit_tools_lib::try_record_antigravity_ssh_host_key_proof() {
        std::process::exit(code);
    }
    if let Some(code) = antigravity_cockpit_tools_lib::try_run_codebuddy_cli() {
        std::process::exit(code);
    }
    #[cfg(target_os = "windows")]
    if let Some(code) = antigravity_cockpit_tools_lib::try_run_codex_package_launcher() {
        std::process::exit(code);
    }
    if let Some(code) = antigravity_cockpit_tools_lib::try_run_codex_cli_resume() {
        std::process::exit(code);
    }
    antigravity_cockpit_tools_lib::run()
}
