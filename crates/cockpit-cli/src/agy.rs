use anyhow::{bail, Context};
use clap::Subcommand;
use cockpit_core::modules::automation_protocol::{
    AgyLaunchMetadata, AgyReplaceToken, Operation, Outcome,
};
use serde::Deserialize;
use serde_json::Value;
use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::ExitStatus,
    time::Duration,
};
use tokio::process::{Child, Command};

const SHIM: &str = "#!/bin/sh\n# Cockpit agy shim (managed)\n";
const STARTUP: Duration = Duration::from_secs(30);
const REPLACE_TOKEN_ENV: &str = "COCKPIT_AGY_REPLACE_TOKEN";
const DETECTED_TICKET_ENV: &str = "COCKPIT_AGY_DETECTED_TICKET";
const LOCAL_BYPASS: &str = "127.0.0.1,127.0.0.0/8,localhost,::1,::1/128";

#[derive(Subcommand)]
pub enum AgyCommand {
    Run {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
    Status,
    InstallShim {
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    UninstallShim {
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    #[command(hide = true)]
    ExecGate {
        binary: PathBuf,
        startup_dir: PathBuf,
        #[arg(last = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
}

#[derive(Deserialize)]
struct Prepared {
    lease_id: String,
    startup_dir: PathBuf,
    proxy: Option<Proxy>,
}

#[derive(Deserialize)]
struct Proxy {
    entry: Option<u16>,
    direct: Option<bool>,
}

pub async fn run(command: AgyCommand, json: bool) -> anyhow::Result<()> {
    match command {
        AgyCommand::Status => super::automation::run_operation(Operation::AgyStatus, json).await,
        AgyCommand::InstallShim { dir } => install(dir),
        AgyCommand::UninstallShim { dir } => uninstall(dir),
        AgyCommand::Run { args } => {
            let binary = binary()?;
            let status = if conversation(&args) {
                pooled(&binary, &args).await?
            } else {
                Command::new(binary)
                    .args(args)
                    .env_remove(REPLACE_TOKEN_ENV)
                    .status()
                    .await?
            };
            std::process::exit(exit_code(status));
        }
        AgyCommand::ExecGate {
            binary,
            startup_dir,
            args,
        } => exec_gate(&binary, &startup_dir, &args).await,
    }
}

fn binary() -> anyhow::Result<PathBuf> {
    let binary = std::env::var_os("COCKPIT_AGY_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/homebrew/bin/agy"));
    if !binary.is_absolute() || !binary.is_file() {
        bail!("AGY_POOL_BINARY_NOT_FOUND");
    }
    Ok(binary)
}

fn conversation(args: &[OsString]) -> bool {
    // The user's agyd wrapper prepends this native boolean flag. Ignore it
    // only for classification, never when passing the original argv to agy.
    let args = args
        .iter()
        .skip_while(|arg| arg.as_os_str() == "--dangerously-skip-permissions");
    // Only option values belonging to documented native flags are skipped.
    let mut skip = false;
    for (index, arg) in args.enumerate() {
        if skip {
            skip = false;
            continue;
        }
        let arg = arg.to_string_lossy();
        if matches!(arg.as_ref(), "-h" | "--help" | "-v" | "--version") {
            return false;
        }
        if matches!(
            arg.as_ref(),
            "-p" | "--print"
                | "--prompt"
                | "-i"
                | "--prompt-interactive"
                | "-r"
                | "--resume"
                | "--conversation"
        ) {
            skip = true;
        }
        if matches!(
            arg.as_ref(),
            "--agent"
                | "--model"
                | "--settings"
                | "--add-dir"
                | "--mode"
                | "--effort"
                | "--input-format"
                | "--json-schema"
                | "--output-format"
                | "--print-timeout"
                | "--project"
                | "--log-file"
        ) {
            skip = true;
        }
        if index == 0
            && matches!(
                arg.as_ref(),
                "help"
                    | "version"
                    | "usage"
                    | "credits"
                    | "login"
                    | "logout"
                    | "auth"
                    | "install"
                    | "update"
                    | "mcp"
                    | "remote-control"
                    | "acp"
                    | "agent"
                    | "agents"
                    | "models"
                    | "conversations"
                    | "plugin"
                    | "plugins"
                    | "mic-serve"
                    | "changelog"
            )
        {
            return false;
        }
    }
    true
}

fn launch_metadata(args: &[OsString]) -> AgyLaunchMetadata {
    let mut args = args.iter();
    let mut meta = AgyLaunchMetadata {
        cwd: std::env::current_dir()
            .ok()
            .and_then(|path| path.into_os_string().into_string().ok()),
        initial_bypass: Some(false),
        initial_conversation_id: None,
    };
    while let Some(arg) = args.next().and_then(|arg| arg.to_str()) {
        let (flag, value) = arg
            .split_once('=')
            .map_or((arg, None), |(flag, value)| (flag, Some(value)));
        match flag {
            "--" => break,
            "--dangerously-skip-permissions" => meta.initial_bypass = Some(value != Some("false")),
            "--continue" | "-c" => meta.initial_conversation_id = None,
            "--resume" | "--conversation" | "-r" => {
                let value = value.or_else(|| args.next().and_then(|arg| arg.to_str()));
                meta.initial_conversation_id = value
                    .and_then(|id| uuid::Uuid::parse_str(id).ok())
                    .map(|id| id.to_string());
            }
            "-p"
            | "--print"
            | "--prompt"
            | "-i"
            | "--prompt-interactive"
            | "--agent"
            | "--model"
            | "--settings"
            | "--add-dir"
            | "--mode"
            | "--effort"
            | "--input-format"
            | "--json-schema"
            | "--output-format"
            | "--print-timeout"
            | "--project"
                if value.is_none() =>
            {
                args.next();
            }
            _ => {}
        }
    }
    meta
}

async fn request(op: Operation) -> anyhow::Result<Value> {
    match super::automation::call(op).await? {
        Outcome::Ok { data } => Ok(data),
        Outcome::Error { code, message } => bail!("{code}: {message}"),
    }
}

// Only a non-secret locator reaches argv/history. Consume the private handoff
// before sending its capability to the authenticated local control plane.
#[cfg(unix)]
fn take_detected_ticket(ticket: &str) -> anyhow::Result<AgyReplaceToken> {
    use std::{
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    const ERROR: &str = "AGY_POOL_SWITCH_FAILED: Invalid adoption handoff";
    let sanitize = |_| anyhow::anyhow!(ERROR);
    if uuid::Uuid::parse_str(ticket)
        .ok()
        .is_none_or(|id| id.to_string() != ticket)
    {
        bail!(ERROR);
    }
    let root = cockpit_core::modules::data_paths::resolve_data_dir()
        .map_err(|_| anyhow::anyhow!(ERROR))?;
    let dir = root.join("agy-detected-handoff");
    let uid = unsafe { libc::geteuid() };
    let parent = fs::symlink_metadata(&dir).map_err(sanitize)?;
    if !parent.is_dir() || parent.uid() != uid || parent.mode() & 0o777 != 0o700 {
        bail!(ERROR);
    }
    let path = dir.join(ticket);
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .map_err(sanitize)?;
    let meta = file.metadata().map_err(sanitize)?;
    if !meta.is_file() || meta.uid() != uid || meta.mode() & 0o777 != 0o600 || meta.len() != 36 {
        bail!(ERROR);
    }
    fs::remove_file(path).map_err(sanitize)?;
    let mut token = String::new();
    Read::take(&mut file, 36)
        .read_to_string(&mut token)
        .map_err(sanitize)?;
    Ok(AgyReplaceToken(token))
}

#[cfg(not(unix))]
fn take_detected_ticket(_: &str) -> anyhow::Result<AgyReplaceToken> {
    bail!("AGY_POOL_SWITCH_FAILED: Adoption is unavailable")
}

async fn pooled(binary: &Path, args: &[OsString]) -> anyhow::Result<ExitStatus> {
    if args.iter().any(|a| {
        let a = a.to_string_lossy();
        a == "--log-file" || a.starts_with("--log-file=")
    }) {
        bail!("AGY_POOL_CUSTOM_LOG_UNSUPPORTED");
    }
    let acquiring = tokio::time::Instant::now();
    let launcher_pid = std::process::id();
    let metadata = Some(launch_metadata(args));
    let operation = match (
        std::env::var(REPLACE_TOKEN_ENV),
        std::env::var(DETECTED_TICKET_ENV),
    ) {
        (Err(std::env::VarError::NotPresent), Ok(ticket)) => {
            let resume = args.len() == 3
                && args[1] == "--resume"
                && args[2].to_str().is_some_and(|value| {
                    uuid::Uuid::parse_str(value).is_ok_and(|id| id.to_string() == value)
                });
            if args
                .first()
                .is_none_or(|arg| arg != "--dangerously-skip-permissions")
                || (args.len() != 1 && !resume)
            {
                bail!("AGY_POOL_SWITCH_FAILED: Invalid adoption arguments");
            }
            Operation::AgyDetectedClaim {
                launcher_pid,
                replace_token: take_detected_ticket(&ticket)?,
                metadata,
            }
        }
        (Ok(token), Err(std::env::VarError::NotPresent)) => {
            if uuid::Uuid::parse_str(&token)
                .ok()
                .is_none_or(|id| id.to_string() != token)
            {
                bail!("AGY_POOL_SWITCH_FAILED: Invalid replacement reservation");
            }
            Operation::AgyReplaceClaim {
                launcher_pid,
                replace_token: AgyReplaceToken(token),
                metadata,
            }
        }
        (Err(std::env::VarError::NotPresent), Err(std::env::VarError::NotPresent)) => {
            Operation::AgyAcquire {
                launcher_pid,
                metadata,
            }
        }
        _ => bail!("AGY_POOL_SWITCH_FAILED: Invalid replacement reservation"),
    };
    let prepared: Prepared = loop {
        match request(operation.clone()).await {
            Ok(data) => break serde_json::from_value(data)?,
            Err(e) if e.to_string().starts_with("AGY_POOL_STARTING:") => {
                if acquiring.elapsed() >= STARTUP {
                    bail!(
                        "AGY_POOL_SWITCH_FAILED: Another Antigravity CLI launch is still starting"
                    );
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            Err(e) => return Err(e),
        }
    };
    let outcome = launch(binary, args, &prepared).await;
    let _ = request(Operation::AgyRelease {
        lease_id: prepared.lease_id,
    })
    .await;
    outcome
}

async fn launch(
    binary: &Path,
    args: &[OsString],
    prepared: &Prepared,
) -> anyhow::Result<ExitStatus> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg("agy")
        .arg("exec-gate")
        .arg(binary)
        .arg(&prepared.startup_dir)
        .arg("--")
        .args(args);
    command.kill_on_drop(true);
    command.env_remove(REPLACE_TOKEN_ENV);
    command.env_remove(DETECTED_TICKET_ENV);
    command.env("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "1");
    for name in [
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "AGY_ADC_AUTH",
        "GOOGLE_GEMINI_BASE_URL",
        "CLOUD_CODE_URL",
    ] {
        command.env_remove(name);
    }
    if let Some(proxy) = &prepared.proxy {
        let (url, bypass) = if let Some(port) = proxy.entry {
            (format!("http://127.0.0.1:{port}"), LOCAL_BYPASS)
        } else if proxy.direct == Some(true) {
            (String::new(), "*")
        } else {
            bail!("AGY_POOL_PROXY_NOT_READY");
        };
        for name in [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            command.env(name, &url);
        }
        command.env("NO_PROXY", bypass).env("no_proxy", bypass);
    }
    let mut child = command.spawn().context("AGY_POOL_SPAWN_FAILED")?;
    let outcome = supervise(&mut child, prepared).await;
    if outcome.is_err() && child.try_wait()?.is_none() {
        let _ = child.kill().await;
    }
    outcome
}

async fn supervise(child: &mut Child, prepared: &Prepared) -> anyhow::Result<ExitStatus> {
    #[cfg(unix)]
    let (mut interrupt, mut terminate) = {
        use tokio::signal::unix::{signal, SignalKind};
        (
            signal(SignalKind::interrupt())?,
            signal(SignalKind::terminate())?,
        )
    };
    request(Operation::AgyActivate {
        lease_id: prepared.lease_id.clone(),
        child_pid: child.id().context("AGY_POOL_SPAWN_FAILED")?,
    })
    .await?;
    fs::File::create(prepared.startup_dir.join("go"))?;
    let started = tokio::time::Instant::now();
    let mut confirm = true;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if confirm {
            if started.elapsed() >= STARTUP {
                bail!("AGY_POOL_STARTUP_AUTH_TIMEOUT");
            }
            match request(Operation::AgyConfirm {
                lease_id: prepared.lease_id.clone(),
            })
            .await
            {
                Ok(reply) => confirm = reply["ready"] != true,
                Err(error) if error.to_string().starts_with("AGY_POOL_INVALID_LEASE:") => {
                    if let Some(status) = child.try_wait()? {
                        return Ok(status);
                    }
                    return Err(error);
                }
                Err(error) => return Err(error),
            }
        }
        #[cfg(unix)]
        tokio::select! {
            status = child.wait() => return Ok(status?),
            _ = interrupt.recv() => { /* The foreground group delivered SIGINT to the child. */ }
            _ = terminate.recv() => {
                if let Some(pid) = child.id() { unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM); } }
            }
            _ = tokio::time::sleep(Duration::from_millis(150)), if confirm => {}
        }
        #[cfg(not(unix))]
        if confirm {
            tokio::time::sleep(Duration::from_millis(150)).await;
        } else {
            return Ok(child.wait().await?);
        }
    }
}

async fn exec_gate(binary: &Path, dir: &Path, args: &[OsString]) -> anyhow::Result<()> {
    let start = tokio::time::Instant::now();
    while !dir.join("go").is_file() {
        if start.elapsed() >= STARTUP || !dir.is_dir() {
            bail!("AGY_POOL_STARTUP_CANCELLED");
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    // On Unix, exec keeps the checked PID and the original controlling terminal.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let error = std::process::Command::new(binary)
            .arg("--log-file")
            .arg(dir.join("identity.log"))
            .args(args)
            .exec();
        Err(error).context("AGY_POOL_SPAWN_FAILED")
    }
    #[cfg(not(unix))]
    {
        let status = Command::new(binary)
            .arg("--log-file")
            .arg(dir.join("identity.log"))
            .args(args)
            .status()
            .await?;
        std::process::exit(exit_code(status));
    }
}

fn exit_code(status: ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(1))
    }
    #[cfg(not(unix))]
    {
        status.code().unwrap_or(1)
    }
}

fn shim_path(dir: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    let dir = dir
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/bin")))
        .context("AGY_POOL_SHIM_DIRECTORY_REQUIRED")?;
    if !dir.is_absolute() {
        bail!("AGY_POOL_SHIM_DIRECTORY_REQUIRED");
    }
    Ok(dir.join("agy"))
}

fn install(dir: Option<PathBuf>) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let path = shim_path(dir)?;
        fs::create_dir_all(path.parent().context("missing shim directory")?)?;
        let cockpit = std::env::current_exe()?;
        let cockpit = cockpit
            .to_str()
            .context("invalid cockpit path")?
            .replace('\'', "'\"'\"'");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&path)
            .context("AGY_POOL_SHIM_ALREADY_EXISTS")?;
        write!(file, "{SHIM}exec '{cockpit}' agy run -- \"$@\"\n")?;
        println!("{}", path.display());
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        bail!("AGY_POOL_SHIM_UNSUPPORTED")
    }
}

fn uninstall(dir: Option<PathBuf>) -> anyhow::Result<()> {
    let path = shim_path(dir)?;
    let meta = fs::symlink_metadata(&path)?;
    if !meta.is_file() || meta.len() > 8192 || !fs::read_to_string(&path)?.starts_with(SHIM) {
        bail!("AGY_POOL_SHIM_NOT_MANAGED");
    }
    fs::remove_file(&path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_conversations_need_a_lease() {
        let call =
            |args: &[&str]| conversation(&args.iter().map(OsString::from).collect::<Vec<_>>());
        assert!(call(&[]));
        assert!(call(&["-p", "usage"]));
        assert!(call(&["--resume", "123"]));
        assert!(call(&["--model", "help", "-p", "--version"]));
        assert!(!call(&["usage", "--json"]));
        assert!(!call(&["--model", "m", "--help"]));
    }

    #[test]
    fn launch_metadata_never_reads_prompt_as_a_resume_flag() {
        let id = uuid::Uuid::new_v4().to_string();
        let call =
            |args: &[&str]| launch_metadata(&args.iter().map(OsString::from).collect::<Vec<_>>());
        assert_eq!(
            call(&["--dangerously-skip-permissions", "--resume", &id]).initial_conversation_id,
            Some(id.clone())
        );
        assert_eq!(
            call(&[&format!("-r={id}")]).initial_conversation_id,
            Some(id)
        );
        assert_eq!(
            call(&["-p", "--dangerously-skip-permissions"]).initial_bypass,
            Some(false)
        );
        assert_eq!(call(&["-c"]).initial_conversation_id, None);
    }

    #[test]
    fn bypass_prefix_does_not_turn_management_commands_into_conversations() {
        let bypass = "--dangerously-skip-permissions";
        let call =
            |args: &[&str]| conversation(&args.iter().map(OsString::from).collect::<Vec<_>>());
        for args in [
            &[bypass][..],
            &[bypass, "-p", "usage"],
            &[bypass, "-p", "--help"],
            &[bypass, "--remote-control"],
        ] {
            assert!(call(args), "{args:?}");
        }
        for arg in [
            "usage",
            "credits",
            "login",
            "logout",
            "auth",
            "install",
            "update",
            "mcp",
            "remote-control",
            "acp",
            "agent",
            "agents",
            "models",
            "conversations",
            "plugin",
            "plugins",
            "mic-serve",
            "changelog",
            "help",
            "--help",
            "--version",
        ] {
            assert!(!call(&[bypass, arg]), "{arg}");
        }
    }
}
