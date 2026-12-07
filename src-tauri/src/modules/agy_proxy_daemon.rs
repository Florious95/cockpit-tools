//! The agy data plane is independent of Tauri. The GUI owns admission, not sockets or engines.
use super::{account, agy_launch_pool::start_time, atomic_write, codex_proxy_desktop_router};
use fs2::FileExt;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    fs::{self, OpenOptions},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::Command,
    sync::{Mutex, Notify, Semaphore},
    time::{sleep, timeout, Instant},
};

const RUN: &str = "--agy-proxy-daemon";
#[cfg(feature = "agy-pool-test-host")]
const STOP: &str = "--agy-proxy-daemon-stop";
#[cfg(feature = "agy-pool-test-host")]
const TEST_MODE: &str = "COCKPIT_AGY_PROXY_TEST_MODE";
const STATE: &str = "agy_proxy_daemon.json";
const LOCK: &str = "agy-proxy-daemon.lock";
const PORTS: &str = "agy-proxy-ports.json";
const VERSION: u32 = 1;
const FAILED: &str = "AGY_PROXY_DAEMON_UNAVAILABLE";
const MAX_FRAME: usize = 4096;
const LOCAL_TIMEOUT: Duration = Duration::from_secs(2);
const ENSURE_TIMEOUT: Duration = Duration::from_secs(80);
static SPAWN: Mutex<()> = Mutex::const_new(());

type ServiceResult<T> = Result<T, &'static str>;

#[derive(Serialize, Deserialize)]
struct Discovery {
    version: u32,
    pid: u32,
    pid_start_time: u64,
    control_port: u16,
    auth_token: uuid::Uuid,
}

impl Discovery {
    fn read(dir: &Path) -> ServiceResult<Option<Self>> {
        let path = dir.join(STATE);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(FAILED),
        };
        if !metadata.is_file() || metadata.len() > MAX_FRAME as u64 {
            return Err(FAILED);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.mode() & 0o777 != 0o600 || metadata.uid() != unsafe { libc::geteuid() } {
                return Err(FAILED);
            }
        }
        let state: Self =
            serde_json::from_slice(&fs::read(path).map_err(|_| FAILED)?).map_err(|_| FAILED)?;
        if !state.alive() {
            return Ok(None);
        }
        if state.version != VERSION || state.control_port == 0 {
            return Err(FAILED);
        }
        Ok(Some(state))
    }

    fn alive(&self) -> bool {
        self.pid > 1 && start_time(self.pid) == Some(self.pid_start_time)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Operation {
    Ping,
    Ensure {
        account_id: String,
    },
    #[cfg(feature = "agy-pool-test-host")]
    Stop,
}

#[derive(Serialize, Deserialize)]
struct Request {
    auth_token: uuid::Uuid,
    operation: Operation,
}

#[derive(Serialize, Deserialize)]
struct Reply {
    ok: bool,
    entry_port: Option<u16>,
}

async fn read_frame<T: DeserializeOwned>(socket: &mut TcpStream) -> ServiceResult<T> {
    let len = socket.read_u32().await.map_err(|_| FAILED)? as usize;
    if !(1..=MAX_FRAME).contains(&len) {
        return Err(FAILED);
    }
    let mut bytes = vec![0; len];
    socket.read_exact(&mut bytes).await.map_err(|_| FAILED)?;
    serde_json::from_slice(&bytes).map_err(|_| FAILED)
}

async fn write_frame(socket: &mut TcpStream, value: &impl Serialize) -> ServiceResult<()> {
    let bytes = serde_json::to_vec(value).map_err(|_| FAILED)?;
    if bytes.len() > MAX_FRAME {
        return Err(FAILED);
    }
    socket
        .write_u32(bytes.len() as u32)
        .await
        .map_err(|_| FAILED)?;
    socket.write_all(&bytes).await.map_err(|_| FAILED)
}

async fn call(state: &Discovery, operation: Operation, budget: Duration) -> ServiceResult<Reply> {
    let mut socket = timeout(
        LOCAL_TIMEOUT,
        TcpStream::connect((Ipv4Addr::LOCALHOST, state.control_port)),
    )
    .await
    .map_err(|_| FAILED)?
    .map_err(|_| FAILED)?;
    let request = Request {
        auth_token: state.auth_token,
        operation,
    };
    timeout(budget, async {
        write_frame(&mut socket, &request).await?;
        let reply: Reply = read_frame(&mut socket).await?;
        reply.ok.then_some(reply).ok_or(FAILED)
    })
    .await
    .map_err(|_| FAILED)?
}

fn root() -> ServiceResult<PathBuf> {
    account::resolve_data_dir()
        .and_then(|dir| fs::canonicalize(dir).map_err(|_| FAILED.into()))
        .map_err(|_| FAILED)
}

async fn spawn_daemon(dir: &Path) -> ServiceResult<()> {
    let executable = std::env::current_exe().map_err(|_| FAILED)?;
    #[cfg(feature = "agy-pool-test-host")]
    let (executable, isolated) = {
        let isolated = super::super::agy_pool_test_host::is_host();
        let executable = if isolated {
            super::super::agy_pool_test_host::guard().map_err(|_| FAILED)?;
            if let Some(path) = std::env::var_os("COCKPIT_AGY_PROXY_DAEMON_BIN").map(PathBuf::from)
            {
                if !path.is_absolute() {
                    return Err(FAILED);
                }
                path.canonicalize()
                    .ok()
                    .filter(|path| path.is_file())
                    .ok_or(FAILED)?
            } else {
                executable
            }
        } else {
            executable
        };
        (executable, isolated)
    };
    let mut command = Command::new(executable);
    command
        .arg(RUN)
        .current_dir(dir)
        .env("COCKPIT_TOOLS_DATA_DIR", dir)
        .env_remove("COCKPIT_TOOLS_TEST_DATA_DIR")
        .env_remove("COCKPIT_TEST_DATA_DIR")
        .env_remove("COCKPIT_AGY_PROXY_TEST_MODE")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(feature = "agy-pool-test-host")]
    if isolated {
        command.env(TEST_MODE, "1");
    }
    #[cfg(unix)]
    unsafe {
        // setsid is async-signal-safe. An already-started helper outlives its parent/runtime.
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    #[cfg(windows)]
    command.creation_flags(0x00000008 | 0x00000200); // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    let mut child = command.spawn().map_err(|_| FAILED)?;
    tokio::spawn(async move {
        let _ = child.wait().await;
    });
    Ok(())
}

async fn ensure_daemon(dir: &Path) -> ServiceResult<Discovery> {
    if let Some(state) = Discovery::read(dir)? {
        return Ok(state);
    }
    let _guard = SPAWN.lock().await;
    if let Some(state) = Discovery::read(dir)? {
        return Ok(state);
    }
    spawn_daemon(dir).await?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(state) = Discovery::read(dir)? {
            return Ok(state);
        }
        if Instant::now() >= deadline {
            return Err(FAILED);
        }
        sleep(Duration::from_millis(50)).await;
    }
}

pub(super) async fn entry(account_id: &str) -> ServiceResult<u16> {
    let dir = root()?;
    let operation = || Operation::Ensure {
        account_id: account_id.to_owned(),
    };
    let state = ensure_daemon(&dir).await?;
    let result = call(&state, operation(), ENSURE_TIMEOUT).await;
    // A real helper death during this request is retryable; live incompatible helpers and
    // broken specific bindings are not restarted and never fall back to GUI/system routes.
    if result.is_err() && !state.alive() {
        let state = ensure_daemon(&dir).await?;
        return call(&state, operation(), ENSURE_TIMEOUT)
            .await?
            .entry_port
            .ok_or(FAILED);
    }
    result?.entry_port.ok_or(FAILED)
}

pub(crate) async fn discover_on_startup() {
    if let Some(state) = root().and_then(|dir| Discovery::read(&dir)).ok().flatten() {
        let _ = call(&state, Operation::Ping, LOCAL_TIMEOUT).await;
    }
}

#[cfg(feature = "agy-pool-test-host")]
pub(crate) fn is_test_daemon() -> bool {
    std::env::args_os().nth(1).is_some_and(|arg| arg == RUN)
        && std::env::var_os(TEST_MODE).is_some_and(|value| value == "1")
}

fn isolated_port() -> ServiceResult<u16> {
    #[cfg(feature = "agy-pool-test-host")]
    if is_test_daemon() {
        super::super::agy_pool_test_host::guard().map_err(|_| FAILED)?;
        return std::env::var("COCKPIT_TEST_AGY_PROXY_CONTROL_PORT")
            .unwrap_or_else(|_| "0".into())
            .parse()
            .map_err(|_| FAILED);
    }
    Ok(0)
}

async fn handle(mut socket: TcpStream, token: uuid::Uuid, dir: PathBuf, stop: Arc<Notify>) {
    let Ok(Ok(req)) = timeout(LOCAL_TIMEOUT, read_frame::<Request>(&mut socket)).await else {
        return;
    };
    if req.auth_token != token {
        return;
    }
    let mut reply = Reply {
        ok: true,
        entry_port: None,
    };
    match req.operation {
        Operation::Ping => (),
        Operation::Ensure { account_id } => {
            reply.entry_port =
                codex_proxy_desktop_router::ensure_agy_entry(&account_id, &dir.join(PORTS))
                    .await
                    .ok();
            reply.ok = reply.entry_port.is_some();
        }
        #[cfg(feature = "agy-pool-test-host")]
        Operation::Stop if is_test_daemon() => {
            let _ = timeout(LOCAL_TIMEOUT, write_frame(&mut socket, &reply)).await;
            stop.notify_one();
            return;
        }
        #[cfg(feature = "agy-pool-test-host")]
        Operation::Stop => return,
    }
    #[cfg(not(feature = "agy-pool-test-host"))]
    let _ = stop;
    let _ = timeout(LOCAL_TIMEOUT, write_frame(&mut socket, &reply)).await;
}

async fn terminate() -> ServiceResult<()> {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|_| FAILED)?;
        term.recv().await;
        Ok(())
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await.map_err(|_| FAILED)
}

async fn fixture_removed(_dir: &Path) {
    #[cfg(feature = "agy-pool-test-host")]
    if is_test_daemon() {
        while _dir.join(LOCK).is_file() {
            sleep(Duration::from_secs(1)).await;
        }
        return;
    }
    std::future::pending::<()>().await;
}

async fn run() -> ServiceResult<()> {
    let port = isolated_port()?;
    let dir = root()?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let owner = options.open(dir.join(LOCK)).map_err(|_| FAILED)?;
    // Concurrent GUI launches may both try to start a helper; only the locking owner binds.
    if owner.try_lock_exclusive().is_err() {
        return Ok(());
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .await
        .map_err(|_| FAILED)?;
    let pid = std::process::id();
    let state = Discovery {
        version: VERSION,
        pid,
        pid_start_time: start_time(pid).ok_or(FAILED)?,
        control_port: listener.local_addr().map_err(|_| FAILED)?.port(),
        auth_token: uuid::Uuid::new_v4(),
    };
    let state_path = dir.join(STATE);
    atomic_write::write_secret_string_atomic(
        &state_path,
        &serde_json::to_string(&state).map_err(|_| FAILED)?,
    )
    .map_err(|_| FAILED)?;
    let stop = Arc::new(Notify::new());
    let permits = Arc::new(Semaphore::new(32));
    let signal = terminate();
    let removed = fixture_removed(&dir);
    tokio::pin!(signal, removed);
    let result = loop {
        tokio::select! {
            signal = &mut signal => break signal,
            _ = &mut removed => break Ok(()),
            _ = stop.notified() => break Ok(()),
            accepted = listener.accept() => {
                let Ok((socket, _)) = accepted else { break Err(FAILED); };
                if let Ok(permit) = permits.clone().try_acquire_owned() {
                    let (token, dir, stop) = (state.auth_token, dir.clone(), stop.clone());
                    tokio::spawn(async move { let _permit = permit; handle(socket, token, dir, stop).await; });
                }
            }
        }
    };
    super::codex_proxy_engine::shutdown_all();
    let _ = fs::remove_file(state_path);
    result
}

#[cfg(feature = "agy-pool-test-host")]
async fn stop_test_daemon() -> ServiceResult<()> {
    let dir = super::super::agy_pool_test_host::guard().map_err(|_| FAILED)?;
    let Some(state) = Discovery::read(&dir)? else {
        return Ok(());
    };
    call(&state, Operation::Stop, LOCAL_TIMEOUT).await?;
    timeout(Duration::from_secs(5), async {
        while state.alive() {
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .map_err(|_| FAILED)
}

pub(crate) fn try_run() -> Option<i32> {
    let arg = std::env::args_os().nth(1)?;
    if arg == RUN {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build();
        return Some(
            runtime
                .map(|rt| rt.block_on(run()))
                .ok()
                .and_then(Result::ok)
                .map_or(1, |_| 0),
        );
    }
    #[cfg(feature = "agy-pool-test-host")]
    if arg == STOP {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        return Some(
            runtime
                .map(|rt| rt.block_on(stop_test_daemon()))
                .ok()
                .and_then(Result::ok)
                .map_or(1, |_| 0),
        );
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn control_protocol_rejects_unauthenticated_and_oversize_frames() {
        let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = server.local_addr().unwrap();
        let token = uuid::Uuid::new_v4();
        let worker = tokio::spawn(async move {
            for _ in 0..3 {
                let (socket, _) = server.accept().await.unwrap();
                handle(socket, token, PathBuf::new(), Arc::new(Notify::new())).await;
            }
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_u32(MAX_FRAME as u32 + 1).await.unwrap();
        assert!(read_frame::<Reply>(&mut client).await.is_err());
        let mut client = TcpStream::connect(addr).await.unwrap();
        write_frame(
            &mut client,
            &Request {
                auth_token: uuid::Uuid::new_v4(),
                operation: Operation::Ping,
            },
        )
        .await
        .unwrap();
        assert!(read_frame::<Reply>(&mut client).await.is_err());
        let state = Discovery {
            version: VERSION,
            pid: std::process::id(),
            pid_start_time: 0,
            control_port: addr.port(),
            auth_token: token,
        };
        assert!(
            call(&state, Operation::Ping, LOCAL_TIMEOUT)
                .await
                .unwrap()
                .ok
        );
        worker.await.unwrap();
    }
}
