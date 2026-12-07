//! Read-only native identity; no process environment or account/CLI state is inspected.
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub(super) struct Identity {
    pub pid: u32,
    pub start_time: u64, // Unix microseconds, including the kernel's subsecond birth identity.
    pub uid: u32,
    pub exe: String,
    pub cwd: String,
    pub tty_device: Option<u32>,
    pub pgid: u32,
    pub fg_pgid: u32,
    pub ppid: u32,
}

impl Identity {
    pub fn foreground(&self) -> bool {
        self.tty_device.is_some() && self.pgid > 1 && self.pgid == self.fg_pgid
    }
}

fn interactive(args: &[&str]) -> bool {
    let mut i = 1; // argv[0] is not trusted for identification or classification.
    while i < args.len() {
        let (flag, value) = args[i]
            .split_once('=')
            .map_or((args[i], None), |(a, b)| (a, Some(b)));
        match flag {
            "--dangerously-skip-permissions" | "--continue" | "-c" | "--remote-control" => (),
            "--resume"
            | "-r"
            | "--conversation"
            | "--model"
            | "-m"
            | "--agent"
            | "--prompt-interactive"
            | "-i"
            | "--settings"
            | "--log-file"
            | "--add-dir"
            | "--mode"
            | "--effort"
            | "--project" => {
                if value.is_none() {
                    i += 1;
                    if args.get(i).is_none_or(|v| v.starts_with('-')) {
                        return false;
                    }
                }
            }
            "--" => return i == args.len() - 1,
            // Unknown commands/flags must not make an instrumented/noninteractive task actionable.
            _ => return false,
        }
        i += 1;
    }
    !args.is_empty()
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    use std::{
        ffi::CStr,
        fs,
        mem::{size_of, MaybeUninit},
        path::Path,
    };
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

    const PROC_UID_ONLY: u32 = 4; // libproc.h, proc_listpids selector
    const SZOMB: u32 = 5; // sys/proc.h
    const PROC_PIDFDVNODEINFO: i32 = 1; // sys/proc_info.h
    const PROC_PIDFDVNODEPATHINFO: i32 = 2;
    const PROC_PIDLISTFDS: i32 = 1;
    const PROX_FDTYPE_VNODE: u32 = 1;
    const MAX_FDS: usize = 65_536;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ProcFdInfo {
        fd: i32,
        kind: u32,
    }

    // Darwin's vnode_fdinfo is not declared by libc. Only its stat is used;
    // PROC_PIDFDVNODEINFO neither resolves file paths nor opens the process's fd.
    #[repr(C)]
    struct ProcFileInfo {
        open_flags: u32,
        status: u32,
        offset: libc::off_t,
        file_type: i32,
        guard_flags: u32,
    }

    #[repr(C)]
    struct VnodeFdInfo {
        file: ProcFileInfo,
        vnode: libc::vnode_info,
    }

    #[repr(C)]
    struct VnodeFdPathInfo {
        file: ProcFileInfo,
        vnode: libc::vnode_info_path,
    }

    fn fd_info<T>(pid: u32, fd: i32, flavor: i32) -> Option<T> {
        let mut value = MaybeUninit::<T>::zeroed();
        let size = size_of::<T>() as i32;
        let got = unsafe {
            libc::proc_pidfdinfo(
                i32::try_from(pid).ok()?,
                fd,
                flavor,
                value.as_mut_ptr().cast(),
                size,
            )
        };
        (got == size).then(|| unsafe { value.assume_init() })
    }

    fn fd_stat(pid: u32, fd: i32) -> Option<libc::vinfo_stat> {
        let info: VnodeFdInfo = fd_info(pid, fd, PROC_PIDFDVNODEINFO)?;
        Some(info.vnode.vi_stat)
    }

    pub fn presence_fds(row: &Identity, dir: &Path) -> Option<Vec<(String, u64, u64)>> {
        let before = bsd(row.pid)?;
        if birth(&before) != row.start_time {
            return None;
        }
        let pid = i32::try_from(row.pid).ok()?;
        // Leave slack for descriptors opened between the two bounded snapshots.
        let count = (before.pbi_nfiles as usize).checked_add(64)?.min(MAX_FDS);
        let mut fds = vec![ProcFdInfo { fd: 0, kind: 0 }; count];
        let item = size_of::<ProcFdInfo>();
        let size = (count * item) as i32;
        let got =
            unsafe { libc::proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds.as_mut_ptr().cast(), size) };
        if got <= 0 || got >= size || (got as usize) % item != 0 {
            return None;
        }
        fds.truncate(got as usize / item);
        let mut candidates = Vec::new();
        for fd in fds.into_iter().filter(|fd| fd.kind == PROX_FDTYPE_VNODE) {
            let info: VnodeFdPathInfo = fd_info(row.pid, fd.fd, PROC_PIDFDVNODEPATHINFO)?;
            let path = info.vnode.vip_path.as_flattened();
            let bytes =
                unsafe { std::slice::from_raw_parts(path.as_ptr().cast::<u8>(), path.len()) };
            let Some(path) = CStr::from_bytes_until_nul(bytes)
                .ok()
                .and_then(|s| s.to_str().ok())
            else {
                continue;
            };
            let path = Path::new(path);
            let Some(id) = path
                .file_name()
                .and_then(|p| p.to_str())
                .and_then(|p| p.strip_suffix(".lock"))
            else {
                continue;
            };
            if !super::super::presence::canonical_uuid(id) {
                continue;
            }
            let belongs = path.parent().is_some_and(|parent| {
                parent == dir || fs::canonicalize(parent).is_ok_and(|p| p == dir)
            });
            if belongs {
                let stat = info.vnode.vip_vi.vi_stat;
                candidates.push((id.to_owned(), u64::from(stat.vst_dev), stat.vst_ino));
            }
        }
        (birth(&bsd(row.pid)?) == row.start_time).then_some(candidates)
    }

    fn interactive_tty(controlling: Option<u32>, input: Option<(u16, u32)>) -> Option<u32> {
        controlling.filter(|tty| {
            input.is_some_and(|(mode, device)| {
                mode & libc::S_IFMT == libc::S_IFCHR && device == *tty
            })
        })
    }

    fn has_visible_cwd(tty: Option<u32>, cwd: &Path) -> bool {
        tty.is_some()
            || !cwd.components().any(|part| {
                part.as_os_str()
                    .to_string_lossy()
                    .starts_with("cockpit-agy-")
            })
    }

    pub fn uid() -> u32 {
        unsafe { libc::geteuid() }
    }

    fn info<T>(pid: u32, kind: i32) -> Option<T> {
        let mut value = MaybeUninit::<T>::zeroed();
        let size = size_of::<T>() as i32;
        let got = unsafe {
            libc::proc_pidinfo(
                i32::try_from(pid).ok()?,
                kind,
                0,
                value.as_mut_ptr().cast(),
                size,
            )
        };
        (got == size).then(|| unsafe { value.assume_init() })
    }

    fn bsd(pid: u32) -> Option<libc::proc_bsdinfo> {
        let b: libc::proc_bsdinfo = info(pid, libc::PROC_PIDTBSDINFO)?;
        (b.pbi_uid == uid() && b.pbi_ruid == uid() && b.pbi_pid == pid && b.pbi_status != SZOMB)
            .then_some(b)
    }

    fn executable(pid: u32) -> Option<String> {
        let mut buffer = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        let len = unsafe {
            libc::proc_pidpath(
                i32::try_from(pid).ok()?,
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
            )
        };
        if len <= 0 {
            return None;
        }
        let raw = CStr::from_bytes_until_nul(&buffer).ok()?.to_str().ok()?;
        fs::canonicalize(raw)
            .ok()?
            .into_os_string()
            .into_string()
            .ok()
    }

    fn birth(b: &libc::proc_bsdinfo) -> u64 {
        b.pbi_start_tvsec
            .saturating_mul(1_000_000)
            .saturating_add(b.pbi_start_tvusec)
    }

    pub fn get(pid: u32) -> Option<Identity> {
        if pid < 2 {
            return None;
        }
        let b = bsd(pid)?;
        let exe = executable(pid)?;
        let vnode: libc::proc_vnodepathinfo = info(pid, libc::PROC_PIDVNODEPATHINFO)?;
        let path = vnode.pvi_cdir.vip_path.as_flattened();
        let cwd = unsafe { std::slice::from_raw_parts(path.as_ptr().cast::<u8>(), path.len()) };
        let cwd = CStr::from_bytes_until_nul(cwd)
            .ok()?
            .to_str()
            .ok()?
            .to_owned();
        if !Path::new(&cwd).is_absolute() || birth(&bsd(pid)?) != birth(&b) {
            return None;
        }
        Some(Identity {
            pid,
            start_time: birth(&b),
            uid: b.pbi_uid,
            exe,
            cwd,
            tty_device: (b.e_tdev != u32::MAX && b.e_tdev != 0).then_some(b.e_tdev),
            pgid: b.pbi_pgid,
            fg_pgid: b.e_tpgid,
            ppid: b.pbi_ppid,
        })
    }

    fn trusted(exe: &str) -> bool {
        #[cfg(feature = "agy-pool-test-host")]
        if crate::agy_pool_test_host::is_host() {
            return crate::agy_pool_test_host::guard()
                .ok()
                .and_then(|root| {
                    let bin =
                        std::path::PathBuf::from(std::env::var_os("COCKPIT_TEST_AGY_NATIVE_BIN")?);
                    if !bin.is_absolute() {
                        return None;
                    }
                    let bin = fs::canonicalize(bin).ok()?;
                    (bin.starts_with(root) && bin.is_file()).then_some(bin)
                })
                .is_some_and(|bin| bin == Path::new(exe));
        }
        [
            "/opt/homebrew/Caskroom/antigravity-cli",
            "/usr/local/Caskroom/antigravity-cli",
        ]
        .iter()
        .any(|root| {
            Path::new(exe)
                .strip_prefix(root)
                .ok()
                .and_then(|p| p.to_str())
                .is_some_and(|rest| {
                    let Some((version, name)) = rest.split_once('/') else {
                        return false;
                    };
                    !version.is_empty()
                        && version.as_bytes()[0].is_ascii_digit()
                        && name == "antigravity"
                })
        })
    }

    fn commands(ids: &[Pid]) -> System {
        let mut sys = System::new();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(ids),
            false,
            ProcessRefreshKind::nothing().with_cmd(UpdateKind::Always),
        );
        sys
    }

    fn usable(row: &mut Identity, sys: &System) -> bool {
        // A redirected/background job may retain a controlling tty despite
        // stdin no longer being a terminal. Only fd 0 matters; `agy | cat`
        // still has interactive stdin and may be foreground.
        if row.tty_device.is_some() {
            let input = fd_stat(row.pid, 0).map(|s| (s.vst_mode, s.vst_rdev));
            row.tty_device = interactive_tty(row.tty_device, input);
        }
        if !has_visible_cwd(row.tty_device, Path::new(&row.cwd)) {
            return false;
        }
        sys.process(Pid::from_u32(row.pid)).is_some_and(|p| {
            let Some(args) = p
                .cmd()
                .iter()
                .map(|arg| arg.to_str())
                .collect::<Option<Vec<_>>>()
            else {
                return false;
            };
            interactive(&args) && bsd(row.pid).is_some_and(|b| birth(&b) == row.start_time)
        })
    }

    pub fn native(pid: u32) -> Option<Identity> {
        let mut p = get(pid)?;
        (trusted(&p.exe) && usable(&mut p, &commands(&[Pid::from_u32(pid)]))).then_some(p)
    }

    pub fn list() -> Vec<Identity> {
        let mut ids = vec![0u32; 16384];
        let n = unsafe {
            libc::proc_listpids(
                PROC_UID_ONLY,
                uid(),
                ids.as_mut_ptr().cast(),
                (ids.len() * 4) as i32,
            )
        };
        if n <= 0 {
            return Vec::new();
        }
        ids.truncate(n as usize / 4);
        let rows: Vec<_> = ids
            .into_iter()
            .filter(|&pid| executable(pid).is_some_and(|p| trusted(&p)))
            .filter_map(get)
            .filter(|p| trusted(&p.exe))
            .collect();
        let ids = rows
            .iter()
            .map(|p| Pid::from_u32(p.pid))
            .collect::<Vec<_>>();
        let sys = commands(&ids);
        rows.into_iter()
            .filter_map(|mut p| usable(&mut p, &sys).then_some(p))
            .collect()
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::{fs::MetadataExt, io::AsRawFd};

        #[test]
        fn fd_only_counts_when_it_is_the_controlling_terminal() {
            let device = 123;
            assert_eq!(
                interactive_tty(Some(device), Some((libc::S_IFCHR, device))),
                Some(device)
            );
            for input in [
                None,
                Some((libc::S_IFCHR, 9)),
                Some((libc::S_IFIFO, device)),
                Some((libc::S_IFREG, device)),
            ] {
                assert_eq!(interactive_tty(Some(device), input), None);
            }
            assert_eq!(interactive_tty(None, Some((libc::S_IFCHR, device))), None);
            assert!(has_visible_cwd(None, Path::new("/tmp/project/nested")));
            assert!(!has_visible_cwd(
                None,
                Path::new("/tmp/cockpit-agy-quota-in/nested")
            ));
            assert!(has_visible_cwd(
                Some(device),
                Path::new("/tmp/cockpit-agy-quota-in/nested")
            ));
        }

        #[test]
        fn libproc_fd_stat_matches_the_kernel_device() {
            let devnull = fs::File::open("/dev/null").unwrap();
            let actual = devnull.metadata().unwrap();
            let stat = fd_stat(std::process::id(), devnull.as_raw_fd()).unwrap();
            assert_eq!(stat.vst_mode, actual.mode() as u16);
            assert_eq!(stat.vst_rdev, actual.rdev() as u32);
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod platform {
    use super::*;
    pub fn uid() -> u32 {
        0
    }
    pub fn get(_: u32) -> Option<Identity> {
        None
    }
    pub fn native(_: u32) -> Option<Identity> {
        None
    }
    pub fn list() -> Vec<Identity> {
        Vec::new()
    }
    pub fn presence_fds(_: &Identity, _: &std::path::Path) -> Option<Vec<(String, u64, u64)>> {
        None
    }
}
pub(super) use platform::{get, list, native, presence_fds, uid};

pub(super) fn parents(row: &Identity) -> Vec<Identity> {
    let mut pid = row.ppid;
    let mut ret = Vec::new();
    for _ in 0..12 {
        let Some(parent) = get(pid) else {
            break;
        };
        if parent.start_time > row.start_time || parent.ppid == pid {
            break;
        }
        pid = parent.ppid;
        ret.push(parent);
    }
    ret
}

pub(super) fn shell(path: &str) -> bool {
    std::path::Path::new(path).file_name().is_some_and(|p| {
        matches!(
            p.to_str(),
            Some("bash" | "zsh" | "fish" | "sh" | "dash" | "ksh")
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_interactive_argv_qualifies() {
        assert!(interactive(&["antigravity"]));
        assert!(interactive(&[
            "antigravity",
            "--dangerously-skip-permissions",
            "--resume=known"
        ]));
        for command in [
            "usage",
            "--help",
            "login",
            "acp",
            "--version",
            "-p",
            "--print=hello",
        ] {
            assert!(!interactive(&[
                "antigravity",
                "--dangerously-skip-permissions",
                command
            ]));
        }
    }
}
