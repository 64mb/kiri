//! Local engine lifecycle, version comparison and Homebrew paths

use std::io;
#[cfg(any(target_os = "macos", test))]
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;
#[cfg_attr(not(any(target_os = "macos", unix, test)), allow(unused_imports))]
use std::sync::atomic::{AtomicBool, Ordering};
/// Whether `v` reads as a version: `[v]N(.N)*`, optionally `-` and
/// dot-separated alphanumeric identifiers (`0.1.8-dev.42`).
fn is_version(v: &str) -> bool {
    let s = v.strip_prefix('v').unwrap_or(v);
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    let numeric = |seg: &str| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit());
    let ident = |id: &str| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    core.split('.').all(numeric) && pre.is_none_or(|p| p.split('.').all(ident))
}

/// `1.2.10` > `1.2.9`; a missing part counts as 0, and a test build
/// (`0.1.8-dev.42`, scripts/ci/test-version.sh) sorts above its release.
/// A string that isn't a version is never newer, and nothing is newer
/// than one.
pub fn newer(candidate: &str, current: &str) -> bool {
    if !is_version(candidate) || !is_version(current) {
        return false;
    }
    let parts = |v: &str| -> Vec<u64> { v.trim_start_matches('v').split(['.', '-']).map(|p| p.parse().unwrap_or(0)).collect() };
    let (a, b) = (parts(candidate), parts(current));
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
        if x != y {
            return x > y;
        }
    }
    false
}
#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HomebrewFormulaLayout {
    pub prefix: PathBuf,
    pub opt_bundle: PathBuf,
    pub opt_equivalent: PathBuf,
    pub from_cellar: bool,
}

#[cfg(any(target_os = "macos", test))]
fn is_kiri_formula_name(s: &str) -> bool {
    s == "kiri" || s.starts_with("kiri@")
}

#[cfg(any(target_os = "macos", test))]
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Parses a Homebrew formula `Kiri.app` path under either
/// `<prefix>/Cellar/kiri/<version>/libexec/Kiri.app[/...]` or
/// `<prefix>/opt/kiri/libexec/Kiri.app[/...]`.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn homebrew_formula_layout(path: &Path) -> Option<HomebrewFormulaLayout> {
    use std::path::Component::Normal;
    let norm = lexical_normalize(path);
    let comps: Vec<_> = norm.components().collect();
    for i in 0..comps.len() {
        if comps[i] == Normal(std::ffi::OsStr::new("Cellar"))
            && let Some(Normal(formula)) = comps.get(i + 1).copied()
            && let Some(formula_s) = formula.to_str()
            && is_kiri_formula_name(formula_s)
            && let Some(Normal(ver)) = comps.get(i + 2).copied()
            && !ver.is_empty()
            && comps.get(i + 3) == Some(&Normal(std::ffi::OsStr::new("libexec")))
            && let Some(Normal(bundle)) = comps.get(i + 4).copied()
            && bundle.to_str().is_some_and(|b| b.eq_ignore_ascii_case("Kiri.app"))
        {
            let prefix: PathBuf = comps[..i].iter().map(|c| c.as_os_str()).collect();
            if prefix.as_os_str().is_empty() {
                continue;
            }
            let opt_bundle = prefix.join("opt").join(formula).join("libexec").join(bundle);
            let tail: PathBuf = comps[i + 5..].iter().map(|c| c.as_os_str()).collect();
            let opt_equivalent = if tail.as_os_str().is_empty() {
                opt_bundle.clone()
            } else {
                opt_bundle.join(tail)
            };
            return Some(HomebrewFormulaLayout {
                prefix,
                opt_bundle,
                opt_equivalent,
                from_cellar: true,
            });
        }
        if comps[i] == Normal(std::ffi::OsStr::new("opt"))
            && let Some(Normal(formula)) = comps.get(i + 1).copied()
            && let Some(formula_s) = formula.to_str()
            && is_kiri_formula_name(formula_s)
            && comps.get(i + 2) == Some(&Normal(std::ffi::OsStr::new("libexec")))
            && let Some(Normal(bundle)) = comps.get(i + 3).copied()
            && bundle.to_str().is_some_and(|b| b.eq_ignore_ascii_case("Kiri.app"))
        {
            let prefix: PathBuf = comps[..i].iter().map(|c| c.as_os_str()).collect();
            if prefix.as_os_str().is_empty() {
                continue;
            }
            let opt_bundle = prefix.join("opt").join(formula).join("libexec").join(bundle);
            return Some(HomebrewFormulaLayout {
                prefix,
                opt_bundle,
                opt_equivalent: norm,
                from_cellar: false,
            });
        }
    }
    None
}

/// Whether `app_path` (a `Kiri.app` bundle or a path inside one) belongs to a
/// Homebrew formula installation (`Cellar/kiri/<version>/libexec/Kiri.app` or
/// `opt/kiri/libexec/Kiri.app`). Homebrew cask installs live in `/Applications`
/// and return `false`.
#[cfg(any(target_os = "macos", test))]
pub fn is_homebrew_formula_bundle(app_path: &Path) -> bool {
    if homebrew_formula_layout(app_path).is_some() {
        return true;
    }
    std::fs::canonicalize(app_path)
        .ok()
        .is_some_and(|canon| homebrew_formula_layout(&canon).is_some())
}

/// Rewrites a versioned Homebrew Cellar bundle path
/// (`<prefix>/Cellar/kiri/<version>/libexec/Kiri.app/...`) to its stable
/// `<prefix>/opt/kiri/libexec/Kiri.app/...` counterpart whenever that `opt`
/// bundle exists on disk, so `brew upgrade kiri` never leaves stale Cellar
/// version directories in persisted user configuration.
#[cfg(any(target_os = "macos", test))]
pub fn normalize_homebrew_cellar_path(path: &Path) -> PathBuf {
    if let Some(layout) = homebrew_formula_layout(path)
        && layout.from_cellar
        && layout.opt_bundle.exists()
    {
        return layout.opt_equivalent;
    }
    path.to_path_buf()
}

/// engine restarts never run concurrently
#[cfg_attr(not(any(target_os = "macos", unix, test)), allow(dead_code))]
pub(crate) struct SingleFlightGuard<'a>(&'a AtomicBool);

impl Drop for SingleFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[cfg_attr(not(any(target_os = "macos", unix, test)), allow(dead_code))]
pub(crate) fn try_enter_single_flight(flag: &AtomicBool) -> Option<SingleFlightGuard<'_>> {
    flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .ok()
        .map(|_| SingleFlightGuard(flag))
}

/// Restarts the engine on the app's current binary and waits until it
/// answers as `expect` (the version now installed), which it returns.
/// Running containers stop; those with a restart policy start again.
///
/// The running engine is stopped whoever started it: the LaunchAgent, the
/// window (ensure_daemon, when it got there first) or a terminal. Asking
/// launchd alone (`kickstart -k`) missed the last two: the job it restarted
/// found the old engine still on the socket and exited, and the old one kept
/// running while the window said it had restarted.
#[cfg(target_os = "macos")]
pub fn restart_engine(expect: &str) -> io::Result<String> {
    crate::diag::info!("restarting the engine", version = expect);
    stop_engine()?;
    start_engine()?;
    let found = wait_for_version(expect, std::time::Duration::from_secs(60));
    match found {
        Some(v) if v == expect => {
            crate::diag::info!("engine restarted", version = v);
            Ok(v)
        }
        Some(v) => Err(io::Error::other(format!("the engine came back on {v}, not {expect}"))),
        None => Err(io::Error::other(format!("the engine did not come back; see {}", log_path().display()))),
    }
}

/// Starts the engine if it is not running: through the LaunchAgent when it
/// starts this copy of Kiri, so launchd owns the one engine there is, falling
/// back to spawning the daemon directly when `launchctl kickstart` exits 0
/// without bringing the engine up (#602). Returns once it answers.
#[cfg(target_os = "macos")]
pub fn start_engine() -> io::Result<()> {
    static START_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _serial = START_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    start_engine_with(
        crate::client::alive,
        || crate::client::socket().ok().is_some_and(|s| crate::daemon::is_daemon_locked(&s)),
        crate::setup::start_agent,
        spawn_daemon,
        std::thread::sleep,
        || log_path().display().to_string(),
    )
}

#[cfg(any(target_os = "macos", test))]
const AGENT_START_POLLS: usize = 600;
#[cfg(any(target_os = "macos", test))]
const DIRECT_SPAWN_POLLS: usize = 200;
#[cfg(any(target_os = "macos", test))]
const LOCKED_DAEMON_EXTRA_POLLS: usize = 600;
#[cfg(any(target_os = "macos", test))]
const ENGINE_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(50);

#[cfg(any(target_os = "macos", test))]
fn start_engine_with(
    mut alive: impl FnMut() -> bool,
    mut daemon_locked: impl FnMut() -> bool,
    start_agent: impl FnOnce() -> io::Result<bool>,
    spawn_daemon: impl FnOnce() -> io::Result<()>,
    mut sleep: impl FnMut(std::time::Duration),
    log_display: impl FnOnce() -> String,
) -> io::Result<()> {
    if alive() {
        return Ok(());
    }
    if daemon_locked() {
        for _ in 0..AGENT_START_POLLS + LOCKED_DAEMON_EXTRA_POLLS {
            if alive() {
                return Ok(());
            }
            if !daemon_locked() {
                break;
            }
            sleep(ENGINE_POLL_INTERVAL);
        }
        if alive() {
            return Ok(());
        }
        if daemon_locked() {
            return Err(io::Error::other(format!("kiri daemon did not start; see {}", log_display())));
        }
    }
    #[cfg(unix)]
    crate::diag::info!("starting the engine");
    if start_agent().unwrap_or(false) {
        for _ in 0..AGENT_START_POLLS {
            if alive() {
                return Ok(());
            }
            sleep(ENGINE_POLL_INTERVAL);
        }
        if alive() {
            return Ok(());
        }
        // If `daemon.lock` is held, the LaunchAgent daemon is actively booting
        // (for example restoring many containers): keep waiting for `alive()`
        // instead of spawning a competing second daemon.
        if daemon_locked() {
            for _ in 0..LOCKED_DAEMON_EXTRA_POLLS {
                sleep(ENGINE_POLL_INTERVAL);
                if alive() {
                    return Ok(());
                }
                if !daemon_locked() {
                    break;
                }
            }
            if alive() {
                return Ok(());
            }
            if daemon_locked() {
                return Err(io::Error::other(format!("kiri daemon did not start; see {}", log_display())));
            }
        }
        #[cfg(unix)]
        crate::diag::warn!("LaunchAgent kickstart did not bring up engine; starting daemon directly");
    }
    if !daemon_locked() {
        spawn_daemon()?;
    }
    for _ in 0..DIRECT_SPAWN_POLLS {
        if alive() {
            return Ok(());
        }
        sleep(ENGINE_POLL_INTERVAL);
    }
    if daemon_locked() {
        for _ in 0..LOCKED_DAEMON_EXTRA_POLLS {
            if alive() {
                return Ok(());
            }
            if !daemon_locked() {
                break;
            }
            sleep(ENGINE_POLL_INTERVAL);
        }
    }
    if alive() {
        return Ok(());
    }
    Err(io::Error::other(format!("kiri daemon did not start; see {}", log_display())))
}

#[cfg(target_os = "macos")]
fn log_path() -> PathBuf {
    crate::client::socket().ok().and_then(|s| Some(s.parent()?.parent()?.join("daemon.log"))).unwrap_or_else(|| PathBuf::from("daemon.log"))
}

/// `kiri daemon` in its own session, so quitting the window does not take
/// it down; its output goes to daemon.log.
#[cfg(target_os = "macos")]
fn spawn_daemon() -> io::Result<()> {
    let log_file = log_path();
    if let Some(dir) = log_file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let log = std::fs::OpenOptions::new().create(true).append(true).open(&log_file)?;
    let exe = std::env::current_exe().map(|e| normalize_homebrew_cellar_path(&e.canonicalize().unwrap_or(e)))?;
    let mut cmd = Command::new(exe);
    cmd.arg("daemon").stdin(std::process::Stdio::null()).stdout(log.try_clone()?).stderr(log);
    // SAFETY: setsid is async-signal-safe and runs in the child before exec.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut cmd, || {
            libc::setsid();
            Ok(())
        });
    }
    cmd.spawn()?;
    Ok(())
}

/// Stops the engine on the socket, if one answers: SIGTERM (it powers the
/// VM off and removes the socket), then SIGKILL if it is still there after
/// 30 seconds.
#[cfg(target_os = "macos")]
pub fn stop_engine() -> io::Result<()> {
    let Some(pid) = engine_pid() else { return Ok(()) };
    crate::diag::info!("stopping the engine", pid = pid);
    stop_process(pid, [(libc::SIGTERM, std::time::Duration::from_secs(30)), (libc::SIGKILL, std::time::Duration::from_secs(5))])
}

/// Sends each signal in turn and waits up to its time for `pid` to be gone.
#[cfg(target_os = "macos")]
fn stop_process(pid: libc::pid_t, steps: [(libc::c_int, std::time::Duration); 2]) -> io::Result<()> {
    for (sig, wait) in steps {
        // SAFETY: kill on a pid we just read from the socket's peer.
        unsafe { libc::kill(pid, sig) };
        let began = std::time::Instant::now();
        while began.elapsed() < wait {
            if process_gone(pid) {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    Err(io::Error::other(format!("the engine (process {pid}) did not stop")))
}

/// Whether `pid` has exited. An engine the window started itself
/// (spawn_daemon) is the window's child: once it exits it stays a zombie,
/// which `kill(pid, 0)` still finds, until it is reaped here.
#[cfg(target_os = "macos")]
fn process_gone(pid: libc::pid_t) -> bool {
    // SAFETY: WNOHANG never blocks; for a process that is not our child it
    // fails with ECHILD and reaps nothing.
    if unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) } == pid {
        return true;
    }
    // SAFETY: signal 0 only asks whether the process is there.
    unsafe { libc::kill(pid, 0) != 0 }
}

/// The process answering on the engine's socket (macOS's LOCAL_PEERPID):
/// the engine itself, however it was started.
#[cfg(target_os = "macos")]
fn engine_pid() -> Option<libc::pid_t> {
    use std::os::fd::AsRawFd;
    let conn = std::os::unix::net::UnixStream::connect(crate::client::socket().ok()?).ok()?;
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: a valid socket, and a pid_t-sized buffer with its length.
    let r = unsafe { libc::getsockopt(conn.as_raw_fd(), libc::SOL_LOCAL, libc::LOCAL_PEERPID, (&mut pid as *mut libc::pid_t).cast(), &mut len) };
    (r == 0 && pid > 0).then_some(pid)
}

/// The engine's version once it answers as `expect`, or the last other
/// version it gave when `limit` runs out (None if it never answered).
#[cfg(target_os = "macos")]
pub fn wait_for_version(expect: &str, limit: std::time::Duration) -> Option<String> {
    let began = std::time::Instant::now();
    let mut last = None;
    while began.elapsed() < limit {
        if let Some(v) = crate::client::request("GET", "/version", None).ok().filter(|r| r.ok()).and_then(|r| crate::client::kiri_version(&r.json()).map(str::to_owned)) {
            if v == expect {
                return Some(v);
            }
            last = Some(v);
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    last
}

#[cfg(test)]
mod tests {
    use super::newer;

    #[test]
    fn compares_versions() {
        assert!(newer("0.2.0", "0.1.9"));
        assert!(newer("1.2.10", "1.2.9"));
        assert!(newer("v1.0.1", "1.0"));
        assert!(!newer("1.0.0", "1.0"));
        assert!(!newer("0.1.0", "0.1.0"));
        assert!(!newer("0.1.0", "0.2.0"));
        // A test build (scripts/ci/test-version.sh) sorts above its release.
        assert!(newer("0.1.8-dev.42", "0.1.8"));
        assert!(!newer("0.1.8", "0.1.8-dev.42"));
        assert!(newer("0.1.8-dev.43", "0.1.8-dev.42"));
        for bad in ["", "vv1.0.0", "1.+2.0", "1.2.", "1.2.0-", "1.2.0-rc..1", "99.0.0/../../evil", "99.0.0\\evil"] {
            assert!(!newer(bad, "0.2.0"), "accepted invalid candidate {bad:?}");
            assert!(!newer("99.0.0", bad), "accepted invalid current {bad:?}");
        }
    }

    #[test]
    fn start_engine_falls_back_to_direct_spawn_when_kickstart_leaves_daemon_down() {
        use std::cell::Cell;
        use std::time::Duration;

        let polls = Cell::new(0usize);
        let spawned = Cell::new(false);
        let sleeps = Cell::new(0usize);
        super::start_engine_with(
            || {
                let n = polls.get() + 1;
                polls.set(n);
                n >= 4
            },
            || false,
            || Ok(true),
            || {
                spawned.set(true);
                Ok(())
            },
            |_| sleeps.set(sleeps.get() + 1),
            || "/tmp/daemon.log".into(),
        )
        .unwrap();
        assert!(!spawned.get(), "healthy LaunchAgent must not spawn a second daemon");
        assert_eq!(sleeps.get(), 2);

        let polls = Cell::new(0usize);
        let spawned = Cell::new(false);
        let total_ms = Cell::new(0u64);
        super::start_engine_with(
            || {
                let n = polls.get() + 1;
                polls.set(n);
                spawned.get() && n >= 606
            },
            || false,
            || Ok(true),
            || {
                assert_eq!(total_ms.get(), 30_000, "fallback runs after 600 * 50ms");
                spawned.set(true);
                Ok(())
            },
            |d: Duration| total_ms.set(total_ms.get() + d.as_millis() as u64),
            || "/tmp/daemon.log".into(),
        )
        .unwrap();
        assert!(spawned.get());

        let total_ms = Cell::new(0u64);
        let err = super::start_engine_with(
            || false,
            || false,
            || Ok(true),
            || Ok(()),
            |d: Duration| total_ms.set(total_ms.get() + d.as_millis() as u64),
            || "/custom/daemon.log".into(),
        )
        .unwrap_err();
        assert_eq!(total_ms.get(), 40_000);
        assert!(err.to_string().contains("/custom/daemon.log"), "{err}");
    }

    #[test]
    fn start_engine_waits_for_slow_launch_agent_and_held_daemon_lock() {
        use std::cell::Cell;
        use std::time::Duration;

        // 1. LaunchAgent takes ~7.5s (`150 * 50ms`, > old 2.5s cap) to bring up engine:
        // must never spawn a second daemon.
        let total_ms = Cell::new(0u64);
        let spawned = Cell::new(false);
        super::start_engine_with(
            || total_ms.get() >= 7_500,
            || total_ms.get() < 7_500,
            || Ok(true),
            || {
                spawned.set(true);
                Ok(())
            },
            |d: Duration| total_ms.set(total_ms.get() + d.as_millis() as u64),
            || "/tmp/daemon.log".into(),
        )
        .unwrap();
        assert!(!spawned.get(), "slow LaunchAgent startup must never spawn a second daemon");
        assert_eq!(total_ms.get(), 7_500);

        // 2. Even past 30s (`42s`), if `daemon.lock` is held by the starting LaunchAgent
        // daemon, `start_engine` keeps waiting for `alive()` instead of calling `spawn_daemon`.
        let total_ms = Cell::new(0u64);
        let spawned = Cell::new(false);
        super::start_engine_with(
            || total_ms.get() >= 42_000,
            || true,
            || Ok(true),
            || {
                spawned.set(true);
                Ok(())
            },
            |d: Duration| total_ms.set(total_ms.get() + d.as_millis() as u64),
            || "/tmp/daemon.log".into(),
        )
        .unwrap();
        assert!(!spawned.get(), "must never call spawn_daemon while daemon.lock is held");
        assert_eq!(total_ms.get(), 42_000);

        // 3. If `daemon.lock` is already held before `start_engine` begins, neither
        // `start_agent` nor `spawn_daemon` runs while waiting for the starting daemon.
        let total_ms = Cell::new(0u64);
        let kicked = Cell::new(false);
        let spawned = Cell::new(false);
        super::start_engine_with(
            || total_ms.get() >= 5_000,
            || true,
            || {
                kicked.set(true);
                Ok(true)
            },
            || {
                spawned.set(true);
                Ok(())
            },
            |d: Duration| total_ms.set(total_ms.get() + d.as_millis() as u64),
            || "/tmp/daemon.log".into(),
        )
        .unwrap();
        assert!(!kicked.get() && !spawned.get());
        assert_eq!(total_ms.get(), 5_000);
    }

    #[test]
    fn single_flight_guard_blocks_overlapping_update_and_releases_on_drop() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let flag = AtomicBool::new(false);
        let first = super::try_enter_single_flight(&flag).expect("first caller acquires guard");
        assert!(flag.load(Ordering::Acquire));
        assert!(super::try_enter_single_flight(&flag).is_none(), "concurrent caller must be rejected");
        drop(first);
        assert!(!flag.load(Ordering::Acquire));
        let second = super::try_enter_single_flight(&flag).expect("subsequent caller acquires guard after drop");
        drop(second);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn an_engine_the_window_started_counts_as_stopped_once_it_exits() {
        use std::time::{Duration, Instant};
        let child = std::process::Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let pid = child.id() as libc::pid_t;
        // As spawn_daemon does: the handle is dropped, nothing waits.
        drop(child);
        let began = Instant::now();
        let stopped = super::stop_process(pid, [(libc::SIGTERM, Duration::from_secs(5)), (libc::SIGKILL, Duration::from_secs(1))]);
        let took = began.elapsed();
        assert!(stopped.is_ok(), "{stopped:?}");
        assert!(took < Duration::from_secs(2), "stopping took {took:?}");
        // SAFETY: signal 0 only asks whether the process is there.
        assert_ne!(unsafe { libc::kill(pid, 0) }, 0, "the exited engine was left a zombie");
    }
}
