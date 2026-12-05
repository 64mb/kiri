//! synchronizes the locally installed engine with its WSL copy

#[cfg(windows)]
use std::io::{self, Read};
#[cfg(windows)]
use std::path::PathBuf;
#[cfg(windows)]
use std::process::{Command, Stdio};
#[cfg(windows)]
use std::time::{Duration, Instant};

#[cfg(windows)]
use serde_json::json;

#[cfg(windows)]
use crate::engine::{emit, notice, trf};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
const CURRENT: &str = env!("CARGO_PKG_VERSION");

/// accepts a numeric version with an optional [v] prefix and prerelease suffix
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

/// compares version components numerically, treating missing components as zero
/// and sorting CI test builds such as [0.1.8-dev.42] above their release
/// rejects the comparison if either version is invalid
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

#[cfg(windows)]
fn private_kiri_dir() -> io::Result<PathBuf> {
    let local = std::env::var_os("LOCALAPPDATA")
        .filter(|d| !d.is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "LOCALAPPDATA is not set"))?;
    let p = PathBuf::from(local);
    if !p.is_absolute() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "LOCALAPPDATA must be an absolute path"));
    }
    // reject a temporary directory as the engine installation root
    for env_name in ["TEMP", "TMP"] {
        if let Some(t) = std::env::var_os(env_name).filter(|v| !v.is_empty()) {
            let tp = PathBuf::from(t);
            if p == tp {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "refusing to read engine files from TEMP"));
            }
        }
    }
    Ok(p.join("Kiri"))
}

/// the directory containing the locally installed engine binaries
#[cfg(windows)]
fn dir() -> PathBuf {
    private_kiri_dir().unwrap_or_else(|_| PathBuf::from("."))
}

#[cfg(windows)]
fn first_line(bytes: &[u8], fallback: &str) -> String {
    String::from_utf8_lossy(bytes).lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or(fallback).to_owned()
}

/// copies the installed engine binaries into WSL and restarts the daemon and bridge
/// running containers stop and those with a restart policy start again
#[cfg(windows)]
pub fn restart_engine() -> io::Result<()> {
    let distro = crate::setup::saved_distro().ok_or_else(|| io::Error::other("Kiri's Linux is not set up"))?;
    let script = if distro == crate::setup::KIRI_DISTRO {
        format!("( {} ) >/dev/null || exit 1; pkill -f '/usr/local/bin/[k]iri bridge'; /usr/local/bin/kiri-start --restart", crate::wslsync::sync_script(&dir(), "", true))
    } else {
        let install = crate::setup::to_wsl(&distro, &dir().join("install.sh"))?;
        format!("sh {} && pkill -f '/usr/local/bin/[k]iri bridge'; true", crate::wslsync::sh_quote(&install))
    };
    let mut cmd = crate::win::tool("wsl.exe");
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, CREATE_NO_WINDOW);
    let out = output_within(cmd.args(crate::wslsync::wsl_sh(&distro, &script)), RESTART_LIMIT)?;
    if !out.status.success() {
        if let Some(ro) = crate::engine::probe_wsl_readonly(Some(&distro)) {
            return Err(io::Error::other(ro));
        }
        return Err(io::Error::other(first_line(&out.stderr, "the engine did not restart")));
    }
    let began = Instant::now();
    let mut last = None;
    while began.elapsed() < Duration::from_secs(60) {
        if let Some(v) = crate::client::request("GET", "/version", None).ok().filter(|r| r.ok()).and_then(|r| crate::client::kiri_version(&r.json()).map(str::to_owned)) {
            if v == CURRENT {
                return Ok(());
            }
            last = Some(v);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(io::Error::other(match last {
        Some(v) => format!("the engine came back on {v}, not {CURRENT}"),
        None => "the engine did not come back".to_owned(),
    }))
}

#[cfg(windows)]
pub fn sync_engine() -> io::Result<bool> {
    if !dir().join("kiri").is_file() || !dir().join("kiri-init").is_file() {
        return Ok(false);
    }
    let distro = crate::setup::saved_distro().ok_or_else(|| io::Error::other("Kiri's Linux is not set up"))?;
    let script = crate::wslsync::sync_script(&dir(), "", distro == crate::setup::KIRI_DISTRO);
    let mut cmd = crate::win::tool("wsl.exe");
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, CREATE_NO_WINDOW);
    let out = output_within(cmd.args(crate::wslsync::wsl_sh(&distro, &script)), WSL_LIMIT)?;
    if !out.status.success() {
        if let Some(ro) = crate::engine::probe_wsl_readonly(Some(&distro)) {
            return Err(io::Error::other(ro));
        }
        return Err(io::Error::other(first_line(&out.stderr, "could not copy the engine into WSL")));
    }
    Ok(String::from_utf8_lossy(&out.stdout).contains("copied"))
}

#[cfg(windows)]
pub(crate) const WSL_LIMIT: Duration = Duration::from_secs(60);
#[cfg(windows)]
const RESTART_LIMIT: Duration = Duration::from_secs(240);

#[cfg(windows)]
pub(crate) fn output_within(cmd: &mut Command, limit: Duration) -> io::Result<std::process::Output> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
    let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let drain = |name: &str, pipe: Option<Box<dyn Read + Send>>| {
        crate::win::spawn_thread(name, move || {
            let mut buf = Vec::new();
            if let Some(mut r) = pipe {
                let _ = r.read_to_end(&mut buf);
            }
            buf
        })
    };
    let out_reader = match drain("kiri-cmd-stdout", child.stdout.take().map(|s| Box::new(s) as Box<dyn Read + Send>)) {
        Ok(h) => h,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };
    let err_reader = match drain("kiri-cmd-stderr", child.stderr.take().map(|s| Box::new(s) as Box<dyn Read + Send>)) {
        Ok(h) => h,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_reader.join();
            return Err(e);
        }
    };
    let ms = u32::try_from(limit.as_millis()).unwrap_or(u32::MAX - 1);
    let waited = unsafe { windows_sys::Win32::System::Threading::WaitForSingleObject(child.as_raw_handle() as _, ms) };
    if waited == WAIT_TIMEOUT {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::new(io::ErrorKind::TimedOut, format!("WSL did not finish in {} s", limit.as_secs())));
    }
    if waited != WAIT_OBJECT_0 {
        let err = io::Error::last_os_error();
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }
    let status = child.wait()?;
    let stdout = out_reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    Ok(std::process::Output { status, stdout, stderr })
}

#[cfg(windows)]
fn engine_version() -> Option<String> {
    if crate::serve::is_stopped() {
        return None;
    }
    crate::client::get_background("/version").ok().and_then(|v| crate::client::kiri_version(&v).map(str::to_owned))
}

#[cfg(windows)]
static CATCH_UP: crate::wslsync::CatchUp = crate::wslsync::CatchUp::new();

#[cfg(windows)]
pub fn catch_up_engine() {
    if !dir().join("kiri").is_file() {
        return;
    }
    CATCH_UP.run(
        engine_version,
        |v| newer(CURRENT, v),
        |v| {
            crate::serve::log(&format!("engine: the bundled engine is newer than {v} (bundled version {CURRENT}); restarting it"));
            emit(json!({"type": "state", "state": "booting"}).to_string());
            restart_and_report();
        },
    );
}

#[cfg(windows)]
pub fn restart_engine_now() {
    crate::win::spawn_logged("kiri-engine-restart", restart_and_report);
}

#[cfg(windows)]
fn restart_and_report() {
    let began = Instant::now();
    match restart_engine() {
        Ok(()) => {
            emit(r#"{"type":"enginestale","version":null}"#.to_owned());
            emit(json!({"type": "enginerestarted", "version": CURRENT, "ms": began.elapsed().as_millis() as u64}).to_string());
        }
        Err(e) => {
            crate::serve::log(&format!("engine: did not restart ({e})"));
            emit(json!({"type": "enginerestarted", "error": e.to_string()}).to_string());
            emit(notice("error", &trf("Could not restart the engine: {error}", &[("error", &e)])));
            if let Some(v) = engine_version()
                && newer(CURRENT, &v)
            {
                emit(json!({"type": "enginestale", "version": v}).to_string());
            }
        }
    }
    crate::engine::send(crate::engine::Cmd::Refresh);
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
        // a test build from [scripts/ci/test-version.sh] sorts above its release
        assert!(newer("0.1.8-dev.42", "0.1.8"));
        assert!(!newer("0.1.8", "0.1.8-dev.42"));
        assert!(newer("0.1.8-dev.43", "0.1.8-dev.42"));
        for bad in ["", "vv1.0.0", "1.+2.0", "1.2.", "1.2.0-", "1.2.0-rc..1", "99.0.0/../../evil", r"99.0.0\evil", "99.0.0:ads"] {
            assert!(!newer(bad, "0.2.0"), "accepted invalid candidate {bad:?}");
            assert!(!newer("99.0.0", bad), "accepted invalid current {bad:?}");
        }
    }

}
