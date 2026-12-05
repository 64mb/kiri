//! Local `kiri-forge` executable discovery and persistent worker lifecycle.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[cfg(test)]
use ring::rand::SecureRandom as _;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::forge_rpc::{self, PROTOCOL_VERSION};



/// Metadata returned by `<kiri-forge> version --json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeBinary {
    pub path: PathBuf,
    pub version: String,
    pub protocol: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ProbeKey {
    path: PathBuf,
    mtime_sec: i64,
    mtime_nsec: i64,
    size: u64,
}

static PROBE_CACHE: Mutex<Option<HashMap<ProbeKey, Option<ForgeBinary>>>> = Mutex::new(None);

struct ManagedWorker {
    socket: PathBuf,
    version: String,
    child: Child,
}

static WORKER: Mutex<Option<ManagedWorker>> = Mutex::new(None);

#[derive(Debug)]
pub enum ConnectError {
    NotInstalled,
    Io(io::Error),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectError::NotInstalled => write!(f, "kiri-forge is not installed"),
            ConnectError::Io(e) => e.fmt(f),
        }
    }
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

#[cfg(test)]
fn random_hex(bytes: usize) -> io::Result<String> {
    let mut buf = vec![0u8; bytes];
    ring::rand::SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| io::Error::other("no random source"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// Local managed directory searched for `bin/kiri-forge`.
pub fn forge_install_dir() -> io::Result<PathBuf> {
    if let Some(override_dir) = env_nonempty("KIRI_FORGE_DIR") {
        return Ok(PathBuf::from(override_dir));
    }
    #[cfg(target_os = "linux")]
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return Ok(PathBuf::from("/var/lib/kiri/forge"));
    }
    Ok(crate::daemon::state_dir()?.join("forge"))
}

/// Whether `path` resolves to the `kiri` multicall binary itself rather than
/// a standalone `kiri-forge` executable.
fn is_kiri_multicall(path: &Path) -> bool {
    let canon = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if let Ok(exe) = std::env::current_exe() {
        let exe_canon = exe.canonicalize().unwrap_or(exe);
        if canon == exe_canon {
            return true;
        }
        if let (Ok(cm), Ok(em)) = (fs::metadata(&canon), fs::metadata(&exe_canon))
            && cm.dev() == em.dev()
            && cm.ino() == em.ino()
        {
            return true;
        }
    }
    canon
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "kiri" || n == "kiri.exe" || n == crate::flavor::CONTEXT.1)
}

/// Verifies ownership and permissions before executing a standalone user/brew
/// `kiri-forge` binary (important when the daemon runs as root on Linux).
fn trusted_standalone_binary(path: &Path, allow_root: bool) -> bool {
    // SAFETY: `geteuid` has no preconditions.
    let euid = unsafe { libc::geteuid() };
    let Ok(lmeta) = fs::symlink_metadata(path) else {
        return false;
    };
    if lmeta.file_type().is_symlink()
        && lmeta.uid() != euid
        && !(allow_root && lmeta.uid() == 0)
    {
        return false;
    }
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file()
        && (meta.mode() & 0o111) != 0
        && (meta.mode() & 0o022) == 0
        && (meta.uid() == euid || (allow_root && meta.uid() == 0))
}

fn bundled_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let push_unique = |out: &mut Vec<PathBuf>, p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    if let Ok(exe) = std::env::current_exe() {
        let real_exe = exe.canonicalize().unwrap_or_else(|_| exe.clone());
        #[cfg(target_os = "macos")]
        if let Some(contents) = real_exe.parent().and_then(Path::parent)
            && contents.join("Info.plist").is_file()
        {
            push_unique(&mut out, contents.join("Resources/bin/kiri-forge"));
        }
        if let Some(dir) = real_exe.parent() {
            push_unique(&mut out, dir.join("kiri-forge"));
        }
        if let Some(dir) = exe.parent() {
            push_unique(&mut out, dir.join("kiri-forge"));
        }
    }
    if let Ok(state) = crate::daemon::state_dir() {
        push_unique(&mut out, state.join("bin/kiri-forge"));
    }
    #[cfg(target_os = "linux")]
    for sys in [
        "/var/lib/kiri/forge/bin/kiri-forge",
        "/usr/libexec/kiri/kiri-forge",
        "/usr/lib/kiri/kiri-forge",
        "/run/current-system/sw/bin/kiri-forge",
        "/usr/local/bin/kiri-forge",
        "/usr/bin/kiri-forge",
    ] {
        let p = PathBuf::from(sys);
        if trusted_standalone_binary(&p, true) {
            push_unique(&mut out, p);
        }
    }
    #[cfg(target_os = "macos")]
    for mac in ["/opt/homebrew/bin/kiri-forge", "/usr/local/bin/kiri-forge"] {
        let p = PathBuf::from(mac);
        if trusted_standalone_binary(&p, true) {
            push_unique(&mut out, p);
        }
    }
    if let Some(home) = env_nonempty("HOME") {
        let local = PathBuf::from(home).join(".local/bin/kiri-forge");
        if trusted_standalone_binary(&local, false) {
            push_unique(&mut out, local);
        }
    }
    out
}

fn probe_binary(path: &Path) -> Option<ForgeBinary> {
    if is_kiri_multicall(path) {
        return None;
    }
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || (meta.permissions().mode() & 0o111) == 0 {
        return None;
    }
    let key = ProbeKey {
        path: path.to_path_buf(),
        mtime_sec: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
        size: meta.len(),
    };
    {
        let cache = PROBE_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(map) = cache.as_ref()
            && let Some(cached) = map.get(&key)
        {
            return cached.clone();
        }
    }
    let probed = probe_binary_uncached(path);
    let mut cache = PROBE_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    cache.get_or_insert_with(HashMap::new).insert(key, probed.clone());
    probed
}

fn probe_binary_uncached(path: &Path) -> Option<ForgeBinary> {
    if is_kiri_multicall(path) {
        return None;
    }
    let mut cmd = Command::new(path);
    cmd.args(["version", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    crate::fdclean::close_extra_fds(&mut cmd);
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let v: Value = serde_json::from_slice(&out.stdout).ok()?;
    if v["name"].as_str() != Some("kiri-forge") {
        return None;
    }
    let protocol = v["protocol"].as_u64()? as u32;
    if protocol != PROTOCOL_VERSION {
        return None;
    }
    let version = v["version"].as_str()?.trim().trim_start_matches('v').to_owned();
    if version.is_empty() {
        return None;
    }
    Some(ForgeBinary {
        path: path.to_path_buf(),
        version,
        protocol,
    })
}



fn pick_highest(candidates: impl IntoIterator<Item = ForgeBinary>) -> Option<ForgeBinary> {
    let mut best: Option<ForgeBinary> = None;
    for cand in candidates {
        let replace = match &best {
            None => true,
            Some(cur) => crate::update::newer(&cand.version, &cur.version),
        };
        if replace {
            best = Some(cand);
        }
    }
    best
}

/// Resolves `(active_binary, bundled_version)`.
pub fn resolve_binaries() -> (Option<ForgeBinary>, Option<String>) {
    if let Some(explicit) = env_nonempty("KIRI_FORGE_BIN") {
        let b = probe_binary(Path::new(&explicit));
        let bv = b.as_ref().map(|x| x.version.clone());
        return (b, bv);
    }
    let bundled: Vec<ForgeBinary> = bundled_candidates()
        .into_iter()
        .filter_map(|p| probe_binary(&p))
        .collect();
    let bundled_version = pick_highest(bundled.iter().cloned()).map(|b| b.version);

    let mut all = Vec::new();
    if let Ok(install_dir) = forge_install_dir()
        && let Some(updated) = probe_binary(&install_dir.join("bin/kiri-forge"))
    {
        all.push(updated);
    }
    // Put updated binary first so equal versions prefer the managed install dir,
    // while a strictly newer bundled binary still wins via `crate::update::newer`.
    all.extend(bundled);
    (pick_highest(all), bundled_version)
}

/// Highest-version valid `kiri-forge` binary available on this host.
pub fn best_binary() -> Option<ForgeBinary> {
    resolve_binaries().0
}

#[allow(dead_code)]
pub fn best_binary_path() -> Option<PathBuf> {
    best_binary().map(|b| b.path)
}

/// Computes the worker Unix domain socket path for `state_dir`, falling back to
/// a short `0700` directory in `/private/tmp` or `/tmp` when `state_dir` would
/// overflow `sun_path`.
pub fn socket_path(state_dir: &Path) -> io::Result<PathBuf> {
    let direct = state_dir.join("build/forge.sock");
    if direct.as_os_str().len() <= 96 {
        return Ok(direct);
    }
    let canon = state_dir.canonicalize().unwrap_or_else(|_| state_dir.to_path_buf());
    let digest = Sha256::digest(canon.as_os_str().as_encoded_bytes());
    let short_hash: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let base = if cfg!(target_os = "macos") { Path::new("/private/tmp") } else { Path::new("/tmp") };
    let dir = base.join(format!("kiri-fk-{uid}-{short_hash}"));
    ensure_private_owner_dir(&dir)?;
    Ok(dir.join("forge.sock"))
}

fn ensure_private_owner_dir(dir: &Path) -> io::Result<()> {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(dir)?;
            if !meta.is_dir() || meta.uid() != uid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} is not a private directory owned by uid {uid}", dir.display()),
                ));
            }
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        }
        Err(e) => Err(e),
    }
}

fn ping_stream(sock: &UnixStream, timeout: Option<Duration>) -> io::Result<Value> {
    if let Some(t) = timeout {
        let _ = sock.set_read_timeout(Some(t));
        let _ = sock.set_write_timeout(Some(t));
    }
    forge_rpc::send_frame(sock, &json!({"op": "ping"}), &[])?;
    let (reply, _) = forge_rpc::recv_frame(sock)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "worker closed ping connection"))?;
    if timeout.is_some() {
        let _ = sock.set_read_timeout(None);
        let _ = sock.set_write_timeout(None);
    }
    if reply["ok"].as_bool() != Some(true) {
        return Err(io::Error::other("worker ping returned non-ok"));
    }
    Ok(reply)
}

/// Non-spawning check of whether the persistent `kiri-forge` worker is alive.
pub fn worker_running(state_dir: &Path) -> bool {
    let Ok(sock_path) = socket_path(state_dir) else { return false };
    if fs::symlink_metadata(&sock_path).is_err() {
        return false;
    }
    let Ok(sock) = UnixStream::connect(&sock_path) else { return false };
    ping_stream(&sock, Some(Duration::from_millis(500))).is_ok()
}

/// Connects to the persistent `kiri-forge worker` for `state_dir`, spawning it
/// on demand or hot-swapping an older worker if the active binary changed.
pub fn connect_worker(state_dir: &Path) -> Result<UnixStream, ConnectError> {
    let bin = best_binary().ok_or(ConnectError::NotInstalled)?;
    connect_worker_with(&bin, state_dir).map_err(ConnectError::Io)
}

fn connect_worker_with(bin: &ForgeBinary, state_dir: &Path) -> io::Result<UnixStream> {
    let sock_path = socket_path(state_dir)?;
    let build_state = state_dir.join("build");

    // Fast path without holding the spawn lock when the current worker already matches.
    if let Ok(sock) = UnixStream::connect(&sock_path)
        && let Ok(pong) = ping_stream(&sock, Some(Duration::from_secs(2)))
        && pong["protocol"].as_u64() == Some(u64::from(PROTOCOL_VERSION))
        && pong["version"].as_str() == Some(bin.version.as_str())
    {
        return Ok(sock);
    }

    let mut guard = WORKER.lock().unwrap_or_else(|e| e.into_inner());

    // Re-check under `WORKER` lock; if an older version answers, request graceful shutdown.
    if let Ok(sock) = UnixStream::connect(&sock_path)
        && let Ok(pong) = ping_stream(&sock, Some(Duration::from_secs(2)))
    {
        if pong["protocol"].as_u64() == Some(u64::from(PROTOCOL_VERSION))
            && pong["version"].as_str() == Some(bin.version.as_str())
        {
            return Ok(sock);
        }
        crate::diag::info!(
            "hot-swapping kiri-forge worker",
            from = pong["version"].as_str().unwrap_or("?"),
            to = bin.version
        );
        let _ = forge_rpc::send_frame(&sock, &json!({"op": "shutdown"}), &[]);
        drop(sock);
        wait_socket_gone_or_replaced(&sock_path, Duration::from_millis(500));
    }

    if let Some(mut old) = guard.take() {
        reap_child_bounded(&mut old.child, Duration::from_millis(200));
    }

    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::create_dir_all(&build_state)?;

    let mut cmd = Command::new(&bin.path);
    cmd.arg("worker")
        .arg("--socket")
        .arg(&sock_path)
        .arg("--state")
        .arg(&build_state)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    crate::fdclean::close_extra_fds(&mut cmd);
    let mut child = cmd
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("spawn {}: {e}", bin.path.display())))?;

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(sock) = UnixStream::connect(&sock_path)
            && let Ok(pong) = ping_stream(&sock, Some(Duration::from_secs(2)))
            && pong["protocol"].as_u64() == Some(u64::from(PROTOCOL_VERSION))
            && pong["version"].as_str() == Some(bin.version.as_str())
        {
            *guard = Some(ManagedWorker {
                socket: sock_path,
                version: bin.version.clone(),
                child,
            });
            return Ok(sock);
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(io::Error::other(format!(
                "kiri-forge worker ({}) exited before becoming ready: {status}",
                bin.path.display()
            )));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("timed out waiting for kiri-forge worker on {}", sock_path.display()),
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_socket_gone_or_replaced(sock_path: &Path, limit: Duration) {
    let start = Instant::now();
    while start.elapsed() < limit {
        if UnixStream::connect(sock_path).is_err() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn reap_child_bounded(child: &mut Child, wait_limit: Duration) {
    let start = Instant::now();
    while start.elapsed() < wait_limit {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Gracefully shuts down any `kiri-forge worker` started in `state_dir`.
pub fn shutdown_worker_in(state_dir: &Path) {
    if let Ok(sock_path) = socket_path(state_dir)
        && let Ok(sock) = UnixStream::connect(&sock_path)
    {
        let _ = sock.set_write_timeout(Some(Duration::from_secs(1)));
        let _ = sock.set_read_timeout(Some(Duration::from_secs(1)));
        let _ = forge_rpc::send_frame(&sock, &json!({"op": "shutdown"}), &[]);
        let _ = forge_rpc::recv_frame(&sock);
    }
    let mut guard = WORKER.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(mut w) = guard.take() {
        reap_child_bounded(&mut w.child, Duration::from_secs(2));
        let _ = w.socket;
        let _ = w.version;
    }
}

/// Gracefully shuts down the daemon's managed `kiri-forge worker` if one was started.
pub fn shutdown_worker() {
    let sock_from_slot = WORKER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|w| w.socket.clone());
    if let Some(sock_path) = sock_from_slot {
        if let Ok(sock) = UnixStream::connect(&sock_path) {
            let _ = sock.set_write_timeout(Some(Duration::from_secs(1)));
            let _ = sock.set_read_timeout(Some(Duration::from_secs(1)));
            let _ = forge_rpc::send_frame(&sock, &json!({"op": "shutdown"}), &[]);
            let _ = forge_rpc::recv_frame(&sock);
        }
        let mut guard = WORKER.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut w) = guard.take() {
            reap_child_bounded(&mut w.child, Duration::from_secs(2));
        }
    } else if let Ok(state) = crate::daemon::state_dir()
        && worker_running(&state)
    {
        shutdown_worker_in(&state);
    }
}

/// Queries step-cache records and retired layer digests from the worker.
/// Avoids spawning a worker if none is running and `<state_dir>/build/steps` does not exist.
pub fn cache_records(state_dir: &Path) -> io::Result<(Vec<Value>, Vec<String>)> {
    if !state_dir.join("build/steps").exists() && !worker_running(state_dir) {
        return Ok((Vec::new(), Vec::new()));
    }
    let sock = match connect_worker(state_dir) {
        Ok(s) => s,
        Err(ConnectError::NotInstalled) => return Ok((Vec::new(), Vec::new())),
        Err(ConnectError::Io(e)) => return Err(e),
    };
    forge_rpc::send_frame(&sock, &json!({"op": "cache_records"}), &[])?;
    let (reply, _) = forge_rpc::recv_frame(&sock)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "worker closed cache_records"))?;
    if reply["ok"].as_bool() != Some(true) {
        return Err(io::Error::other(
            reply["err"]["message"].as_str().unwrap_or("cache_records failed"),
        ));
    }
    let entries = reply["entries"].as_array().cloned().unwrap_or_default();
    let retired = reply["retired"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    Ok((entries, retired))
}

/// Prunes step-cache keys and/or forgets retired layer digests via the worker.
pub fn cache_prune(
    state_dir: &Path,
    remove_keys: &[String],
    forget_retired: &[String],
) -> io::Result<Vec<String>> {
    if remove_keys.is_empty() && forget_retired.is_empty() {
        return Ok(Vec::new());
    }
    let sock = match connect_worker(state_dir) {
        Ok(s) => s,
        Err(ConnectError::NotInstalled) => return Ok(Vec::new()),
        Err(ConnectError::Io(e)) => return Err(e),
    };
    forge_rpc::send_frame(
        &sock,
        &json!({
            "op": "cache_prune",
            "remove_keys": remove_keys,
            "forget_retired": forget_retired,
        }),
        &[],
    )?;
    let (reply, _) = forge_rpc::recv_frame(&sock)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "worker closed cache_prune"))?;
    if reply["ok"].as_bool() != Some(true) {
        return Err(io::Error::other(
            reply["err"]["message"].as_str().unwrap_or("cache_prune failed"),
        ));
    }
    Ok(reply["removed"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect())
}

/// JSON `"forge"` status object embedded in `GET /kiri/builder`.
pub fn status_json(state_dir: Option<&Path>) -> Value {
    let (active, bundled_version) = resolve_binaries();
    let running = state_dir.is_some_and(worker_running);
    json!({
        "installed": active.is_some(),
        "version": active.as_ref().map(|b| b.version.clone()),
        "bundled_version": bundled_version,
        "path": active.as_ref().map(|b| b.path.display().to_string()),
        "worker_running": running,
    })
}

#[cfg(test)]
pub(crate) static TEST_ENV_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn write_mock_forge(dir: &Path, name: &str, version: &str) -> PathBuf {
        let p = dir.join(name);
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"version\" ] && [ \"$2\" = \"--json\" ]; then\n  printf '{{\"name\":\"kiri-forge\",\"version\":\"{version}\",\"protocol\":1}}\\n'\n  exit 0\nfi\nexit 1\n"
        );
        fs::write(&p, script).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn live_worker_ping_cache_and_hot_swap() {
        let _g = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev_bin = std::env::var_os("KIRI_FORGE_BIN");
        let default_bin = Path::new("/private/tmp/kiri-target-forge-bin/release/kiri-forge");
        let forge_bin = env_nonempty("KIRI_FORGE_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|| default_bin.to_path_buf());
        if !forge_bin.is_file() {
            eprintln!("skipped: no prebuilt kiri-forge at {}", forge_bin.display());
            return;
        }
        let probed = probe_binary_uncached(&forge_bin).expect("valid kiri-forge binary");
        // Exercise the >96 byte socket_path fallback as well!
        let deep_state = std::env::temp_dir()
            .join(format!("kiri-forge-live-worker-{}-{}", "very-long-segment-".repeat(5), random_hex(4).unwrap()));
        fs::create_dir_all(&deep_state).unwrap();
        let sock_path = socket_path(&deep_state).unwrap();
        assert!(sock_path.as_os_str().len() <= 96, "short fallback socket: {}", sock_path.display());

        let sock = connect_worker_with(&probed, &deep_state).unwrap();
        let pong = ping_stream(&sock, Some(Duration::from_secs(2))).unwrap();
        assert_eq!(pong["version"].as_str(), Some(probed.version.as_str()));
        assert_eq!(pong["protocol"].as_u64(), Some(1));
        drop(sock);
        assert!(worker_running(&deep_state));

        unsafe {
            std::env::set_var("KIRI_FORGE_BIN", &forge_bin);
        }
        let (entries, retired) = cache_records(&deep_state).unwrap();
        assert!(entries.is_empty() && retired.is_empty());

        shutdown_worker_in(&deep_state);
        assert!(!worker_running(&deep_state));
        unsafe {
            match prev_bin {
                Some(v) => std::env::set_var("KIRI_FORGE_BIN", v),
                None => std::env::remove_var("KIRI_FORGE_BIN"),
            }
        }
        if let Some(parent) = sock_path.parent()
            && parent != deep_state.join("build")
        {
            let _ = fs::remove_dir_all(parent);
        }
        let _ = fs::remove_dir_all(&deep_state);
    }

    #[test]
    fn standalone_binary_trust_and_multicall_skip_guards() {
        let tmp = std::env::temp_dir().join(format!("kiri-forge-trust-{}", random_hex(6).unwrap()));
        fs::create_dir_all(&tmp).unwrap();

        let good = write_mock_forge(&tmp, "kiri-forge", "0.2.0");
        assert!(trusted_standalone_binary(&good, false));

        // Group/world-writable binary must never be executed.
        fs::set_permissions(&good, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(!trusted_standalone_binary(&good, false));
        fs::set_permissions(&good, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!trusted_standalone_binary(&good, true));
        fs::set_permissions(&good, fs::Permissions::from_mode(0o755)).unwrap();

        // Symlink to `kiri` multicall binary must not be probed as standalone kiri-forge.
        let fake_kiri = tmp.join("kiri");
        fs::write(&fake_kiri, b"#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(&fake_kiri, fs::Permissions::from_mode(0o755)).unwrap();
        let link = tmp.join("kiri-forge-link");
        std::os::unix::fs::symlink(&fake_kiri, &link).unwrap();
        assert!(is_kiri_multicall(&link));
        assert!(probe_binary(&link).is_none());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn worker_does_not_inherit_listening_sockets() {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::fs::PermissionsExt;

        // Run in an isolated subprocess so stripping FD_CLOEXEC from `raw_listener`
        // cannot race with unrelated tests spawning subprocesses on parallel threads.
        const CHILD: &str = "KIRI_TEST_FORGE_FD_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "forge_mgr::tests::worker_does_not_inherit_listening_sockets",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }

        let _g = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("kiri-forge-fd-{}", random_hex(6).unwrap()));
        fs::create_dir_all(&tmp).unwrap();

        let mock_bin = tmp.join("mock-kiri-forge");
        let worker_py = r#"#!/usr/bin/env python3
import json, os, socket, struct, sys
args = sys.argv[1:]
if args == ["version", "--json"]:
    print(json.dumps({"name": "kiri-forge", "version": "0.9.9", "protocol": 1}))
    sys.exit(0)
sock_path = args[args.index("--socket") + 1]
try:
    os.unlink(sock_path)
except FileNotFoundError:
    pass
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(8)
running = True
while running:
    conn, _ = srv.accept()
    with conn:
        while True:
            hdr = conn.recv(4)
            if len(hdr) < 4:
                break
            (n,) = struct.unpack("<I", hdr)
            buf = b""
            while len(buf) < n:
                chunk = conn.recv(n - len(buf))
                if not chunk:
                    break
                buf += chunk
            msg = json.loads(buf.decode())
            op = msg.get("op")
            if op == "ping":
                rep = json.dumps({"ok": True, "protocol": 1, "version": "0.9.9"}).encode()
                conn.sendall(struct.pack("<I", len(rep)) + rep)
            elif op == "shutdown":
                rep = json.dumps({"ok": True}).encode()
                conn.sendall(struct.pack("<I", len(rep)) + rep)
                running = False
                break
"#;
        fs::write(&mock_bin, worker_py).unwrap();
        fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).unwrap();

        // Create a raw TCP listener deliberately stripped of FD_CLOEXEC.
        let (raw_listener, port) = unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            assert!(fd >= 0);
            let owned = OwnedFd::from_raw_fd(fd);
            let one: libc::c_int = 1;
            libc::setsockopt(
                owned.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let mut sin: libc::sockaddr_in = std::mem::zeroed();
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
            #[cfg(target_os = "macos")]
            {
                sin.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
            }
            assert_eq!(
                libc::bind(
                    owned.as_raw_fd(),
                    (&sin as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                ),
                0
            );
            assert_eq!(libc::listen(owned.as_raw_fd(), 8), 0);
            assert_eq!(libc::fcntl(owned.as_raw_fd(), libc::F_SETFD, 0), 0);
            let mut bound: libc::sockaddr_in = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            assert_eq!(
                libc::getsockname(owned.as_raw_fd(), (&mut bound as *mut libc::sockaddr_in).cast(), &mut len),
                0
            );
            (owned, u16::from_be(bound.sin_port))
        };

        let bin = probe_binary_uncached(&mock_bin).expect("probe mock kiri-forge");
        let state_dir = tmp.join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let rpc_sock = connect_worker_with(&bin, &state_dir).expect("spawn mock kiri-forge worker");
        drop(rpc_sock);

        // Drop the parent's listener while the spawned kiri-forge worker stays alive (#1089).
        drop(raw_listener);
        assert!(worker_running(&state_dir), "kiri-forge worker must still be running");

        let rebound = TcpListener::bind(("127.0.0.1", port))
            .expect("published port must rebind cleanly while kiri-forge worker stays alive");
        drop(rebound);

        shutdown_worker_in(&state_dir);
        let _ = fs::remove_dir_all(&tmp);
    }
}
