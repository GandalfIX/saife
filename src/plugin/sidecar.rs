//! One plugin sidecar's lifecycle: spawn, health gate, teardown.
//!
//! The sidecar is the supervisor's child and runs **outside** the container. It
//! gets a free loopback port, a fresh 32-hex facade token, the mount name and the
//! manifest's non-secret `config` entries in its environment — and nothing
//! beyond a minimal startup allowlist: the supervisor's environment is cleared
//! first (`env_clear`), then only `PATH`, `SYSTEMROOT`, `PROGRAMDATA`, `TEMP`,
//! `TMP`, `LOCALAPPDATA`, `USERPROFILE` (the Windows essentials a child's
//! startup needs — `PROGRAMDATA` among them because Windows OpenSSH exits 255
//! with no output at all when that variable is undefined) and the `SIDECAR_*`
//! values are re-added — no secret value exists in the POC. Its stdout/stderr go to
//! `%LOCALAPPDATA%\saife\sidecar-logs\<sid>-<mount>.log` instead of the
//! session's console, so a chatty sidecar cannot corrupt the workload's output.
//!
//! No shell is involved: `command` is spawned directly, `command[0]` is resolved
//! through `PATH` and `PATHEXT`, and a `.cmd`/`.bat` entry point is **refused**
//! rather than handed to `cmd /c`. That is the POC's honest limit — a batch file
//! is a shell script, and running one would put a parser between the manifest and
//! the process.
//!
//! A sidecar is a process **tree**, not one process: `command[0]` is commonly a
//! launcher — a uv/venv `Scripts\python.exe` trampoline starts the interpreter as
//! its own child — so the `Child` handle names the shim, and terminating it can
//! leave the interpreter (the process that actually holds the socket and the
//! facade token) running. Two mechanisms own the tree instead:
//!
//! * a Job Object created before the spawn and given the child plus every process
//!   the launcher had already started, so `KILL_ON_JOB_CLOSE` also covers a
//!   supervisor killed without running `Drop`; and
//! * `Drop` walks the parent chain itself and terminates each descendant before
//!   reaping the child, which is the completion guarantee the "no orphan" claim
//!   rests on.
//!
//! `Drop` therefore makes a sidecar unable to outlive the supervisor that routes
//! to it — including on every early return between spawn and the workload's exit.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};

use super::proc::{ProcOps, Win32ProcOps, join_tree, tear_down};
use super::{FacadeTarget, HealthSpec, PluginManifest};
use crate::sandbox::Job;

/// Bytes behind a facade token: 128 bits, hex-encoded to 32 characters.
const FACADE_TOKEN_BYTES: usize = 16;

/// A spawned plugin sidecar.
pub struct Sidecar {
    mount: String,
    port: u16,
    token: String,
    /// `Some` until `Drop`: the tree is terminated and the child reaped exactly
    /// once.
    child: Option<Child>,
    /// The tree's owner, `None` when the OS refused to make one. `Drop` still
    /// works without it (it walks the parent chain), but `KILL_ON_JOB_CLOSE`
    /// would no longer cover a supervisor that dies without running `Drop`.
    job: Option<Job>,
    log_path: PathBuf,
    /// The manifest's declared `(method, path)` pairs, carried into the facade
    /// target so the proxy can refuse anything the operator did not review.
    operations: Vec<crate::plugin::Operation>,
    /// The process-table effects: `Win32ProcOps` in production, a recorder in a
    /// test. The seam is what keeps a walked pid list away from the real
    /// `TerminateProcess`.
    ops: Box<dyn ProcOps>,
}

impl Sidecar {
    /// Spawn `manifest`'s sidecar from `plugin_dir` and wait for its health probe.
    ///
    /// Every failure is a named refusal that the session path prints as-is and
    /// turns into exit code 5: `sidecar_port_unavailable`,
    /// `sidecar_log_unavailable`, `sidecar_command_not_found`,
    /// `sidecar_command_not_exe`, `sidecar_spawn_failed`, `sidecar_unhealthy{mount}`.
    pub fn start(
        plugin_dir: &Path,
        manifest: &PluginManifest,
        sid: &str,
        secrets: Vec<crate::secret::ResolvedSecret>,
    ) -> Result<Self> {
        // The only place a real process-table implementation is created.
        Self::spawn_with(
            plugin_dir,
            manifest,
            sid,
            secrets,
            Box::new(Win32ProcOps),
        )
    }

    /// `start` with the process-table effects supplied by the caller.
    ///
    /// A spawn-path test passes [`NoProcOps`]: it exercises spawn and the health
    /// gate, and the teardown sweep then sees no processes, so a mutated walk
    /// cannot reach the live process table. The sidecar's job and its direct child
    /// still end the tree. Production has exactly one caller, `start`.
    fn spawn_with(
        plugin_dir: &Path,
        manifest: &PluginManifest,
        sid: &str,
        secrets: Vec<crate::secret::ResolvedSecret>,
        ops: Box<dyn ProcOps>,
    ) -> Result<Self> {
        let port = free_loopback_port()?;
        let token = facade_token()?;
        let log_path = sidecar_log_path(sid, &manifest.mount)?;
        let stdout = open_log(&log_path)?;
        let stderr = stdout
            .try_clone()
            .with_context(|| format!("sidecar_log_unavailable: {}", log_path.display()))?;
        let program = resolve_program(&manifest.command[0])?;

        let mut cmd = Command::new(&program);
        // No shell: argv is passed through, `current_dir` is the plugin's own
        // directory, and every setting below is an explicit name/value pair.
        // H3: the supervisor's environment is NOT inherited wholesale — a
        // sidecar is supervisor-privileged code, but "privileged" is not
        // "trustworthy to see everything the supervisor happens to have set".
        // `env_clear` drops it first, then only a minimal startup allowlist is
        // re-added: the Windows essentials the child's runtime needs to
        // function (`PATH`, `SYSTEMROOT`, `PROGRAMDATA`, `TEMP`, `TMP`,
        // `LOCALAPPDATA`, `USERPROFILE`) plus the `SIDECAR_*` values the
        // manifest defines.
        cmd.args(&manifest.command[1..])
            .current_dir(plugin_dir)
            .env_clear();
        // `PROGRAMDATA` is on the list because Windows OpenSSH resolves its
        // system-wide config (`%PROGRAMDATA%\ssh\ssh_config`) and its
        // machine-wide known-hosts store through that variable, and with the
        // variable UNDEFINED `ssh.exe` exits 255 without writing a single byte
        // to stderr — so the ssh-gateway sidecar's failure reached the operator
        // as a bare "ssh exit 255:". The remaining names are the Windows
        // essentials a Python sidecar's startup needs.
        for key in [
            "PATH",
            "SYSTEMROOT",
            "PROGRAMDATA",
            "TEMP",
            "TMP",
            "LOCALAPPDATA",
            "USERPROFILE",
        ] {
            if let Some(value) = std::env::var_os(key) {
                cmd.env(key, value);
            }
        }
        cmd.env("SIDECAR_PORT", port.to_string())
            .env("SIDECAR_FACADE_TOKEN", &token)
            .env("SIDECAR_MOUNT", &manifest.mount)
            // The plugin's own name, which is also its CredMan namespace: a
            // sidecar that reads the store itself (rather than receiving
            // `SIDECAR_SECRET_*`) must key by the name the operator used with
            // `saife secret set`, and the mount is a different label.
            .env("SIDECAR_PLUGIN", &manifest.name)
            .stdin(Stdio::null());
        // The credential boundary: the value arrives here as a `SecretValue`, is
        // written into the child's environment block by `Command::env`, and is
        // never rendered anywhere else. The sidecar is outside the container, so
        // this is the only process that ever holds it.
        for secret in &secrets {
            cmd.env(secret.env_name(), secret.value.expose());
        }
        for (key, value) in &manifest.config {
            cmd.env(format!("SIDECAR_CFG_{}", env_key(key)), value);
        }
        // The sample reads this one by its unprefixed name; `upstream` also
        // arrives as `SIDECAR_CFG_UPSTREAM` above, which is harmless and keeps
        // "every config entry is an env var" true.
        if let Some(upstream) = manifest.config.get("upstream") {
            cmd.env("SIDECAR_UPSTREAM", upstream);
        }
        // With a secret in the environment the log is no longer a raw file
        // handle: a sidecar that crashes with its environment in the dump would
        // put the credential in `%LOCALAPPDATA%\saife\sidecar-logs`, which the
        // workload can read. A secret-free plugin keeps the direct handle, so the
        // shipped plugins' behaviour and their tests are unchanged.
        let redact_log = !secrets.is_empty();
        if redact_log {
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        } else {
            cmd.stdout(Stdio::from(stdout)).stderr(Stdio::from(stderr));
        }

        // Created BEFORE the spawn: the job outlives every early return below,
        // and its `KILL_ON_JOB_CLOSE` is what takes the sidecar down with a
        // supervisor that never reaches `Drop`.
        let job = match Job::create() {
            Ok(job) => Some(job),
            Err(e) => {
                // Not fatal: the parent-chain walk in `Drop` still ends the tree,
                // and refusing the session over a job handle would be a worse
                // trade than a sidecar whose crash-durability is weakened.
                eprintln!(
                    "[sidecar] no job object for {}: {e}; tree kill falls back to the pid walk",
                    manifest.mount
                );
                None
            }
        };
        let mut child = cmd.spawn().map_err(|e| {
            anyhow::anyhow!(
                "sidecar_spawn_failed{{{}}}: {}: {e} (log: {})",
                manifest.mount,
                program.display(),
                log_path.display()
            )
        })?;
        if redact_log {
            // Both pipes are drained for the child's whole life: a full pipe
            // buffer would block the sidecar's next write, so the reader thread is
            // not optional once the handles are pipes.
            let shared = std::sync::Arc::new(
                secrets
                    .into_iter()
                    .map(|s| (s.name, s.value))
                    .collect::<Vec<_>>(),
            );
            if let Some(pipe) = child.stdout.take() {
                spawn_log_redactor(pipe, open_log(&log_path)?, std::sync::Arc::clone(&shared));
            }
            if let Some(pipe) = child.stderr.take() {
                spawn_log_redactor(pipe, open_log(&log_path)?, shared);
            }
        }
        if let Some(job) = job.as_ref() {
            // The direct child first: from here on, anything IT starts is in the
            // job automatically. Then adopt what the launcher already started —
            // the interpreter a trampoline forked in the instant before this
            // assignment landed — which is the one case membership misses.
            let _ = job.assign(HANDLE(child.as_raw_handle()));
            join_tree(ops.as_ref(), job, child.id());
        }
        let mut sidecar = Self {
            mount: manifest.mount.clone(),
            port,
            token,
            child: Some(child),
            job,
            log_path,
            operations: manifest.operations.clone(),
            ops,
        };
        // A gate that fails drops `sidecar`, whose `Drop` ends the whole tree: a
        // sidecar never survives a refused session.
        if let Err(e) = wait_healthy(port, &manifest.health) {
            // A sidecar that EXITED during the gate has already said why, and the
            // log is the only place it can have said it: without this tail the
            // operator reads "no 2xx from GET /status", checks a log, and finds
            // `credential_missing` - a refusal the session could have printed.
            let why = match sidecar.child.as_mut().and_then(|child| child.try_wait().ok().flatten())
            {
                Some(status) => format!(
                    " (sidecar exited {status}; log tail: {})",
                    log_tail(&sidecar.log_path, 1200)
                ),
                None => String::new(),
            };
            bail!("sidecar_unhealthy{{{}}}: {e}{why}", manifest.mount);
        }
        Ok(sidecar)
    }

    /// This sidecar's registry entry: mount, loopback port, facade token.
    pub fn facade_target(&self) -> FacadeTarget {
        FacadeTarget {
            mount: self.mount.clone(),
            port: self.port,
            token: self.token.clone(),
            operations: self.operations.clone(),
        }
    }

    pub fn mount(&self) -> &str {
        &self.mount
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn log_path(&self) -> &Path {
        &self.log_path
    }

    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }
}

impl Drop for Sidecar {
    /// End the tree, then kill and reap the child.
    ///
    /// The order and its reasoning live in `proc::tear_down`. This impl is what
    /// makes a sidecar unable to outlive the supervisor that routes to it,
    /// including on every early return between spawn and the workload's exit.
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        tear_down(&mut child, self.job.take(), self.ops.as_ref());
    }
}

/// `config` key to its env suffix: uppercase, every non-alphanumeric byte `_`.
fn env_key(key: &str) -> String {
    key.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// A per-session facade token: 32 lowercase hex characters from CNG.
///
/// Deliberately NOT the session's `RunToken`: the workload holds that one, and
/// the whole point of this value is that the workload cannot present it.
fn facade_token() -> Result<String> {
    let mut buf = [0u8; FACADE_TOKEN_BYTES];
    // SAFETY: same call shape as `net::token::random_hex` — the system-preferred
    // RNG with no algorithm handle, filling a valid `&mut [u8]`. Thread-safe.
    unsafe {
        BCryptGenRandom(None, &mut buf, BCRYPT_USE_SYSTEM_PREFERRED_RNG)
            .ok()
            .context("facade_token_unavailable: BCryptGenRandom failed")?;
    }
    let mut out = String::with_capacity(FACADE_TOKEN_BYTES * 2);
    for b in buf {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

/// A free loopback port for one sidecar.
///
/// **Accepted TOCTOU, and why it is acceptable:** the listener is dropped before
/// the sidecar binds, so another process on this host could take the port in
/// between. The failure mode is a sidecar that cannot bind, which fails its
/// health gate and refuses the session *by name* (exit 5) — never a session that
/// silently routes nowhere. Closing the window would mean handing the child a
/// pre-bound socket over an inheritable handle, which `python sidecar.py` cannot
/// accept, so the POC takes the window and reports it here rather than pretending
/// the port is reserved.
fn free_loopback_port() -> Result<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .context("sidecar_port_unavailable: cannot bind a loopback port")?;
    let port = listener
        .local_addr()
        .context("sidecar_port_unavailable: bound socket has no address")?
        .port();
    drop(listener);
    Ok(port)
}

/// Resolve `command[0]` the way a shell would name it, without using a shell.
///
/// Bare names get `PATHEXT`'s executable extensions (`.exe` first, then the batch
/// ones), searched through `PATH`. A candidate that IS a batch file is refused:
/// running it needs `cmd /c`, which is a parser, and this POC has none.
fn resolve_program(program: &str) -> Result<PathBuf> {
    let name = program.trim();
    if name.is_empty() {
        bail!("sidecar_command_not_found: `command[0]` is empty");
    }
    let looks_like_path = name.contains('\\') || name.contains('/');
    let attempts: Vec<String> = if looks_like_path || Path::new(name).extension().is_some() {
        vec![name.to_string()]
    } else {
        vec![
            format!("{name}.exe"),
            format!("{name}.cmd"),
            format!("{name}.bat"),
            name.to_string(),
        ]
    };
    let dirs: Vec<PathBuf> = if looks_like_path {
        vec![PathBuf::new()]
    } else {
        std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).collect())
            .unwrap_or_default()
    };
    for dir in &dirs {
        for attempt in &attempts {
            let candidate = dir.join(attempt);
            if !candidate.is_file() {
                continue;
            }
            if is_batch(&candidate) {
                bail!(
                    "sidecar_command_not_exe: {} is a batch entry point; the POC spawns no \
                     shell — point `command[0]` at a real executable",
                    candidate.display()
                );
            }
            return Ok(candidate);
        }
    }
    bail!(
        "sidecar_command_not_found: `{program}` is not on PATH as an executable \
         (PATHEXT `.exe` is applied; `.cmd`/`.bat` are refused)"
    )
}

fn is_batch(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"))
}

/// The sidecar's log, under `%LOCALAPPDATA%\saife\sidecar-logs`.
///
/// Both halves of the file name are sanitised: `--sid` is operator input and a
/// mount is a validated label, but a log path is a filesystem write and neither
/// should be able to address a different directory.
fn sidecar_log_path(sid: &str, mount: &str) -> Result<PathBuf> {
    let local = std::env::var_os("LOCALAPPDATA")
        .context("sidecar_log_unavailable: LOCALAPPDATA is not set")?;
    let dir = PathBuf::from(local).join("saife").join("sidecar-logs");
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("sidecar_log_unavailable: create {}", dir.display()))?;
    let stem = format!("{}-{}", sanitize(sid), sanitize(mount));
    Ok(dir.join(format!("{stem}.log")))
}

fn sanitize(part: &str) -> String {
    part.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn open_log(path: &Path) -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("sidecar_log_unavailable: {}", path.display()))
}

/// The longest run without a newline that is buffered before it is written
/// anyway: a sidecar that streams a progress bar or a binary dump must not be
/// able to make the reader thread allocate without bound.
const MAX_LOG_LINE: usize = 64 * 1024;

/// Copy one child pipe to the log file, replacing every secret value with a
/// marker on the way.
///
/// The thread is detached and drains until the pipe closes, which is when the
/// child (and everything it started) is gone. It must drain, not discard: an
/// unread pipe fills and the sidecar blocks on its next write.
fn spawn_log_redactor<R: Read + Send + 'static>(
    pipe: R,
    file: std::fs::File,
    secrets: std::sync::Arc<Vec<(String, crate::secret::SecretValue)>>,
) {
    std::thread::spawn(move || {
        let mut reader = std::io::BufReader::new(pipe);
        let mut out = file;
        let mut buf = Vec::new();
        loop {
            buf.clear();
            // `take` caps one read at `MAX_LOG_LINE`, so a line that never ends
            // is written in 64 KiB pieces instead of growing this buffer.
            let read = (&mut reader)
                .take(MAX_LOG_LINE as u64)
                .read_until(b'\n', &mut buf);
            match read {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let line = redact_secret_bytes(&buf, &secrets);
                    if out.write_all(&line).is_err() || out.flush().is_err() {
                        break;
                    }
                }
            }
        }
    });
}

/// Replace every occurrence of every secret value with `<redacted:NAME>`.
///
/// Byte-wise on purpose: the log carries whatever the sidecar wrote, including
/// invalid UTF-8 (a Python traceback quoting a latin-1 byte). A `String`
/// conversion would either fail or drop replacement characters into a message the
/// operator needs to read verbatim.
fn redact_secret_bytes(buf: &[u8], secrets: &[(String, crate::secret::SecretValue)]) -> Vec<u8> {
    let mut line = buf.to_vec();
    for (name, value) in secrets {
        let needle = value.expose().as_bytes();
        if needle.is_empty() {
            continue;
        }
        let marker = format!("<redacted:{name}>").into_bytes();
        let mut out = Vec::with_capacity(line.len());
        let mut i = 0;
        while i < line.len() {
            if line[i..].starts_with(needle) {
                out.extend_from_slice(&marker);
                i += needle.len();
            } else {
                out.push(line[i]);
                i += 1;
            }
        }
        line = out;
    }
    line
}

/// The last `max` bytes of a sidecar log, flattened onto one line.
///
/// The session prints a refusal as one line, so newlines become ` | ` rather than
/// cutting the tail at the first one. Unreadable log means an empty tail: the
/// refusal already names the gate failure, and a second failure must not hide it.
fn log_tail(path: &Path, max: usize) -> String {
    let bytes = std::fs::read(path).unwrap_or_default();
    let start = bytes.len().saturating_sub(max);
    // CRLF first, or a Windows log turns every line break into two separators.
    let text = String::from_utf8_lossy(&bytes[start..]).replace("\r\n", "\n");
    text.trim()
        .replace(['\r', '\n'], " | ")
        .trim_matches(|c: char| c == '|' || c.is_whitespace())
        .to_string()
}

/// Poll the health probe until it answers 2xx or the budget runs out.
fn wait_healthy(port: u16, health: &HealthSpec) -> Result<()> {
    let deadline = Instant::now() + Duration::from_millis(health.timeout_ms);
    loop {
        // The LAST failure is the one worth reporting: a sidecar that was not
        // listening yet fails with a connect error, one that listens but is not
        // ready fails with its status line.
        let err = match probe_health(port, &health.path) {
            Ok(()) => return Ok(()),
            Err(e) => format!("{e:#}"),
        };
        if Instant::now() >= deadline {
            bail!(
                "no 2xx from GET {} within {} ms (last: {err})",
                health.path,
                health.timeout_ms
            );
        }
        std::thread::sleep(Duration::from_millis(health.interval_ms.max(1)));
    }
}

/// One `GET <path> HTTP/1.0` and its status line. Any `2xx` is healthy; the body
/// is never read, because the gate is about readiness, not content.
fn probe_health(port: u16, path: &str) -> Result<()> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut sock = TcpStream::connect_timeout(&addr, Duration::from_millis(500))
        .with_context(|| format!("connect 127.0.0.1:{port}"))?;
    sock.set_read_timeout(Some(Duration::from_secs(2)))?;
    sock.set_write_timeout(Some(Duration::from_secs(2)))?;
    sock.write_all(format!("GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n").as_bytes())
        .context("write health probe")?;
    let mut line = String::new();
    BufReader::new(sock)
        .read_line(&mut line)
        .context("read health status line")?;
    let status = line.split_whitespace().nth(1).unwrap_or("");
    if status.len() == 3 && status.starts_with('2') {
        return Ok(());
    }
    bail!("status line `{}`", line.trim_end())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugin::proc::NoProcOps;
    use std::sync::Arc;

    fn nanos() -> u128 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    }

    /// One blocking request/response round-trip; the responder closes, so
    /// `read_to_end` ends at the close. The timeout bounds a hung handler.
    fn exchange(port: u16, request: &str) -> String {
        use std::io::Read;
        let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect the session proxy");
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(request.as_bytes()).expect("write request");
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    }

    #[test]
    fn config_keys_become_upper_snake_env_names() {
        assert_eq!(env_key("upstream"), "UPSTREAM");
        assert_eq!(env_key("api-base"), "API_BASE");
        assert_eq!(env_key("a.b"), "A_B");
    }

    /// A gate failure with a DEAD child carries the log tail: the sidecar's own
    /// named refusal (`policy_unusable`, `credential_missing`) is the useful half,
    /// and "no 2xx from GET /status" is not.
    #[test]
    fn the_log_tail_is_one_capped_line_and_empty_when_unreadable() {
        let path = std::env::temp_dir().join(format!(
            "saife-log-tail-{}-{}.log", std::process::id(), line!()));
        std::fs::write(&path, "first\r\nsidecar: credential_missing: no value\n").unwrap();
        let tail = log_tail(&path, 1200);
        assert_eq!(tail, "first | sidecar: credential_missing: no value", "{tail}");
        let _ = std::fs::remove_file(&path);

        // Only the LAST `max` bytes: a long startup log must not drown the reason.
        std::fs::write(&path, format!("{}{}", "x".repeat(5000), "REASON")).unwrap();
        let tail = log_tail(&path, 8);
        assert!(tail.ends_with("REASON"), "the tail is the END, got {tail:?}");
        let _ = std::fs::remove_file(&path);

        // A log that vanished is an empty tail, never a second error.
        assert_eq!(log_tail(&path, 100), "");
    }

    #[test]
    fn log_file_names_cannot_address_another_directory() {
        assert_eq!(sanitize("../../x"), "______x");
        assert_eq!(sanitize("20261023-011500-00042"), "20261023-011500-00042");
    }

    #[test]
    fn a_bare_program_is_resolved_through_pathext() {
        let exe = resolve_program("cmd").expect("cmd.exe is on PATH on every Windows host");
        assert!(
            exe.to_string_lossy()
                .to_ascii_lowercase()
                .ends_with("cmd.exe"),
            "got {}",
            exe.display()
        );
    }

    #[test]
    fn a_batch_entry_point_is_refused_rather_than_run_through_a_shell() {
        let dir =
            std::env::temp_dir().join(format!("sandbox-sidecar-batch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bat = dir.join("run.cmd");
        std::fs::write(&bat, "@echo off\r\n").unwrap();
        let err = resolve_program(&bat.display().to_string())
            .expect_err("a .cmd entry point must be refused");
        assert!(
            err.to_string().contains("sidecar_command_not_exe"),
            "got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The sidecar's environment (H3, docs/design/2026-11-09-security-review-verdicts.md).
    ///
    /// `start` used to inherit the supervisor's whole environment while the module
    /// docstring promised "and nothing else". The fix calls `env_clear` first, then
    /// re-adds only a minimal startup allowlist (`PATH`, `SYSTEMROOT`,
    /// `PROGRAMDATA`, `TEMP`, `TMP`, `LOCALAPPDATA`, `USERPROFILE`) on top of
    /// the `SIDECAR_*` values the
    /// sidecar is meant to read. This test is its regression guard: a sentinel
    /// planted in the supervisor's environment must not reach the child, while
    /// `PATH` and `SIDECAR_FACADE_TOKEN` must.
    ///
    /// Run: `cargo test --bin saife \
    ///     plugin::sidecar::tests::the_sidecar_inherits_no_supervisor_environment -- --exact`
    #[test]
    fn the_sidecar_inherits_no_supervisor_environment() {
        // A fixture sidecar that dumps its own environment and answers /status.
        let dir = std::env::temp_dir().join(format!(
            "sandbox-plugin-h3-{}-{}",
            std::process::id(),
            nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("sidecar.py"),
            r#"import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer

with open(os.environ["SIDECAR_CFG_ENVDUMP"], "w", encoding="utf-8") as fh:
    json.dump(dict(os.environ), fh)

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_a):
        pass

HTTPServer(("127.0.0.1", int(os.environ["SIDECAR_PORT"])), H).serve_forever()
"#,
        )
        .unwrap();
        let dump = dir.join("env.json");
        let body = serde_json::json!({
            "schema_version": 1,
            "name": "h3env",
            "mount": "h3env",
            "command": ["python", "sidecar.py"],
            "health": {"path": "/status", "timeout_ms": 15000, "interval_ms": 100},
            "operations": [{"method": "GET", "path": "/"}],
            "config": {"envdump": dump.display().to_string()}
        })
        .to_string();
        std::fs::write(dir.join(crate::plugin::PLUGIN_ENTRY), body).unwrap();
        let manifest =
            crate::plugin::read_manifest(&dir.join(crate::plugin::PLUGIN_ENTRY), "h3env")
                .expect("the H3 fixture manifest");

        // SAFETY: process-wide state, set before the spawn and removed below;
        // the name is test-unique and the value would only matter to this test.
        // Edition 2024 makes these calls unsafe; the sentinel is exactly what
        // the verdict's red test plants in the supervisor's environment.
        let sentinel = format!("SAIFE_H3_SENTINEL_{}", nanos());
        unsafe { std::env::set_var(&sentinel, "must-not-reach-the-sidecar") };

        let sidecar = Sidecar::spawn_with(
            &dir,
            &manifest,
            &format!("h3-env-{}", nanos()),
            Vec::new(),
            Box::new(NoProcOps),
        )
        .expect("the fixture sidecar must answer its health probe");
        drop(sidecar); // end the tree before reading what it recorded

        let env: std::collections::HashMap<String, String> = serde_json::from_str(
            &std::fs::read_to_string(&dump).expect("the sidecar must dump its environment"),
        )
        .expect("the dump must be a JSON object of strings");

        assert!(
            !env.contains_key(&sentinel),
            "H3: the sidecar must not inherit the supervisor's environment, \
             but {sentinel} did"
        );
        assert!(
            !env.values().any(|v| v == "must-not-reach-the-sidecar"),
            "the sentinel value must not reach the sidecar under any name"
        );
        assert!(env.contains_key("PATH"), "the fix must still provide PATH");
        assert!(
            env.contains_key("SIDECAR_FACADE_TOKEN"),
            "the facade token must still be present"
        );
        // Windows OpenSSH (`ssh.exe`) refuses to start with the variable
        // undefined — it resolves its system-wide config and known-hosts store
        // through `%PROGRAMDATA%\ssh`, and when the variable is missing it
        // exits 255 without any stderr. The ssh-gateway sidecar is exactly the
        // child that bites, so `PROGRAMDATA` belongs on the same allowlist as
        // `USERPROFILE`. Passed through verbatim, never read from elsewhere.
        assert_eq!(
            env.get("PROGRAMDATA").map(String::as_str),
            std::env::var_os("PROGRAMDATA")
                .map(|v| v.to_string_lossy().into_owned())
                .as_deref(),
            "the sidecar must see the supervisor's PROGRAMDATA, or ssh dies silently"
        );

        // SAFETY: removes the sentinel set above; the environment is as found.
        unsafe { std::env::remove_var(&sentinel) };
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The shipped `http-gateway` plugin, end to end and hermetic: a real Python
    /// sidecar, a real route table, a real credential and a real HTTP origin on
    /// loopback.
    ///
    /// Proves the three claims that make the gateway worth having: the credential
    /// reaches the ORIGIN, the workload's own credential never reaches the sidecar,
    /// and the route table's path policy is enforced before a socket is opened.
    #[test]
    fn the_http_gateway_relays_a_declared_request_with_its_credential() {
        const TOKEN: &str = "lab-token-5951";
        let plugin_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("plugins/http-gateway");
        assert!(
            plugin_dir.join("sidecar.py").is_file(),
            "the http-gateway plugin must ship beside the crate: {}",
            plugin_dir.display()
        );

        // A one-shot origin that records what it received.
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let origin_port = listener.local_addr().unwrap().port();
        let seen: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_in_thread = Arc::clone(&seen);
        std::thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                use std::io::Read;
                sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                let mut head = Vec::new();
                let mut one = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match sock.read(&mut one) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => head.push(one[0]),
                    }
                }
                seen_in_thread
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&head).into_owned());
                let _ = sock.write_all(
                    b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello",
                );
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "sandbox-http-gateway-{}-{}",
            std::process::id(),
            nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let routes = dir.join("routes.json");
        std::fs::write(
            &routes,
            serde_json::json!({
                "routes": {
                    "lab": {
                        "origin": format!("http://127.0.0.1:{origin_port}"),
                        "insecure": true,
                        "auth": {"type": "header", "name": "X-Api-Key", "secret": "LAB_TOKEN"},
                        "methods": ["GET"],
                        "path_allow": ["/"],
                        "path_deny": ["/admin"],
                        "timeout_s": 20
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        let manifest = crate::plugin::read_manifest(
            &{
                let body = serde_json::json!({
                    "schema_version": 1,
                    "name": "httpgw",
                    "mount": "web",
                    "command": ["python", "sidecar.py"],
                    "health": {"path": "/status", "timeout_ms": 20000, "interval_ms": 100},
                    "operations": [{"method": "GET", "path": "/*"}],
                    "config": {"routes_file": routes.display().to_string()}
                })
                .to_string();
                std::fs::write(dir.join("plugin.json"), body).unwrap();
                dir.join("plugin.json")
            },
            "httpgw",
        )
        .expect("the gateway fixture manifest");

        // The fixture manifest lives outside the plugin directory (the sidecar's
        // cwd), so the manifest is read from `dir` and the cwd is the real plugin.
        let sidecar = Sidecar::start(
            &plugin_dir,
            &manifest,
            &format!("httpgw-{}", nanos()),
            vec![crate::secret::ResolvedSecret {
                name: "LAB_TOKEN".to_string(),
                value: crate::secret::SecretValue::new(TOKEN),
            }],
        )
        .expect("the gateway sidecar must answer its health probe");
        let port = sidecar.port();
        let token = sidecar.facade_target().token;

        // A declared route reaches the origin with the credential.
        let request = format!(
            "GET /lab/hello?x=1 HTTP/1.0\r\nHost: web\r\nX-Facade-Token: {token}\r\n\r\n"
        );
        let response = exchange(port, &request);
        assert!(
            response.contains("hello"),
            "the origin's body must come back: {response}"
        );
        let heads = seen.lock().unwrap().clone();
        let head = heads.first().expect("the origin must be dialled exactly once");
        assert!(
            head.starts_with("GET /hello?x=1 HTTP/1.1\r\n"),
            "the route's path and query must reach the origin: {head}"
        );
        assert!(
            head.to_ascii_lowercase().contains("x-api-key: ") && head.contains(TOKEN),
            "the route's credential must reach the origin: {head}"
        );
        assert!(
            !head.contains("X-Facade-Token"),
            "the facade token must not travel to the origin: {head}"
        );

        // A path the table denies is refused before any dial.
        let denied = exchange(
            port,
            &format!("GET /lab/admin/users HTTP/1.0\r\nHost: web\r\nX-Facade-Token: {token}\r\n\r\n"),
        );
        assert!(
            denied.starts_with("HTTP/1.0 403") && denied.contains("path_not_allowed"),
            "a denied path must be refused: {denied}"
        );
        assert_eq!(
            seen.lock().unwrap().len(),
            1,
            "a refused path must never reach the origin"
        );

        let log = std::fs::read_to_string(sidecar.log_path()).unwrap_or_default();
        assert!(!log.contains(TOKEN), "the sidecar log leaked the credential: {log}");
        assert!(
            log.contains("\"route\":\"lab\""),
            "the request must be logged with its route: {log}"
        );

        drop(sidecar);
        let _ = std::fs::remove_dir_all(&dir);
    }

    

    /// A declared secret reaches the sidecar's environment and nowhere else.
    ///
    /// Two claims in one leg, because they are one property: the sidecar (outside
    /// the container) must see `SIDECAR_SECRET_<NAME>`, and the log it writes into
    /// `%LOCALAPPDATA%\saife\sidecar-logs` — which the workload CAN read — must
    /// carry a marker instead of the value even when the sidecar prints it.
    #[test]
    fn a_declared_secret_reaches_the_sidecar_and_the_log_redacts_it() {
        const VALUE: &str = "s3cr3t-live-value-4711";
        let dir = std::env::temp_dir().join(format!(
            "sandbox-plugin-secret-{}-{}",
            std::process::id(),
            nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // Prints the value to BOTH streams before it answers health, so the log
        // is written before the gate passes.
        std::fs::write(
            dir.join("sidecar.py"),
            r#"import json, os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

value = os.environ.get("SIDECAR_SECRET_API_TOKEN", "<missing>")
with open(os.environ["SIDECAR_CFG_ENVDUMP"], "w", encoding="utf-8") as fh:
    json.dump(dict(os.environ), fh)
print("starting with token=" + value, flush=True)
print("stderr token=" + value, file=sys.stderr, flush=True)

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_a):
        pass

HTTPServer(("127.0.0.1", int(os.environ["SIDECAR_PORT"])), H).serve_forever()
"#,
        )
        .unwrap();
        let dump = dir.join("env.json");
        let body = serde_json::json!({
            "schema_version": 1,
            "name": "secretone",
            "mount": "secretone",
            "command": ["python", "sidecar.py"],
            "health": {"path": "/status", "timeout_ms": 20000, "interval_ms": 100},
            "operations": [{"method": "GET", "path": "/"}],
            "secrets": [{"name": "API_TOKEN", "required": true}],
            "config": {"envdump": dump.display().to_string()}
        })
        .to_string();
        std::fs::write(dir.join(crate::plugin::PLUGIN_ENTRY), body).unwrap();
        let manifest =
            crate::plugin::read_manifest(&dir.join(crate::plugin::PLUGIN_ENTRY), "secretone")
                .expect("the secret fixture manifest");

        let sidecar = Sidecar::start(
            &dir,
            &manifest,
            &format!("secret-env-{}", nanos()),
            vec![crate::secret::ResolvedSecret {
                name: "API_TOKEN".to_string(),
                value: crate::secret::SecretValue::new(VALUE),
            }],
        )
        .expect("the fixture sidecar must answer its health probe");
        let log_path = sidecar.log_path().to_path_buf();
        drop(sidecar);

        let env: std::collections::HashMap<String, String> = serde_json::from_str(
            &std::fs::read_to_string(&dump).expect("the sidecar must dump its environment"),
        )
        .expect("the dump must be a JSON object of strings");
        assert_eq!(
            env.get("SIDECAR_SECRET_API_TOKEN").map(String::as_str),
            Some(VALUE),
            "the sidecar must receive its declared secret under its own name"
        );

        // The redactor is a thread: wait for it to flush rather than assuming it
        // won the race with this read.
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut log = String::new();
        while Instant::now() < deadline {
            log = std::fs::read_to_string(&log_path).unwrap_or_default();
            if log.contains("<redacted:API_TOKEN>") {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            !log.contains(VALUE),
            "the sidecar log leaked the secret: {log}"
        );
        assert!(
            log.contains("<redacted:API_TOKEN>"),
            "the log must show that a value was redacted: {log}"
        );
        // stdout AND stderr go through the redactor, not just one of them.
        assert_eq!(
            log.matches("<redacted:API_TOKEN>").count(),
            2,
            "both streams must be redacted: {log}"
        );

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&log_path);
    }

    #[test]
    fn redaction_replaces_every_occurrence_of_every_secret() {
        let secrets = vec![
            (
                "API_TOKEN".to_string(),
                crate::secret::SecretValue::new("tok-123"),
            ),
            ("USER".to_string(), crate::secret::SecretValue::new("bot@example.test")),
        ];
        let line = b"auth=Basic tok-123:tok-123 user=bot@example.test\n";
        let redacted = redact_secret_bytes(line, &secrets);
        let text = String::from_utf8(redacted).unwrap();
        assert_eq!(
            text,
            "auth=Basic <redacted:API_TOKEN>:<redacted:API_TOKEN> user=<redacted:USER>\n"
        );
    }

    /// LIVE (`-- --ignored`): the real `tngtech` plugin, the real proxy, the real
    /// relay, and a real kill.
    ///
    /// Requires (a) the plugin installed at
    /// `%USERPROFILE%\.saife\plugins\tngtech\` (copy `plugins/tngtech/` from
    /// this repo there) and (b) **working internet**, because the sidecar fetches
    /// `https://www.tngtech.com/`. Both are LOUD failures on purpose: this leg
    /// never skips, because a leg that silently skips measures nothing.
    ///
    /// Run: `cargo test --bin saife plugin:: -- --ignored`
    #[ignore = "starts a real python sidecar; needs the tngtech plugin installed and internet"]
    #[test]
    fn the_tngtech_sidecar_answers_through_the_facade_and_dies_on_drop() {
        use crate::net::intent::{DEFAULT_TTL, IntentRegistry};
        use crate::net::learned::LearnedStore;
        use crate::net::prompt::{
            DialogFn, DialogRequest, DialogUnavailable, PromptConfig, PromptCoordinator,
            PromptPolicy,
        };
        use crate::net::proxy::{self, PromptGate, ProxyConfig};
        use crate::net::token::RunToken;
        use std::sync::Mutex as StdMutex;

        let sid = format!("plugin-live-{}-{}", std::process::id(), nanos());
        let loaded = crate::plugin::load_plugin("tngtech", &[]).expect(
            "the tngtech plugin must be installed under %USERPROFILE%\\.saife\\plugins\\tngtech",
        );
        assert_eq!(loaded.manifest.mount, "tngtech");

        // (a) the health gate: `start` returns only after /status answered 2xx.
        let sidecar = Sidecar::start(&loaded.dir, &loaded.manifest, &sid, Vec::new())
            .expect("the sidecar must become healthy");
        let sidecar_port = sidecar.port();
        let log_path = sidecar.log_path().to_path_buf();
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        assert!(
            log.contains("listening on 127.0.0.1:"),
            "the sidecar's log must show it started: {log}"
        );

        let registry = Arc::new(crate::plugin::FacadeRegistry::new());
        registry
            .insert(sidecar.facade_target())
            .expect("register the mount");

        let base = std::env::temp_dir().join(format!("sandbox-plugin-live-{sid}"));
        std::fs::create_dir_all(&base).unwrap();
        let learned = Arc::new(StdMutex::new(
            LearnedStore::load_in(&base, Some("plugin-live")).expect("empty learned store"),
        ));
        let dialog: DialogFn = Arc::new(|_: &DialogRequest| Err(DialogUnavailable));
        let prompt = PromptGate {
            enabled: false,
            config: PromptConfig {
                timeout: Duration::ZERO,
                on_unavailable: PromptPolicy::Deny,
            },
            coordinator: Arc::new(PromptCoordinator::with_dialog(dialog)),
            intent: Arc::new(IntentRegistry::new(DEFAULT_TTL)),
            learned,
        };
        let token = RunToken::for_tests(&format!("plugin-live-{}", nanos()));
        let writer = Arc::new(crate::audit::AuditWriter::open(&sid, false).unwrap());
        let handle = proxy::spawn(ProxyConfig {
            session_id: sid.clone(),
            token: token.clone(),
            allow_domain: Vec::new(),
            deny_domain: Vec::new(),
            blocked: false,
            upstream: None,
            // Test fixture stand-ins are local listeners; nothing here pins the LAN deny.
            allow_lan: true,
            writer,
            prompt,
            facade: Arc::clone(&registry),
        })
        .expect("spawn the session proxy");

        let auth = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(format!("sandbox:{}", token.value()))
        };

        // (b) and (c): the homepage arrives through the facade.
        let get = format!(
            "GET http://tngtech.sandbox.invalid/ HTTP/1.1\r\nHost: tngtech.sandbox.invalid\r\n\
             Proxy-Authorization: Basic {auth}\r\n\r\n"
        );
        let resp = exchange(handle.port, &get);
        let (head, body) = resp.split_once("\r\n\r\n").expect("a full HTTP response");
        assert!(
            head.starts_with("HTTP/1.0 200 OK"),
            "the sidecar's status line is relayed verbatim: {head}"
        );
        assert!(
            head.to_ascii_lowercase()
                .contains("content-type: text/html"),
            "headers: {head}"
        );
        assert!(
            body.len() > 1000,
            "the whole homepage must arrive, got {} bytes",
            body.len()
        );
        assert!(
            body.contains("<title>"),
            "the relayed body must be the page, not an error: {}",
            &body[..body.len().min(200)]
        );

        // (e) a CONNECT to the facade is refused, and says why.
        let connect = format!(
            "CONNECT tngtech.sandbox.invalid:443 HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
        );
        let resp = exchange(handle.port, &connect);
        assert!(resp.starts_with("HTTP/1.1 403"), "got: {resp}");
        assert!(
            resp.contains("facade_requires_http"),
            "the refusal must name the reason: {resp}"
        );

        // The chain records both halves under op=FACADE, and never the token.
        let leaves = std::fs::read_to_string(crate::audit::audit_log_path(&sid))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter(|v| v["op"] == "FACADE")
            .collect::<Vec<_>>();
        assert!(
            leaves
                .iter()
                .any(|l| l["disposition"] == "allow" && l["mount"] == "tngtech"),
            "expected the allow leaf: {leaves:?}"
        );
        assert!(
            leaves.iter().any(|l| l["reason"] == "facade_requires_http"),
            "expected the CONNECT refusal leaf: {leaves:?}"
        );

        // (d) after Drop the sidecar's port is CLOSED — proven by connecting, not
        // inferred from the drop. The proxy is dropped second, as in a session
        // (sidecars die before the route that points at them).
        drop(sidecar);
        drop(handle);
        let addr = SocketAddr::from(([127, 0, 0, 1], sidecar_port));
        let attempt = TcpStream::connect_timeout(&addr, Duration::from_millis(500));
        assert!(
            attempt.is_err(),
            "the sidecar's port {sidecar_port} must be CLOSED after Drop, but a connect succeeded"
        );

        let _ = std::fs::remove_file(crate::audit::audit_log_path(&sid));
        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_file(&log_path);
    }

    /// LIVE (`-- --ignored`): does a facade response **stream**, or does it arrive
    /// in one lump at the end?
    ///
    /// A build log that only appears when the build finishes is useless, so this is
    /// the S-0.1 gate for the build runner: the fixture sidecar emits one line per
    /// second for 20 s, and the assertion is on *arrival timing* at the workload -
    /// first byte early, last byte after the proxy's 15 s `HEAD_READ_TIMEOUT`.
    ///
    /// Run: `cargo test --bin saife plugin::sidecar::tests::a_build_log_streams -- --ignored`
    #[ignore = "starts the streaming fixture sidecar; takes ~25 s"]
    #[test]
    fn a_build_log_streams_through_the_facade_past_the_head_timeout() {
        use crate::net::intent::{DEFAULT_TTL, IntentRegistry};
        use crate::net::learned::LearnedStore;
        use crate::net::prompt::{
            DialogFn, DialogRequest, DialogUnavailable, PromptConfig, PromptCoordinator,
            PromptPolicy,
        };
        use crate::net::proxy::{self, PromptGate, ProxyConfig};
        use crate::net::token::RunToken;
        use std::io::Read as _;
        use std::sync::Mutex as StdMutex;

        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("stream-sidecar");
        let manifest = crate::plugin::read_manifest(&dir.join("plugin.json"), "stream-sidecar")
            .expect("the streaming fixture's manifest");
        assert_eq!(manifest.mount, "build");

        let sid = format!("stream-live-{}-{}", std::process::id(), nanos());
        let sidecar = Sidecar::start(&dir, &manifest, &sid, Vec::new()).expect("the sidecar must be healthy");
        let registry = Arc::new(crate::plugin::FacadeRegistry::new());
        registry
            .insert(sidecar.facade_target())
            .expect("register the mount");

        let base = std::env::temp_dir().join(format!("sandbox-stream-live-{sid}"));
        std::fs::create_dir_all(&base).unwrap();
        let learned = Arc::new(StdMutex::new(
            LearnedStore::load_in(&base, Some("stream-live")).expect("empty learned store"),
        ));
        let dialog: DialogFn = Arc::new(|_: &DialogRequest| Err(DialogUnavailable));
        let prompt = PromptGate {
            enabled: false,
            config: PromptConfig {
                timeout: Duration::ZERO,
                on_unavailable: PromptPolicy::Deny,
            },
            coordinator: Arc::new(PromptCoordinator::with_dialog(dialog)),
            intent: Arc::new(IntentRegistry::new(DEFAULT_TTL)),
            learned,
        };
        let token = RunToken::for_tests(&format!("stream-live-{}", nanos()));
        let writer = Arc::new(crate::audit::AuditWriter::open(&sid, false).unwrap());
        let handle = proxy::spawn(ProxyConfig {
            session_id: sid.clone(),
            token: token.clone(),
            allow_domain: Vec::new(),
            deny_domain: Vec::new(),
            blocked: false,
            upstream: None,
            // Test fixture stand-ins are local listeners; nothing here pins the LAN deny.
            allow_lan: true,
            writer,
            prompt,
            facade: Arc::clone(&registry),
        })
        .expect("spawn the session proxy");

        let auth = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(format!("sandbox:{}", token.value()))
        };
        // GET for the timing leg: the proxy's action table refuses non-GET methods
        // today (501, see `facade_action`), which is recorded as T1.5 - the response
        // direction is what this leg measures, and it is method-independent.
        let request = format!(
            "GET http://build.sandbox.invalid/build HTTP/1.1\r\n\
             Host: build.sandbox.invalid\r\n\
             Proxy-Authorization: Basic {auth}\r\n\
             Connection: close\r\n\r\n"
        );

        // Read with a deadline and RECORD WHEN each chunk arrived: the point of the
        // leg is timing, not content.
        let addr = SocketAddr::from(([127, 0, 0, 1], handle.port));
        let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
            .expect("connect to the session proxy");
        sock.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        use std::io::Write as _;
        sock.write_all(request.as_bytes()).unwrap();

        let started = std::time::Instant::now();
        let mut buffer = [0u8; 4096];
        let mut chunks: Vec<(u128, String)> = Vec::new();
        let mut all = String::new();
        while started.elapsed() < Duration::from_secs(45) {
            match sock.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    let text = String::from_utf8_lossy(&buffer[..n]).to_string();
                    all.push_str(&text);
                    chunks.push((started.elapsed().as_millis(), text));
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(e) => panic!("read from the proxy failed: {e}"),
            }
            if all.contains("done\n") {
                break;
            }
        }

        let status = all.split("\r\n").next().unwrap_or("");
        assert!(
            status.starts_with("HTTP/1.0 200") || status.starts_with("HTTP/1.1 200"),
            "the sidecar's status line must be relayed: {status}"
        );
        let body_start = all.find("\r\n\r\n").map(|i| i + 4).unwrap_or(all.len());
        let first_body_at = chunks
            .iter()
            .find(|(_, text)| text.len() > body_start.saturating_sub(text.len()))
            .map(|(ms, _)| *ms)
            .unwrap_or(0);
        let last_at = chunks.last().map(|(ms, _)| *ms).unwrap_or(0);
        let lines = all.matches("line ").count();

        assert!(
            first_body_at < 8_000,
            "the first body bytes must arrive while the sidecar is still producing, not \
             buffered until the end; first chunk at {first_body_at} ms"
        );
        assert!(
            last_at > 15_000,
            "the stream must survive past the proxy's 15 s head timeout; last chunk at {last_at} ms"
        );
        assert!(
            all.contains("done\n"),
            "the stream must end with the sidecar's final line, got {lines} lines: {all:.300}"
        );
        eprintln!(
            "S0.1: {lines} lines, first body at {first_body_at} ms, last chunk at {last_at} ms"
        );

        drop(sidecar);
        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_file(crate::audit::audit_log_path(&sid));
    }
    /// The program lookup keeps the shell-adjacent extensions in a fixed order
    /// WITHOUT appending them to a name that already has one: a PATH that
    /// carries both `p.exe` and `p.exe.cmd` must resolve `p.exe`, never the
    /// `.cmd` lookalike (`||` -> `&&` widening picks the lookalike).
    #[test]
    fn resolve_program_prefers_the_exact_name_over_a_lookalike() {
        // Per-process name: %TEMP% is shared with every other test binary.
        let dir =
            std::env::temp_dir().join(format!("saife-resolve-program-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("p.exe"), b"bin").unwrap();
        std::fs::write(dir.join("p.exe.cmd"), b"bin").unwrap();
        std::fs::write(dir.join("q.exe"), b"bin").unwrap();

        let _env = crate::env_lock();
        let old = std::env::var_os("PATH");
        // SAFETY: the env lock serializes this with every other PATH reader.
        unsafe { std::env::set_var("PATH", &dir) };

        let resolved = resolve_program("p.exe").expect("p.exe resolves");
        assert_eq!(
            resolved,
            dir.join("p.exe"),
            "the exact name wins, not the .cmd lookalike"
        );
        let by_name = resolve_program("q").expect("q resolves through the extension list");
        assert_eq!(by_name, dir.join("q.exe"));

        match old {
            Some(v) => unsafe { std::env::set_var("PATH", v) },
            None => unsafe { std::env::remove_var("PATH") },
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A bare `tool.exe` (an extension, no separator) is looked up as itself:
    /// the extension alone selects the exact-name attempt (`&&` with the
    /// separator test would append .exe again and miss the real program).
    #[test]
    fn a_bare_exe_name_is_looked_up_as_itself() {
        let dir = std::env::temp_dir().join(format!("saife-sidecar-exe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("probe.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        let prev = std::env::var_os("PATH");
        let mut path = dir.display().to_string();
        if let Some(old) = &prev {
            path.push(';');
            path.push_str(&old.to_string_lossy());
        }
        unsafe { std::env::set_var("PATH", &path) };
        let got = resolve_program("probe.exe");
        unsafe {
            match prev {
                Some(v) => std::env::set_var("PATH", v),
                None => std::env::remove_var("PATH"),
            }
        }
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(got.expect("probe.exe resolves"), exe);
    }
}
