//! Session shell shims: one directory on the session PATH that holds a fail-fast
//! stand-in for a tool the containment tier cannot run.
//!
//! The mxc BaseContainer tier denies `taskkill` every real operation: the tool
//! falls into a credential prompt that blocks on an open stdin pipe (a hang for
//! any caller that pipes stdin and waits for the exit) or fails with rc=1 when
//! stdin is at NUL. It cannot terminate even a child the same session spawned.
//! `taskkill.cmd` calls the real binary with stdin redirected from NUL, so the
//! call fails at once with the tool's own exit code and a caller that has a
//! fallback (opencode calls `proc.kill()` next) proceeds instead of hanging.
//!
//! The shim is a compatibility aid, not a security boundary: it lives inside the
//! workspace grant, so the workload may read, replace or delete its own copy.
//! Nothing about the session's containment depends on it.

use std::path::{Path, PathBuf};

/// The `taskkill.cmd` shim: the real tool, stdin from NUL, exit code preserved.
///
/// `set "saife_rc=%ERRORLEVEL%"` captures the tool's code before the diagnostic
/// line, which would otherwise overwrite `errorlevel`; `exit /b` then returns
/// the tool's own code. `%SystemRoot%` keeps the path independent of the drive
/// letter Windows was installed on. The `[saife]` line explains the failure
/// because the tool's own message ("user name or password is incorrect")
/// misleads a reader: the container cannot enumerate processes at all.
pub const TASKKILL_CMD: &str = concat!(
    "@echo off\r\n",
    "\"%SystemRoot%\\System32\\taskkill.exe\" %* <NUL\r\n",
    "set \"saife_rc=%ERRORLEVEL%\"\r\n",
    "if not \"%saife_rc%\"==\"0\" >&2 echo [saife] taskkill cannot kill processes in this sandbox; failed fast instead of waiting for a password\r\n",
    "exit /b %saife_rc%\r\n",
);

/// Every shim an mxc session gets, as `(file name on PATH, contents)`.
///
/// One entry today; kept as a table so every file a session puts on PATH is
/// listed in one place a reviewer can read.
pub const MXC_SESSION_SHIMS: &[(&str, &str)] = &[("taskkill.cmd", TASKKILL_CMD)];

/// The directory that holds one session's shims: `<workspace>\.sandbox\<sid>\bin`.
///
/// The same path the AppContainer path prepends to PATH
/// (`src/sandbox/appcontainer.rs::build_env_block`), so both backends share one
/// layout inside the workspace and `.sandbox/` stays covered by `.gitignore`.
pub fn session_bin_dir(cwd: &Path, sid: &str) -> PathBuf {
    cwd.join(".sandbox").join(sid).join("bin")
}

/// Write every mxc session shim under [`session_bin_dir`].
///
/// Idempotent: a second call overwrites the files and succeeds. Creates only the
/// per-session subtree; `.sandbox` itself is the parent every session shares.
pub fn write_mxc_session_shims(cwd: &Path, sid: &str) -> std::io::Result<()> {
    let bin = session_bin_dir(cwd, sid);
    std::fs::create_dir_all(&bin)?;
    for (name, contents) in MXC_SESSION_SHIMS {
        std::fs::write(bin.join(name), contents.as_bytes())?;
    }
    Ok(())
}

/// Removes `<workspace>\.sandbox\<sid>` when dropped.
///
/// A guard rather than a call at the end of the session body: every return after
/// the shim exists (a refused launch, a guardrail refusal, an error) must leave
/// the workspace without the session file, and a `Drop` cannot be skipped by an
/// early `?`.
pub struct SessionSandboxGuard<'a> {
    cwd: &'a Path,
    sid: &'a str,
}

impl<'a> SessionSandboxGuard<'a> {
    pub fn new(cwd: &'a Path, sid: &'a str) -> Self {
        Self { cwd, sid }
    }
}

impl Drop for SessionSandboxGuard<'_> {
    fn drop(&mut self) {
        // `NotFound` is success: the write may have failed before anything
        // existed, and teardown must never mask the session's own outcome.
        let _ = crate::remove_session_sandbox_dir(self.cwd, self.sid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn scratch(tag: &str) -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "saife-shims-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch workspace");
        dir
    }

    #[test]
    fn writes_taskkill_cmd_with_crlf_and_the_real_tool_behind_nul() {
        let cwd = scratch("write");
        write_mxc_session_shims(&cwd, "sid1").expect("shim write");
        let file = session_bin_dir(&cwd, "sid1").join("taskkill.cmd");
        let text = std::fs::read_to_string(&file).expect("shim exists and is UTF-8");
        assert_eq!(
            session_bin_dir(&cwd, "sid1"),
            cwd.join(".sandbox").join("sid1").join("bin"),
            "the shim directory is the one the AppContainer path already prepends"
        );
        assert!(
            text.contains("\"%SystemRoot%\\System32\\taskkill.exe\" %* <NUL\r\n"),
            "the real tool must run with stdin at NUL, not on an open pipe: {text:?}"
        );
        assert!(
            text.contains("set \"saife_rc=%ERRORLEVEL%\"\r\n"),
            "the tool's code is captured before the diagnostic line: {text:?}"
        );
        assert!(
            text.contains("exit /b %saife_rc%\r\n"),
            "the tool's exit code must survive the shim: {text:?}"
        );
        assert!(
            // Redirection first: a trailing `1>&2` leaves the space before it in
            // the message.
            text.contains(">&2 echo [saife] ") && !text.contains(" 1>&2"),
            "the reason line goes to stderr, because the tool's own message misleads: {text:?}"
        );
        // Every LF is part of a CRLF pair: cmd reads CRLF batches reliably, and a
        // mixed file is the trap this repo already paid for.
        let lf = text.matches('\n').count();
        let crlf = text.matches("\r\n").count();
        assert_eq!(lf, crlf, "bare LF in the shim: {text:?}");
        assert_eq!(text.matches("\r\r").count(), 0, "doubled CR in the shim: {text:?}");
        let _ = std::fs::remove_dir_all(&cwd);
    }

    #[test]
    fn only_the_taskkill_shim_is_installed_today() {
        // A second entry is a new file on every session's PATH and must be a
        // reviewed decision, not a silent addition.
        assert_eq!(
            MXC_SESSION_SHIMS
                .iter()
                .map(|(name, _)| *name)
                .collect::<Vec<_>>(),
            vec!["taskkill.cmd"]
        );
    }

    #[test]
    fn writing_twice_is_idempotent() {
        let cwd = scratch("twice");
        write_mxc_session_shims(&cwd, "sid1").expect("first write");
        let first = std::fs::read(session_bin_dir(&cwd, "sid1").join("taskkill.cmd")).unwrap();
        write_mxc_session_shims(&cwd, "sid1").expect("second write");
        let second = std::fs::read(session_bin_dir(&cwd, "sid1").join("taskkill.cmd")).unwrap();
        assert_eq!(first, second);
        let _ = std::fs::remove_dir_all(&cwd);
    }

    #[test]
    fn the_guard_removes_only_its_own_session_tree() {
        let cwd = scratch("guard");
        write_mxc_session_shims(&cwd, "sid1").expect("sid1 shims");
        write_mxc_session_shims(&cwd, "sid2").expect("sid2 shims");
        {
            let _guard = SessionSandboxGuard::new(&cwd, "sid1");
            assert!(
                session_bin_dir(&cwd, "sid1").join("taskkill.cmd").is_file(),
                "the tree exists while the guard lives"
            );
        }
        assert!(
            !cwd.join(".sandbox").join("sid1").exists(),
            "the guard must remove its own session tree"
        );
        assert!(
            session_bin_dir(&cwd, "sid2").join("taskkill.cmd").is_file(),
            "a sibling session's tree is not the guard's to remove"
        );
        assert!(cwd.join(".sandbox").is_dir(), "the shared parent stays");
        let _ = std::fs::remove_dir_all(&cwd);
    }

    #[test]
    fn the_guard_tolerates_a_tree_that_never_existed() {
        let cwd = scratch("absent");
        drop(SessionSandboxGuard::new(&cwd, "never-written"));
        assert!(!cwd.join(".sandbox").exists());
        let _ = std::fs::remove_dir_all(&cwd);
    }
}
