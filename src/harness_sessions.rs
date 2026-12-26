//! OpenCode session discovery for `saife continue` and `saife resume`.
//!
//! OpenCode v2 keeps its sessions in a SQLite database. SAIFE does not add a
//! SQLite dependency or read that private schema: it calls the harness's own
//! `session list --format json` command on the host. That command is read-only,
//! version-tolerant, and returns the fields needed to match a session to the
//! current working directory.
//!
//! Only main sessions started in exactly this workdir count, matching the
//! harness's own "current project" scope. A session in a subfolder is a
//! different project and is deliberately excluded.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::harnesses::{self, RealHost};
use crate::paths::path_key;

/// One session entry from `opencode session list --format json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Session {
    pub id: String,
    #[serde(default)]
    pub title: String,
    pub updated: i64,
    pub directory: String,
}

/// Parse the harness's JSON session list.
pub fn parse_list(json: &str) -> Result<Vec<Session>> {
    let sessions: Vec<Session> =
        serde_json::from_str(json).context("could not parse the harness session list")?;
    if sessions.iter().any(|s| s.id.is_empty()) {
        bail!("the harness session list contains an empty session id");
    }
    Ok(sessions)
}

/// Keep only main sessions whose directory matches `cwd` exactly, newest first.
pub fn for_cwd(mut sessions: Vec<Session>, cwd: &Path) -> Vec<Session> {
    let wanted = path_key(&cwd.display().to_string());
    sessions.retain(|s| path_key(&s.directory) == wanted);
    sessions.sort_by_key(|s| std::cmp::Reverse(s.updated));
    sessions
}

/// The newest session in a cwd-filtered list.
pub fn most_recent(sessions: &[Session]) -> Option<&Session> {
    sessions.iter().max_by_key(|s| s.updated)
}

/// The host executable to ask for the session list.
pub fn opencode_exe() -> Option<PathBuf> {
    let harness = harnesses::find(harnesses::DEFAULT_HARNESS)?;
    harnesses::first_existing_exe(harness, &RealHost)
}

/// A session listing that hangs must not hang `saife continue` / `resume`.
const SESSION_LIST_TIMEOUT: Duration = Duration::from_secs(15);

/// Wait for a child up to `timeout`, then kill it. The caller drains the
/// child's stdout/stderr on separate threads so a full pipe cannot block it.
fn wait_bounded(child: &mut Child, timeout: Duration) -> Result<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "the harness session list timed out after {}s",
                timeout.as_secs()
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Ask the harness for its sessions in `cwd`, filtered to this workdir.
pub fn list_for_cwd(exe: &Path, cwd: &Path, limit: usize) -> Result<Vec<Session>> {
    let mut child = Command::new(exe)
        .args(["session", "list", "--format", "json", "-n"])
        .arg(limit.to_string())
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("could not run {}", exe.display()))?;
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let mut stderr = child.stderr.take().expect("stderr is piped");
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        stdout.read_to_end(&mut buf).map(|_| buf)
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        stderr.read_to_end(&mut buf).map(|_| buf)
    });

    let status = wait_bounded(&mut child, SESSION_LIST_TIMEOUT)?;
    let stdout = out_thread
        .join()
        .map_err(|_| anyhow::anyhow!("stdout reader panicked"))??;
    let stderr = err_thread
        .join()
        .map_err(|_| anyhow::anyhow!("stderr reader panicked"))??;
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr).trim().to_string();
        bail!(
            "the harness session list failed ({status}): {}",
            if stderr.is_empty() {
                "no error details"
            } else {
                &stderr
            }
        );
    }
    let json = String::from_utf8(stdout).context("the harness session list was not UTF-8")?;
    Ok(for_cwd(parse_list(&json)?, cwd))
}

/// Current Unix time in milliseconds, for the picker's age column.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Format the numbered session picker.
pub fn format_picker(sessions: &[Session], now_ms: i64) -> String {
    let mut out = String::new();
    for (i, s) in sessions.iter().enumerate() {
        let title = s.title.replace(['\r', '\n'], " ");
        let title: String = title.chars().take(60).collect();
        out.push_str(&format!(
            "  {:>2}) {}  {} ({})\n",
            i + 1,
            s.id,
            title,
            age_text(s.updated, now_ms)
        ));
    }
    out
}

fn age_text(updated_ms: i64, now_ms: i64) -> String {
    let secs = (now_ms - updated_ms).max(0) / 1000;
    if secs < 60 {
        "just now".to_string()
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86400 {
        format!("{}h ago", secs / 3600)
    } else {
        format!("{}d ago", secs / 86400)
    }
}

/// Parse one line of picker input. Empty input or `q` cancels; a number in
/// 1..=count selects that entry (returned as a zero-based index).
pub fn parse_choice(input: &str, count: usize) -> Result<Option<usize>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("q") {
        return Ok(None);
    }
    match trimmed.parse::<usize>() {
        Ok(n) if n >= 1 && n <= count => Ok(Some(n - 1)),
        _ => Err(format!(
            "enter a number from 1 to {count}, or press Enter to cancel"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const FIXTURE: &str = r#"[
      {
        "id": "ses_old",
        "title": "Older chat",
        "updated": 1797206879385,
        "created": 1797180377474,
        "projectId": "abc",
        "directory": "C:\\Users\\marku\\projekte\\saife"
      },
      {
        "id": "ses_new",
        "title": "Newest\nchat",
        "updated": 1797207521010,
        "created": 1797200000000,
        "projectId": "abc",
        "directory": "c:/Users/MARKU/projekte/saife"
      },
      {
        "id": "ses_sub",
        "title": "Subfolder chat",
        "updated": 1797209000000,
        "created": 1797200000000,
        "projectId": "abc",
        "directory": "C:\\Users\\marku\\projekte\\saife\\sub"
      },
      {
        "id": "ses_other",
        "title": "Other project",
        "updated": 1797209500000,
        "created": 1797200000000,
        "projectId": "def",
        "directory": "C:\\Users\\marku\\tools"
      }
    ]"#;

    #[test]
    fn parse_list_reads_the_harness_json_shape() {
        let sessions = parse_list(FIXTURE).unwrap();
        assert_eq!(sessions.len(), 4);
        assert_eq!(sessions[0].id, "ses_old");
        assert_eq!(sessions[0].directory, r"C:\Users\marku\projekte\saife");
    }

    #[test]
    fn parse_list_refuses_broken_json_and_empty_ids() {
        assert!(parse_list("not json").is_err());
        assert!(parse_list(r#"[{"id":"","title":"x","updated":1,"directory":"C:\\x"}]"#).is_err());
    }

    #[test]
    fn for_cwd_matches_case_and_separators_and_excludes_subfolders() {
        let cwd = PathBuf::from(r"C:\Users\marku\projekte\saife");
        let filtered = for_cwd(parse_list(FIXTURE).unwrap(), &cwd);
        let ids: Vec<&str> = filtered.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, vec!["ses_new", "ses_old"]);
        assert_eq!(most_recent(&filtered).unwrap().id, "ses_new");
    }

    #[test]
    fn format_picker_numbers_entries_sanitizes_titles_and_shows_age() {
        let cwd = PathBuf::from(r"C:\Users\marku\projekte\saife");
        let filtered = for_cwd(parse_list(FIXTURE).unwrap(), &cwd);
        let rendered = format_picker(&filtered, 1797207521010 + 3_600_000);
        assert!(
            rendered.contains("   1) ses_new  Newest chat (1h ago)\n"),
            "{rendered}"
        );
        assert!(
            rendered.contains("   2) ses_old  Older chat ("),
            "{rendered}"
        );
        assert!(!rendered.contains("Newest\nchat"));
    }

    #[test]
    fn parse_choice_handles_selection_cancel_and_bounds() {
        assert_eq!(parse_choice("1", 3), Ok(Some(0)));
        assert_eq!(parse_choice(" 3 ", 3), Ok(Some(2)));
        assert_eq!(parse_choice("", 3), Ok(None));
        assert_eq!(parse_choice("q", 3), Ok(None));
        assert!(parse_choice("0", 3).is_err());
        assert!(parse_choice("4", 3).is_err());
        assert!(parse_choice("abc", 3).is_err());
    }

    #[test]
    fn picker_alignment_is_stable_past_nine_entries() {
        let sessions: Vec<Session> = (1..=10)
            .map(|i| Session {
                id: format!("ses_{i}"),
                title: "t".to_string(),
                updated: 1000 + i,
                directory: r"C:\work".to_string(),
            })
            .collect();
        let rendered = format_picker(&sessions, 1000);
        assert!(
            rendered.contains("   9) ses_9  t (just now)\n"),
            "{rendered}"
        );
        assert!(
            rendered.contains("  10) ses_10  t (just now)\n"),
            "{rendered}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn wait_bounded_kills_a_slow_child() {
        let mut child = Command::new("powershell.exe")
            .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 30"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let err = wait_bounded(&mut child, Duration::from_millis(300)).unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err:#}");
    }
}
