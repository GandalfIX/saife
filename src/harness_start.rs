//! Short harness commands: `start`, `continue`, `resume`.
//!
//! A harness id resolves through the curated registry in [`harnesses`] to a
//! profile name, then to `%USERPROFILE%\.saife\profiles\<name>.json`. A
//! workspace file can never become a harness target. The profile's `launch`
//! section supplies the workload command and per-run options; `saife run`
//! keeps its own command-replacement semantics unchanged.

use std::io::{self, Write};
use std::path::Path;

use anyhow::Result;

use crate::cli;
use crate::harness_sessions::{self, Session};
use crate::harnesses::{self, Harness};
use crate::{profile, run_cmd_from_opts};

/// How a harness session is selected.
pub enum ResumeMode {
    /// Run the profile's `launch.command` as-is, plus any words after `--`.
    Fresh,
    /// Continue the newest session for this workdir, or the `-s` id.
    MostRecent(Option<String>),
    /// Show a numbered picker of sessions for this workdir.
    Pick,
}

/// Resolve a harness id to a curated harness entry. No path is accepted: the
/// id must be an exact registry key.
pub fn resolve_harness(id: Option<&str>) -> Result<&'static Harness, String> {
    let id = id.unwrap_or(harnesses::DEFAULT_HARNESS);
    harnesses::find(id).ok_or_else(|| {
        let known = harnesses::HARNESSES
            .iter()
            .map(|h| h.id)
            .collect::<Vec<_>>()
            .join(", ");
        format!("unknown harness `{id}` (known harnesses: {known})")
    })
}

fn refuse(message: &str) -> i32 {
    eprintln!("[saife] {message}");
    2
}

fn profile_refusal(harness: &Harness, error: &anyhow::Error) -> String {
    let file = profile::profile_file(harness.profile);
    let store = profile::profile_store_dir();
    if file.is_file() {
        format!(
            "profile `{}` at {} could not be loaded: {error:#}; fix that file",
            harness.profile,
            file.display()
        )
    } else {
        let hint = match harness.shipped {
            Some(rel) => format!("copy the shipped `{rel}` there"),
            None => "author it".to_string(),
        };
        format!(
            "no profile `{}` in {} ({hint})",
            harness.profile,
            store.display()
        )
    }
}

/// `launch.command` from the store profile, or a refusal message.
fn launch_command(harness: &Harness, cwd: &Path) -> Result<Vec<String>, String> {
    let resolved = profile::load_and_resolve(harness.profile, cwd)
        .map_err(|e| profile_refusal(harness, &e))?;
    let command = resolved
        .launch
        .command
        .filter(|c| !c.is_empty())
        .ok_or_else(|| {
            format!(
                "profile `{}` has no `launch.command`: add it to {}",
                harness.profile,
                profile::profile_file(harness.profile).display()
            )
        })?;
    Ok(command)
}

/// Build the workload command: profile command, then resume arguments (if
/// any), then the operator's words from `--`.
pub fn build_command(launch: &[String], resume: &[String], extra: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(launch.len() + resume.len() + extra.len());
    out.extend_from_slice(launch);
    out.extend_from_slice(resume);
    out.extend_from_slice(extra);
    out
}

fn validate_session_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.starts_with('-') || id.chars().any(char::is_whitespace) {
        return Err(
            "session id must be a single non-empty word that does not start with `-`".to_string(),
        );
    }
    Ok(())
}

/// OpenCode resumes by session id; other harnesses are outside this slice.
fn resume_args(harness: &Harness, id: &str) -> Result<Vec<String>, String> {
    if harness.id != harnesses::DEFAULT_HARNESS {
        return Err(format!(
            "session resume is available for `{}` only",
            harnesses::DEFAULT_HARNESS
        ));
    }
    validate_session_id(id)?;
    Ok(vec!["--session".to_string(), id.to_string()])
}

fn sessions_in_cwd(harness: &Harness, cwd: &Path) -> Result<Vec<Session>, String> {
    if harness.id != harnesses::DEFAULT_HARNESS {
        return Err(format!(
            "session discovery is available for `{}` only",
            harnesses::DEFAULT_HARNESS
        ));
    }
    let exe = harness_sessions::opencode_exe().ok_or_else(|| {
        format!(
            "could not find the {} executable on this host; install it first",
            harness.name
        )
    })?;
    harness_sessions::list_for_cwd(&exe, cwd, 100).map_err(|e| format!("{e:#}"))
}

/// Show the numbered picker and read the operator's choice.
fn choose_session(sessions: &[Session]) -> Option<Session> {
    let _ = writeln!(
        io::stdout(),
        "{}",
        harness_sessions::format_picker(sessions, harness_sessions::now_ms())
    );
    loop {
        let _ = write!(
            io::stdout(),
            "resume session [1-{}], or press Enter to cancel: ",
            sessions.len()
        );
        if io::stdout().flush().is_err() {
            return None;
        }
        let mut line = String::new();
        match io::stdin().read_line(&mut line) {
            Ok(0) | Err(_) => return None,
            Ok(_) => match harness_sessions::parse_choice(&line, sessions.len()) {
                Ok(Some(index)) => return sessions.get(index).cloned(),
                Ok(None) => return None,
                Err(message) => eprintln!("[saife] {message}"),
            },
        }
    }
}

/// Entry point for all three harness commands. Returns the process exit code.
pub fn run(
    harness: Option<&str>,
    opts: cli::CommonRunFlags,
    cmd: Vec<String>,
    mode: ResumeMode,
) -> i32 {
    let harness = match resolve_harness(harness) {
        Ok(h) => h,
        Err(message) => return refuse(&message),
    };
    let cwd = match std::env::current_dir() {
        Ok(cwd) => cwd,
        Err(e) => return refuse(&format!("cannot read the current directory: {e}")),
    };
    let launch = match launch_command(harness, &cwd) {
        Ok(c) => c,
        Err(message) => return refuse(&message),
    };

    let is_fresh = matches!(mode, ResumeMode::Fresh);
    let resume = match mode {
        ResumeMode::Fresh => Vec::new(),
        ResumeMode::MostRecent(session) => match session {
            Some(id) => match resume_args(harness, &id) {
                Ok(args) => args,
                Err(message) => return refuse(&message),
            },
            None => match sessions_in_cwd(harness, &cwd) {
                Ok(sessions) => match harness_sessions::most_recent(&sessions) {
                    Some(s) => match resume_args(harness, &s.id) {
                        Ok(args) => args,
                        Err(message) => return refuse(&message),
                    },
                    None => {
                        return refuse(&format!(
                            "no {} session in {}; start one with `saife start`",
                            harness.name,
                            cwd.display()
                        ));
                    }
                },
                Err(message) => return refuse(&message),
            },
        },
        ResumeMode::Pick => match sessions_in_cwd(harness, &cwd) {
            Ok(sessions) if sessions.is_empty() => {
                return refuse(&format!(
                    "no {} session in {}; start one with `saife start`",
                    harness.name,
                    cwd.display()
                ));
            }
            Ok(sessions) => match choose_session(&sessions) {
                Some(s) => match resume_args(harness, &s.id) {
                    Ok(args) => args,
                    Err(message) => return refuse(&message),
                },
                None => return 0,
            },
            Err(message) => return refuse(&message),
        },
    };

    let effective = build_command(&launch, &resume, &cmd);
    let rc = run_cmd_from_opts(opts, Some(harness.profile.to_string()), effective);
    if is_fresh && rc == 0 {
        eprintln!("[saife] resume last session: saife continue");
        eprintln!("[saife] pick a session:      saife resume");
    }
    rc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_harness_maps_ids_to_profiles_and_rejects_paths() {
        assert_eq!(resolve_harness(None).unwrap().profile, "opencode");
        assert_eq!(
            resolve_harness(Some("opencode")).unwrap().profile,
            "opencode"
        );
        assert_eq!(
            resolve_harness(Some("claude")).unwrap().profile,
            "claude-code"
        );
        assert!(resolve_harness(Some("../opencode.json")).is_err());
        assert!(resolve_harness(Some(r"C:\repo\opencode.json")).is_err());
        assert!(resolve_harness(Some("opencode.json")).is_err());
        match resolve_harness(Some("unknown")) {
            Err(message) => assert!(message.contains("opencode"), "{message}"),
            Ok(_) => panic!("unknown harness must be refused"),
        }
    }

    #[test]
    fn build_command_appends_resume_and_extra_words_in_order() {
        let launch = vec!["opencode".to_string(), "--standalone".to_string()];
        let resume = vec!["--session".to_string(), "ses_1".to_string()];
        let extra = vec!["--prompt".to_string(), "hi".to_string()];
        assert_eq!(
            build_command(&launch, &[], &extra),
            vec!["opencode", "--standalone", "--prompt", "hi"]
        );
        assert_eq!(
            build_command(&launch, &resume, &extra),
            vec![
                "opencode",
                "--standalone",
                "--session",
                "ses_1",
                "--prompt",
                "hi"
            ]
        );
    }

    #[test]
    fn resume_args_accept_opencode_ids_and_refuse_other_harnesses() {
        let opencode = resolve_harness(Some("opencode")).unwrap();
        assert_eq!(
            resume_args(opencode, "ses_1").unwrap(),
            vec!["--session", "ses_1"]
        );
        assert!(resume_args(opencode, "").is_err());
        assert!(resume_args(opencode, "two words").is_err());
        assert!(resume_args(opencode, "--prompt").is_err());
        let claude = resolve_harness(Some("claude")).unwrap();
        assert!(resume_args(claude, "ses_1").is_err());
    }
}
