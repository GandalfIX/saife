//! Known agent harnesses: where they install on Windows, and whether a saife
//! session can actually start them.
//!
//! This is **detection only**: it reads the host and the resolved profile, and
//! never installs, downloads, or launches anything. The `setup` report prints one
//! verdict per harness so a missing install, a shell shim, or a missing grant is
//! visible before the first failed run.
//!
//! ## Why "installed" is not the question
//!
//! A run starts the workload with `CreateProcessW` on a literal command line, no
//! shell and no `PATHEXT` (`src/bin/saife-launch.rs`). Two consequences:
//!
//! * a `.cmd`/`.ps1` shim (what `npm -g` installs) is not a PE image, so it
//!   cannot be the workload even when its directory is on `PATH`;
//! * a real `.exe` is still invisible when the profile grants no read/execute
//!   access to its directory, and the launch then reports `0x80070002`
//!   (file not found), not "access denied".
//!
//! Hence five states - absent, shim only, installed but not granted, runnable,
//! and profile unusable - plus, for the runnable state, whether the bare name
//! will resolve on `PATH`. The fifth exists because a profile that cannot be
//! loaded is not a grant gap: no grant question can even be asked, and calling
//! it "does not grant it" sent a fresh machine's operator hunting a policy
//! mistake nobody made.
//!
//! ## PATH and the session environment
//!
//! The child's environment is the user's profile environment (the SDK's
//! `inherit_default_env`), not this process's environment. The `by_name` check
//! uses the invoking shell's `PATH` as a close approximation; the run itself
//! re-resolves the name, and an absolute path is always the safe form.

use anyhow::{Result, bail};
use std::path::{Path, PathBuf};

use crate::paths::path_key;

/// One curated harness. Adding a harness is a data change here, not new logic.
pub struct Harness {
    pub id: &'static str,
    pub name: &'static str,
    /// The profile this harness runs under.
    pub profile: &'static str,
    /// Where this repository ships that profile, as a bundle-relative path.
    /// `None` means it ships none, and the report must not tell an operator to
    /// copy a file that does not exist.
    pub shipped: Option<&'static str>,
    /// Native executables, in preference order. The first GRANTED one wins; see
    /// [`detect`] for why existence alone is not enough.
    pub exe_candidates: &'static [Candidate],
    /// Shell shims: detected only to tell the operator *why* a bare name fails.
    pub shim_candidates: &'static [Candidate],
    /// What to print when nothing is found. Read it as "the official channel",
    /// not as an instruction saife executes.
    pub install_hint: &'static str,
}

/// A candidate path: an environment-variable root plus a relative path. Keeping
/// the root symbolic lets the manifest stay short and testable.
pub struct Candidate {
    pub base: &'static str,
    pub rel: &'static str,
}

/// The curated list. `opencode` and `claude` first: the two this repository
/// documents, with the install shapes that have been measured.
pub const HARNESSES: &[Harness] = &[
    Harness {
        id: "opencode",
        name: "opencode",
        profile: "opencode",
        shipped: Some(r"profiles\opencode.json"),
        exe_candidates: &[
            // Official installer / `~/.local/bin` layout.
            Candidate {
                base: "USERPROFILE",
                rel: r".local\bin\opencode.exe",
            },
            // No WinGet candidate, deliberately. `winget search opencode` returns
            // only third-party lookalikes (Anomaly.OpenCode, OpenCodex, ...), and
            // `Microsoft\WinGet\Links\opencode.exe` is a shared, unversioned link
            // name: one of those packages would be reported as this harness.
            // npm: the shim's target, deliberately not on PATH.
            Candidate {
                base: "APPDATA",
                rel: r"npm\node_modules\@opencode\cli\bin\opencode.exe",
            },
        ],
        shim_candidates: &[
            Candidate {
                base: "APPDATA",
                rel: r"npm\opencode.cmd",
            },
            Candidate {
                base: "APPDATA",
                rel: r"npm\opencode.ps1",
            },
        ],
        install_hint: "the official opencode installer (no official winget package exists)",
    },
    Harness {
        id: "claude",
        name: "claude",
        profile: "claude-code",
        // Nothing ships one: the policy for it has not been measured, so the
        // report says "author it" instead of pointing at a file to copy.
        shipped: None,
        exe_candidates: &[
            Candidate {
                base: "USERPROFILE",
                rel: r".local\bin\claude.exe",
            },
            Candidate {
                base: "USERPROFILE",
                rel: r".claude\local\claude.exe",
            },
            // Anthropic ships Claude Code as `Anthropic.ClaudeCode`, which this
            // link is. Unlike opencode's, the id is named in the hint below and
            // the package is the vendor's own.
            Candidate {
                base: "LOCALAPPDATA",
                rel: r"Microsoft\WinGet\Links\claude.exe",
            },
        ],
        shim_candidates: &[
            Candidate {
                base: "APPDATA",
                rel: r"npm\claude.cmd",
            },
            Candidate {
                base: "APPDATA",
                rel: r"npm\claude.ps1",
            },
        ],
        install_hint:
            "the official Claude Code installer, winget `Anthropic.ClaudeCode`, or its npm package",
    },
];

/// The harness used when the operator gives no name.
pub const DEFAULT_HARNESS: &str = "opencode";

/// Look up a curated harness by its id. Harness commands use this to map a
/// short name to a profile in the operator store, so a workspace path can never
/// enter the alias table.
pub fn find(id: &str) -> Option<&'static Harness> {
    HARNESSES.iter().find(|harness| harness.id == id)
}

/// The first native executable candidate that exists on this host.
///
/// Host-side session listing needs the real executable, not the path the
/// profile grants: the listing runs outside the sandbox and only reads harness
/// session metadata.
pub fn first_existing_exe(harness: &Harness, host: &dyn HostProbe) -> Option<PathBuf> {
    first_file(harness.exe_candidates, host)
}

/// The verdict `setup` reports. A boolean would hide the two failure modes this
/// check exists to distinguish: a shim that cannot be a PE workload, and an
/// executable the profile cannot see.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Nothing found: neither a native executable nor a shell shim.
    Absent,
    /// Only a `.cmd`/`.ps1` shim exists. `visible` says whether the profile
    /// grants the shim (and therefore its target) at all.
    ShimOnly { visible: bool },
    /// A native executable exists but the profile denies or does not grant it.
    NotGranted { denied: bool },
    /// A native executable exists and is visible. `by_name` says whether its
    /// directory is on `PATH`, i.e. whether `-- opencode` can resolve it.
    Runnable { by_name: bool },
    /// The harness's profile cannot be loaded (absent, unparsable, or a broken
    /// `extends` parent), so no grant question can be answered. `detect` never
    /// returns this: it is a property of the profile store, decided in
    /// [`reports`]. Separate from `NotGranted` on purpose - that verdict asserts
    /// a grant gap, and a machine with no profile store has not got one.
    ProfileUnusable,
}

impl Verdict {
    pub fn is_runnable(self) -> bool {
        matches!(self, Self::Runnable { .. })
    }
}

/// What the detector found for one harness, independent of how it is printed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub verdict: Verdict,
    pub exe: Option<PathBuf>,
    pub shim: Option<PathBuf>,
    /// The directory to suggest granting: the executable's or shim's parent.
    pub grant_hint: Option<PathBuf>,
}

/// The host reads the detector needs, injected so tests never touch the real
/// filesystem or environment.
pub trait HostProbe {
    fn var(&self, name: &str) -> Option<PathBuf>;
    fn is_file(&self, path: &Path) -> bool;
}

/// The real host. `PATH` here is the invoking shell's; the child re-resolves
/// with the user profile environment (see the module docs).
pub struct RealHost;

impl HostProbe for RealHost {
    fn var(&self, name: &str) -> Option<PathBuf> {
        std::env::var_os(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    }

    fn is_file(&self, path: &Path) -> bool {
        path.is_file()
    }
}

/// Why a harness's profile cannot be used. The two causes need different
/// instructions, and the loader's message alone cannot separate them: a store
/// that holds no `<name>.json` is `Missing`, anything else (unparsable file,
/// unloadable `extends` parent, missing `$JAVA_HOME`) is `Broken`.
enum ProfileFault {
    Missing,
    Broken(String),
}

/// The profile's filesystem slice, as the detector consumes it. A profile that
/// cannot be loaded is not fatal here: the report says why and skips the grant
/// question entirely.
struct Grants {
    allow: Vec<PathBuf>,
    read_only: Vec<PathBuf>,
    deny: Vec<PathBuf>,
    fault: Option<ProfileFault>,
}

fn grants_for(profile: &str, cwd: &Path) -> Grants {
    match crate::profile::load_and_resolve(profile, cwd) {
        Ok(resolved) => Grants {
            allow: resolved.filesystem.allow,
            read_only: resolved.filesystem.read_only,
            deny: resolved.filesystem.deny,
            fault: None,
        },
        Err(e) => Grants {
            allow: Vec::new(),
            read_only: Vec::new(),
            deny: Vec::new(),
            // `profile` is a bare name from the manifest, so the store file is
            // the only thing that can be missing "by name". Anything else that
            // fails is a file that exists and cannot be used.
            fault: Some(if crate::profile::profile_file(profile).is_file() {
                ProfileFault::Broken(e.to_string())
            } else {
                ProfileFault::Missing
            }),
        },
    }
}

/// One printed verdict. `headline` is the one-line status; `remedy` is the
/// actionable second line, omitted when nothing needs fixing.
pub struct Report {
    pub id: &'static str,
    pub name: &'static str,
    pub verdict: Verdict,
    pub headline: String,
    pub remedy: Option<String>,
}

impl Report {
    pub fn is_runnable(&self) -> bool {
        self.verdict.is_runnable()
    }
}

/// Detect every curated harness against the profiles it ships with.
///
/// A profile that cannot be loaded short-circuits the whole detection: the
/// verdict is `ProfileUnusable`, and the headline carries the cause, because
/// `--require` prints nothing but the headline.
pub fn reports(cwd: &Path) -> Vec<Report> {
    let host = RealHost;
    HARNESSES
        .iter()
        .map(|harness| {
            let profile = grants_for(harness.profile, cwd);
            if let Some(fault) = profile.fault.as_ref() {
                let (verdict, headline, remedy) = profile_or_install(harness, &host, fault);
                return Report {
                    id: harness.id,
                    name: harness.name,
                    verdict,
                    headline,
                    remedy,
                };
            }
            let mut grants = profile.allow.clone();
            grants.extend(profile.read_only.iter().cloned());
            let detection = detect(harness, &host, &grants, &profile.deny);
            let (headline, remedy) = render(harness, &detection);
            Report {
                id: harness.id,
                name: harness.name,
                verdict: detection.verdict,
                headline,
                remedy,
            }
        })
        .collect()
}

/// Which instruction comes first when the profile cannot be used.
///
/// A machine that has not installed the harness gets the install hint: telling
/// it to author a profile for a program that is not there is not an instruction
/// anyone can act on. Once something is found, the profile is the blocker, and
/// the grant question cannot be asked at all - which is why detection here runs
/// with no grants and only its `Absent` answer is used.
fn profile_or_install(
    harness: &Harness,
    host: &dyn HostProbe,
    fault: &ProfileFault,
) -> (Verdict, String, Option<String>) {
    let existence = detect(harness, host, &[], &[]);
    if matches!(existence.verdict, Verdict::Absent) {
        let (headline, remedy) = render(harness, &existence);
        return (Verdict::Absent, headline, remedy);
    }
    let (headline, remedy) = unusable_profile(harness, fault);
    (Verdict::ProfileUnusable, headline, remedy)
}

/// Say why the profile cannot be used, and what to do about it.
///
/// The two causes get different instructions: a missing file is created from the
/// shipped one when the repository has one, and authored from scratch when it
/// does not; a file that exists but will not load is fixed, never recreated
/// blind. Telling an operator to "create" a file that is already there, or to
/// copy one this build does not ship, are the two misleading instructions this
/// function exists to avoid.
fn unusable_profile(harness: &Harness, fault: &ProfileFault) -> (String, Option<String>) {
    let name = harness.profile;
    let store = crate::profile::profile_store_dir().display().to_string();
    let file = crate::profile::profile_file(name).display().to_string();
    match fault {
        ProfileFault::Missing => match harness.shipped {
            Some(rel) => (
                format!("no profile `{name}` in {store} — copy the shipped `{rel}` there"),
                None,
            ),
            None => (
                format!("no profile `{name}` in {store} — this build ships none; author it"),
                Some(format!(
                    "start from the shipped `profiles\\opencode.json`, grant the harness directory \
                     in `read_only`, and keep it out of `deny`: `saife run --profile {name}` cannot \
                     start without the file"
                )),
            ),
        },
        ProfileFault::Broken(error) => (
            format!("profile `{name}` could not be loaded: {error}"),
            Some(match harness.shipped {
                Some(rel) => format!("fix `{file}`, or delete it and copy the shipped `{rel}` there"),
                None => format!(
                    "fix `{file}`: make it valid JSON and check that every `extends` parent exists"
                ),
            }),
        ),
    }
}

/// `--require`: a named harness must be runnable, or the command fails. Unknown
/// ids are refused rather than ignored, so a typo cannot pass silently.
pub fn require(reports: &[Report], required: &[String]) -> Result<()> {
    for id in required {
        let Some(report) = reports
            .iter()
            .find(|report| report.id.eq_ignore_ascii_case(id))
        else {
            let known = HARNESSES
                .iter()
                .map(|harness| harness.id)
                .collect::<Vec<_>>()
                .join(", ");
            bail!("unknown harness `{id}` in --require (known: {known})");
        };
        if !report.is_runnable() {
            bail!(
                "harness `{id}` is not runnable in a saife session: {}",
                report.headline
            );
        }
    }
    Ok(())
}

/// The pure detector.
///
/// Every existing native executable is considered, not just the first: a machine
/// can carry two installs (an old one the profile denies or cannot see, a new one
/// it grants), and reporting the first as the state of the harness sent the
/// operator to fix a path that a working install already satisfied. The first
/// *granted* candidate wins; when none is granted, the first existing one is
/// diagnosed, because that is the one a bare name is most likely to resolve to.
pub fn detect(
    harness: &Harness,
    host: &dyn HostProbe,
    grants: &[PathBuf],
    denies: &[PathBuf],
) -> Detection {
    let existing = harness
        .exe_candidates
        .iter()
        .filter_map(|candidate| candidate.resolve(host))
        .filter(|path| host.is_file(path))
        .collect::<Vec<_>>();
    let denied = |path: &Path| denies.iter().any(|deny| covered(path, deny));
    let granted = |path: &Path| grants.iter().any(|grant| covered(path, grant));

    if let Some(exe) = existing
        .iter()
        .find(|path| !denied(path) && granted(path))
        .cloned()
    {
        let by_name = on_path(&exe, host);
        return Detection {
            verdict: Verdict::Runnable { by_name },
            exe: Some(exe),
            shim: None,
            grant_hint: None,
        };
    }

    if let Some(exe) = existing.first().cloned() {
        return Detection {
            verdict: Verdict::NotGranted {
                denied: denied(&exe),
            },
            grant_hint: exe.parent().map(Path::to_path_buf),
            exe: Some(exe),
            shim: None,
        };
    }

    if let Some(shim) = first_file(harness.shim_candidates, host) {
        let visible = grants.iter().any(|grant| covered(&shim, grant))
            && !denies.iter().any(|deny| covered(&shim, deny));
        return Detection {
            verdict: Verdict::ShimOnly { visible },
            grant_hint: shim.parent().map(Path::to_path_buf),
            exe: None,
            shim: Some(shim),
        };
    }

    Detection {
        verdict: Verdict::Absent,
        exe: None,
        shim: None,
        grant_hint: None,
    }
}

fn first_file(candidates: &[Candidate], host: &dyn HostProbe) -> Option<PathBuf> {
    candidates.iter().find_map(|candidate| {
        let path = candidate.resolve(host)?;
        host.is_file(&path).then_some(path)
    })
}

impl Candidate {
    fn resolve(&self, host: &dyn HostProbe) -> Option<PathBuf> {
        let base = host.var(self.base)?;
        Some(join_rel(&base, self.rel))
    }
}

/// Join a manifest-relative path segment by segment, so the same manifest works
/// with `/` and `\` spellings and on the test's synthetic paths.
fn join_rel(base: &Path, rel: &str) -> PathBuf {
    rel.split(['\\', '/'])
        .filter(|segment| !segment.is_empty())
        .fold(base.to_path_buf(), |path, segment| path.join(segment))
}

/// Is `path` inside `root` (or equal to it)? Segment-aware on the shared Win32
/// path key, so `C:\work2` is not covered by `C:\work`.
fn covered(path: &Path, root: &Path) -> bool {
    let path = path_key(&path.to_string_lossy());
    let root = path_key(&root.to_string_lossy());
    !root.is_empty()
        && (path == root
            || path
                .strip_prefix(root.as_str())
                .is_some_and(|rest| rest.starts_with('\\')))
}

/// Is the executable's directory one of the `PATH` entries? Only the directory
/// itself counts; a nested target of an npm shim is not resolved by name.
fn on_path(exe: &Path, host: &dyn HostProbe) -> bool {
    let Some(dir) = exe.parent() else {
        return false;
    };
    let Some(path) = host.var("PATH") else {
        return false;
    };
    let dir = path_key(&dir.to_string_lossy());
    std::env::split_paths(&path)
        .filter(|entry| !entry.as_os_str().is_empty())
        .any(|entry| path_entry_key(entry.as_os_str()) == dir)
}

/// A `PATH` entry's comparison key.
///
/// A quoted entry is legal (`"C:\Program Files\x"`) and the loader strips the
/// quotes before it searches, so this comparison must strip them too — else the
/// executable's own directory reads as "not on PATH" and the report sends the
/// operator to add a directory that is already there.
fn path_entry_key(entry: &std::ffi::OsStr) -> String {
    let raw = entry.to_string_lossy();
    path_key(raw.trim_matches('"'))
}

fn render(harness: &Harness, detection: &Detection) -> (String, Option<String>) {
    let exe = detection.exe.as_deref().map(display);
    let shim = detection.shim.as_deref().map(display);
    let hint = detection.grant_hint.as_deref().map(display);

    match detection.verdict {
        Verdict::Runnable { by_name: true } => (
            format!(
                "runnable — {} (bare name resolves)",
                exe.as_deref().unwrap_or("the installed executable")
            ),
            None,
        ),
        Verdict::Runnable { by_name: false } => (
            format!(
                "runnable by path only — {} (its directory is not on PATH)",
                exe.as_deref().unwrap_or("the installed executable")
            ),
            Some(
                "use the absolute path, or add that directory to PATH; a bare name fails \
                 with 0x80070002"
                    .to_string(),
            ),
        ),
        Verdict::NotGranted { denied } => {
            let why = if denied {
                "the profile denies it"
            } else {
                "the profile does not grant it"
            };
            let headline = format!(
                "installed — {} but {why}",
                exe.as_deref().unwrap_or("the installed executable")
            );
            let remedy = match hint.as_deref() {
                Some(dir) => grant_remedy(harness, dir),
                None => format!(
                    "add a read-only grant for the harness directory to profile `{}`",
                    harness.profile
                ),
            };
            (headline, Some(remedy))
        }
        Verdict::ShimOnly { visible } => {
            let shim = shim.as_deref().unwrap_or("the shell shim");
            let headline = if visible {
                format!("shim only — {shim} is a shell shim, not a PE image")
            } else {
                format!("shim only — {shim} is a shell shim (and the profile does not grant it)")
            };
            let remedy = if visible {
                format!("install the official build, or run `cmd /c \"{shim}\"`")
            } else {
                match hint.as_deref() {
                    Some(dir) => format!(
                        "{} Then run `cmd /c \"{shim}\"` (or install the official build)",
                        grant_remedy(harness, dir)
                    ),
                    None => format!("install the official build, or run `cmd /c \"{shim}\"`"),
                }
            };
            (headline, Some(remedy))
        }
        Verdict::Absent => (
            "not detected".to_string(),
            Some(format!("install: {}", harness.install_hint)),
        ),
        // `reports` answers this verdict before any detection runs, so `render`
        // never sees it. The arm exists so the match stays total, and its text is
        // still true if that ever changes.
        Verdict::ProfileUnusable => (
            format!(
                "profile `{}` cannot be loaded — see the profile store",
                harness.profile
            ),
            None,
        ),
    }
}

/// The one grant instruction, shared by the not-granted and the shim case.
///
/// A profile that cannot be loaded never reaches here: `reports` answers
/// `ProfileUnusable` before any grant question is asked, which is why there is no
/// "create the profile instead" variant any more.
fn grant_remedy(harness: &Harness, dir: &str) -> String {
    // The snippet is JSON: a Windows path's backslashes must be doubled there.
    let json = dir.replace('\\', "\\\\");
    format!(
        "add `\"read_only\": [\"{json}\"]` to profile `{}`, or pass `--allow \"{dir}\":read`",
        harness.profile
    )
}

fn display(path: &Path) -> String {
    path.display().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    const HOME: &str = r"C:\Users\u";
    const BIN: &str = r"C:\Users\u\.local\bin";
    const EXE: &str = r"C:\Users\u\.local\bin\opencode.exe";
    const APPDATA: &str = r"C:\Users\u\AppData\Roaming";
    const NPM_ROOT: &str = r"C:\Users\u\AppData\Roaming\npm";
    const SHIM: &str = r"C:\Users\u\AppData\Roaming\npm\opencode.cmd";

    #[derive(Default)]
    struct FakeHost {
        vars: BTreeMap<String, PathBuf>,
        files: BTreeSet<PathBuf>,
    }

    impl HostProbe for FakeHost {
        fn var(&self, name: &str) -> Option<PathBuf> {
            self.vars.get(name).cloned()
        }

        fn is_file(&self, path: &Path) -> bool {
            self.files.contains(path)
        }
    }

    fn native_host(path: &str) -> FakeHost {
        let mut host = FakeHost::default();
        host.vars.insert("USERPROFILE".into(), PathBuf::from(HOME));
        host.vars.insert("PATH".into(), PathBuf::from(path));
        host.files.insert(PathBuf::from(EXE));
        host
    }

    fn shim_host() -> FakeHost {
        let mut host = FakeHost::default();
        host.vars.insert("APPDATA".into(), PathBuf::from(APPDATA));
        host.files.insert(PathBuf::from(SHIM));
        host
    }

    fn opencode() -> &'static Harness {
        HARNESSES
            .iter()
            .find(|harness| harness.id == "opencode")
            .expect("the manifest carries opencode")
    }

    fn detect_with(host: &FakeHost, grants: &[&str], denies: &[&str]) -> Detection {
        let grants = grants.iter().map(PathBuf::from).collect::<Vec<_>>();
        let denies = denies.iter().map(PathBuf::from).collect::<Vec<_>>();
        detect(opencode(), host, &grants, &denies)
    }

    #[test]
    fn nothing_found_is_absent_and_names_the_official_channel() {
        let host = FakeHost::default();
        let detection = detect_with(&host, &[], &[]);
        assert_eq!(detection.verdict, Verdict::Absent);
        let (headline, remedy) = render(opencode(), &detection);
        assert!(headline.contains("not detected"), "{headline}");
        assert!(
            remedy.unwrap().contains("install:"),
            "an absent harness must say where to get it"
        );
    }

    #[test]
    fn a_native_exe_on_path_is_runnable_by_name() {
        let host = native_host(BIN);
        let detection = detect_with(&host, &[HOME], &[]);
        assert_eq!(detection.verdict, Verdict::Runnable { by_name: true });
        let (headline, remedy) = render(opencode(), &detection);
        assert!(headline.contains("bare name resolves"), "{headline}");
        assert!(remedy.is_none(), "nothing needs fixing");
    }

    /// The npm-installed shape this report was built for: the exe is visible but
    /// lives below `node_modules`, so a bare name does not resolve.
    #[test]
    fn a_granted_exe_off_path_is_runnable_by_path_only() {
        let host = native_host(r"C:\Windows\System32");
        let detection = detect_with(&host, &[HOME], &[]);
        assert_eq!(detection.verdict, Verdict::Runnable { by_name: false });
        let (headline, remedy) = render(opencode(), &detection);
        assert!(headline.contains("directory is not on PATH"), "{headline}");
        assert!(remedy.unwrap().contains("0x80070002"));
    }

    /// The manifest's npm candidate is the target the shim runs, not a file on
    /// `PATH`: `%APPDATA%\npm` is granted, the nested `bin` directory is not on
    /// `PATH`, and the verdict must say so.
    #[test]
    fn the_npm_nested_exe_is_detected_but_not_on_path() {
        let mut host = FakeHost::default();
        host.vars.insert("APPDATA".into(), PathBuf::from(APPDATA));
        host.vars
            .insert("PATH".into(), PathBuf::from(r"C:\Windows"));
        host.files.insert(
            PathBuf::from(APPDATA)
                .join("npm")
                .join("node_modules")
                .join("@opencode")
                .join("cli")
                .join("bin")
                .join("opencode.exe"),
        );
        let detection = detect_with(&host, &[NPM_ROOT], &[]);
        assert_eq!(detection.verdict, Verdict::Runnable { by_name: false });
    }

    /// `PATH` is a list, and the comparison is the same case-insensitive one the
    /// grants use.
    #[test]
    fn on_path_searches_every_entry_case_insensitively() {
        let mut host = FakeHost::default();
        host.vars.insert(
            "PATH".into(),
            PathBuf::from(r"C:\Windows;C:\USERS\U\.LOCAL\BIN"),
        );
        host.vars.insert("USERPROFILE".into(), PathBuf::from(HOME));
        host.files.insert(PathBuf::from(EXE));
        let detection = detect_with(&host, &[HOME], &[]);
        assert_eq!(detection.verdict, Verdict::Runnable { by_name: true });
    }

    #[test]
    fn an_ungranted_exe_names_the_read_only_grant() {
        let host = native_host(BIN);
        let detection = detect_with(&host, &[], &[]);
        assert_eq!(detection.verdict, Verdict::NotGranted { denied: false });
        let (headline, remedy) = render(opencode(), &detection);
        assert!(headline.contains("does not grant it"), "{headline}");
        let remedy = remedy.unwrap();
        assert!(remedy.contains("read_only"), "{remedy}");
        assert!(remedy.contains(r"C:\\Users\\u\\.local\\bin"), "{remedy}");
    }

    #[test]
    fn a_profile_deny_wins_over_a_grant() {
        let host = native_host(BIN);
        let detection = detect_with(&host, &[HOME], &[BIN]);
        assert_eq!(detection.verdict, Verdict::NotGranted { denied: true });
        let (headline, _) = render(opencode(), &detection);
        assert!(headline.contains("denies it"), "{headline}");
    }

    #[test]
    fn an_npm_shim_is_shim_only_not_launchable() {
        let host = shim_host();
        let detection = detect_with(&host, &[NPM_ROOT], &[]);
        assert_eq!(detection.verdict, Verdict::ShimOnly { visible: true });
        let (headline, remedy) = render(opencode(), &detection);
        assert!(headline.contains("not a PE image"), "{headline}");
        assert!(remedy.unwrap().contains("cmd /c"));
    }

    #[test]
    fn a_shim_the_profile_cannot_see_also_names_the_grant() {
        let host = shim_host();
        let detection = detect_with(&host, &[], &[]);
        assert_eq!(detection.verdict, Verdict::ShimOnly { visible: false });
        let (_, remedy) = render(opencode(), &detection);
        let remedy = remedy.unwrap();
        assert!(remedy.contains("read_only"), "{remedy}");
        assert!(remedy.contains("cmd /c"), "{remedy}");
    }

    /// Boundary of the grant comparison: a sibling sharing a prefix is not
    /// covered, case/separators do not matter, and a parent covers a child.
    #[test]
    fn grant_coverage_is_segment_aware() {
        assert!(!covered(
            Path::new(r"C:\Users\u\app\opencode.exe"),
            Path::new(r"C:\Users\u\ap")
        ));
        assert!(covered(
            Path::new(r"C:\Users\u\app\opencode.exe"),
            Path::new(r"C:\Users\u\app")
        ));
        assert!(covered(
            Path::new(r"C:\Users\u\app\opencode.exe"),
            Path::new(r"C:\Users\u")
        ));
        assert!(covered(
            Path::new(r"C:\Users\U\APP\OPENCODE.EXE"),
            Path::new(r"c:/users/u/app")
        ));
    }

    /// The manifest is data: a duplicate id or a non-PE "executable" would make
    /// the report lie, so both are pinned.
    #[test]
    fn the_manifest_is_well_formed() {
        let mut ids = BTreeSet::new();
        for harness in HARNESSES {
            assert!(
                ids.insert(harness.id),
                "duplicate harness id {}",
                harness.id
            );
            assert!(
                !harness.exe_candidates.is_empty(),
                "{} has no exe candidates",
                harness.id
            );
            for candidate in harness.exe_candidates {
                assert!(
                    candidate.rel.to_ascii_lowercase().ends_with(".exe"),
                    "{}: an exe candidate must be a PE image: {}",
                    harness.id,
                    candidate.rel
                );
            }
            for candidate in harness.shim_candidates {
                assert!(
                    !candidate.rel.to_ascii_lowercase().ends_with(".exe"),
                    "{}: a shim candidate must not claim to be an exe: {}",
                    harness.id,
                    candidate.rel
                );
            }
        }
        assert!(ids.contains("opencode"));
        assert!(ids.contains("claude"));
    }

    fn report(id: &'static str, verdict: Verdict) -> Report {
        Report {
            id,
            name: id,
            verdict,
            headline: String::new(),
            remedy: None,
        }
    }

    #[test]
    fn require_accepts_a_runnable_harness() {
        let reports = [report("opencode", Verdict::Runnable { by_name: false })];
        require(&reports, &["opencode".to_string()]).expect("runnable by path satisfies the gate");
    }

    #[test]
    fn require_refuses_a_harness_that_is_not_runnable() {
        let reports = [report("opencode", Verdict::Absent)];
        let error = require(&reports, &["opencode".to_string()]).unwrap_err();
        assert!(error.to_string().contains("not runnable"), "{error}");
    }

    #[test]
    fn require_refuses_an_unknown_id_instead_of_ignoring_it() {
        let reports = [report("opencode", Verdict::Runnable { by_name: true })];
        let error = require(&reports, &["opencod".to_string()]).unwrap_err();
        assert!(error.to_string().contains("unknown harness"), "{error}");
    }

    /// A machine can carry two installs. The denied one must not mask the
    /// granted one: before this, the first existing candidate decided the verdict
    /// and a working install was reported as a grant gap.
    #[test]
    fn the_first_granted_candidate_wins_over_a_denied_one() {
        let nested = PathBuf::from(APPDATA)
            .join("npm")
            .join("node_modules")
            .join("@opencode")
            .join("cli")
            .join("bin")
            .join("opencode.exe");
        let mut host = FakeHost::default();
        host.vars.insert("USERPROFILE".into(), PathBuf::from(HOME));
        host.vars.insert("APPDATA".into(), PathBuf::from(APPDATA));
        host.vars
            .insert("PATH".into(), PathBuf::from(r"C:\Windows"));
        host.files.insert(PathBuf::from(EXE));
        host.files.insert(nested.clone());

        let detection = detect_with(&host, &[NPM_ROOT], &[BIN]);
        assert_eq!(
            detection.verdict,
            Verdict::Runnable { by_name: false },
            "the granted install is the answer, even when an earlier one is denied"
        );
        assert_eq!(detection.exe.as_deref(), Some(nested.as_path()));

        // With neither granted, the first existing one is still the diagnosis.
        let detection = detect_with(&host, &[], &[]);
        assert_eq!(detection.verdict, Verdict::NotGranted { denied: false });
        assert_eq!(detection.exe.as_deref(), Some(Path::new(EXE)));
    }

    /// Windows strips one pair of quotes from a `PATH` entry before it searches,
    /// so the report must strip them too.
    #[test]
    fn a_quoted_path_entry_still_matches() {
        let mut host = native_host(r"C:\Windows");
        host.vars.insert(
            "PATH".into(),
            PathBuf::from(format!(r#""C:\Windows";"{BIN}""#)),
        );
        let detection = detect_with(&host, &[HOME], &[]);
        assert_eq!(detection.verdict, Verdict::Runnable { by_name: true });
    }

    /// The verdict a fresh machine hits: no profile store at all. It must not
    /// claim a grant gap, and it must say what to copy.
    #[test]
    fn a_missing_profile_is_its_own_verdict_and_not_a_grant_gap() {
        assert!(!Verdict::ProfileUnusable.is_runnable());
        let (headline, remedy) = unusable_profile(opencode(), &ProfileFault::Missing);
        assert!(headline.contains("no profile `opencode`"), "{headline}");
        assert!(
            headline.contains(r"profiles\opencode.json"),
            "a shipped profile must be named for copying: {headline}"
        );
        assert!(
            !headline.contains("grant") && remedy.is_none(),
            "a missing profile is not a grant gap: {headline}"
        );
    }

    /// `claude-code` ships no profile, so the report must say "author it" instead
    /// of pointing at a file this build does not have.
    #[test]
    fn a_harness_without_a_shipped_profile_says_to_author_one() {
        let claude = HARNESSES
            .iter()
            .find(|harness| harness.id == "claude")
            .expect("the manifest carries claude");
        let (headline, remedy) = unusable_profile(claude, &ProfileFault::Missing);
        assert!(headline.contains("ships none"), "{headline}");
        let remedy = remedy.expect("authoring a policy needs a starting point");
        assert!(
            remedy.contains("opencode"),
            "names a starting point: {remedy}"
        );
        assert!(
            !remedy.contains(r"claude-code.json` there"),
            "must not tell the operator to copy a profile that is not shipped: {remedy}"
        );
    }

    /// A profile that exists but will not load is repaired, never recreated: the
    /// file may carry grants the operator cannot reconstruct.
    #[test]
    fn a_broken_profile_names_the_error_and_the_file_to_fix() {
        let (headline, remedy) =
            unusable_profile(opencode(), &ProfileFault::Broken("parse profile x".into()));
        assert!(headline.contains("could not be loaded"), "{headline}");
        assert!(
            headline.contains("parse profile x"),
            "carries the cause: {headline}"
        );
        let remedy = remedy.expect("a broken file needs an instruction");
        assert!(remedy.contains("fix"), "{remedy}");
        assert!(remedy.contains("opencode.json"), "{remedy}");
        assert!(!remedy.starts_with("create"), "{remedy}");
    }

    /// `--require` prints the headline only, so the cause has to be in it.
    #[test]
    fn require_carries_the_profile_cause_into_the_failure() {
        let reports = [Report {
            id: "opencode",
            name: "opencode",
            verdict: Verdict::ProfileUnusable,
            headline: "no profile `opencode` in C:\\store".to_string(),
            remedy: None,
        }];
        let error = require(&reports, &["opencode".to_string()]).unwrap_err();
        assert!(
            error.to_string().contains("no profile `opencode`"),
            "{error}"
        );
    }

    /// Nothing installed: install first. The profile matters only once there is
    /// something to launch.
    #[test]
    fn a_fault_does_not_hide_the_install_hint_on_an_empty_machine() {
        let empty = FakeHost::default();
        let (verdict, headline, _) = profile_or_install(opencode(), &empty, &ProfileFault::Missing);
        assert_eq!(verdict, Verdict::Absent);
        assert!(headline.contains("not detected"), "{headline}");

        let installed = native_host(BIN);
        let (verdict, headline, _) =
            profile_or_install(opencode(), &installed, &ProfileFault::Missing);
        assert_eq!(verdict, Verdict::ProfileUnusable);
        assert!(headline.contains("no profile"), "{headline}");
    }

    /// A `shipped` path that does not exist would tell the operator to copy a file
    /// this build has not got.
    #[test]
    fn every_shipped_profile_path_exists_in_the_repository() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        for harness in HARNESSES {
            if let Some(rel) = harness.shipped {
                let path = root.join(rel);
                assert!(
                    path.is_file(),
                    "{} ships `{rel}`, which is not there ({})",
                    harness.id,
                    path.display()
                );
            }
        }
    }
}
