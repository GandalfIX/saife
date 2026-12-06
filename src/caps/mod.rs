//! The capability oracle: what the policy says about one operation, asked
//! cheaply and answered without touching the filesystem.
//!
//! `saife run` installs this as a local facade mount, so any tool inside the
//! session can ask two questions: what is this session granted (`GET /`), and
//! may I read, write or execute this one path (`GET /check?path=…&mode=…`). The
//! answer is computed from the resolved inputs BOTH backends enforce - not from
//! a re-parse of the profile - so a `--allow` flag is reflected and an old
//! snapshot cannot disagree with the session it describes.
//!
//! Three properties are deliberate, and each one has a test:
//!
//! * **Three values, not a boolean.** `granted`; `denied` (a rule names this
//!   path, so do not ask for a grant); `unlisted` (no rule mentions it: Windows
//!   default-denies, but the machine's own ALL APPLICATION PACKAGES ACEs may
//!   still permit a read). Collapsing the last two loses the only sentence an
//!   agent can act on.
//! * **No deny names, ever.** A denial is reported as a class
//!   (`credential_store`, `credential_tool`, `control_plane`, `policy_deny`).
//!   The deny list is an index of where the secrets are, and this answer travels
//!   into an agent's transcript, which leaves the machine.
//! * **The path is never opened.** A stat would turn the oracle into an
//!   existence probe with better ergonomics than `dir`, so the answer for a
//!   path that does not exist is identical to the answer for one that does.
//!
//! What it deliberately does not do: enumerate, recurse, or enforce. The OS
//! verdict wins; this describes the rules that produced the session.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::plugin::{FacadeRegistry, LocalFacade, LocalMount, LocalReply, Operation};
use crate::profile::FilesystemSlice;

/// The mount label: `http://caps.sandbox.invalid/`.
pub const MOUNT: &str = "caps";

/// The session card.
const CARD_PATH: &str = "/";

/// One verdict.
const CHECK_PATH: &str = "/check";

/// The class a deny rule belongs to. Short on purpose: it is the only thing the
/// oracle ever says about a path the workload may not use.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DenyClass {
    /// A store a private key or a live token lives in (`.ssh`, `.aws`, …).
    CredentialStore,
    /// A tool credential a profile can legitimately expose by label.
    CredentialTool,
    /// The supervisor's own state: the plugin manifests whose commands run
    /// host-side, the learned policy, the audit chain, the signing key.
    ControlPlane,
    /// A path the operator or the machine policy denied explicitly.
    PolicyDeny,
}

impl DenyClass {
    fn token(self) -> &'static str {
        match self {
            DenyClass::CredentialStore => "credential_store",
            DenyClass::CredentialTool => "credential_tool",
            DenyClass::ControlPlane => "control_plane",
            DenyClass::PolicyDeny => "policy_deny",
        }
    }
}

#[derive(Clone, Debug)]
struct DenyRule {
    path: PathBuf,
    class: DenyClass,
}

/// The three modes an answer covers.
///
/// `exec` is separate from `read` because a caller asks about running a binary,
/// not about reading its bytes, and both grant masks (RWX and RX) carry
/// `FILE_GENERIC_EXECUTE` - so the two happen to answer alike today, which is
/// the backend's rule and not something to hide behind one mode name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Read,
    Write,
    Exec,
}

impl Mode {
    fn parse(text: &str) -> Option<Self> {
        match text.to_ascii_lowercase().as_str() {
            "read" => Some(Mode::Read),
            "write" => Some(Mode::Write),
            "exec" | "execute" => Some(Mode::Exec),
            _ => None,
        }
    }

    fn token(self) -> &'static str {
        match self {
            Mode::Read => "read",
            Mode::Write => "write",
            Mode::Exec => "exec",
        }
    }
}

/// The network half of the card. The egress allow-list is not a secret from the
/// workload: the workload is the thing the list exists to constrain.
#[derive(Clone, Debug)]
struct NetSummary {
    blocked: bool,
    allow: Vec<String>,
    prompt: bool,
}

/// One session's policy, as the oracle sees it.
pub struct Policy {
    sid: String,
    backend: &'static str,
    write: Vec<PathBuf>,
    read: Vec<PathBuf>,
    denies: Vec<DenyRule>,
    net: NetSummary,
    workload_timeout_secs: u32,
}

impl Policy {
    /// Resolve the oracle's view from the same inputs the backend receives.
    ///
    /// Built once in `run_inner`, beside `SessionRequest`, so the two backends
    /// register the same object: a per-backend construction would let the card
    /// describe a policy the other backend does not apply.
    pub fn for_session(
        backend: &'static str,
        sid: &str,
        cwd: &Path,
        fs: &FilesystemSlice,
        exposed: &[String],
        net: &crate::net::NetworkConfig,
        workload_timeout_secs: u32,
    ) -> anyhow::Result<Self> {
        let mut write = fs.allow.clone();
        // The migration's own asymmetry, stated here instead of left to be
        // discovered: the mxc backend writes the workspace as a read-write path
        // for every launch (`filesystem_policy` prepends `cwd`), while the
        // AppContainer backend grants it only with `--allow-cwd`. An oracle that
        // reported the profile alone would tell an unpriviliged mxc session it
        // cannot write the directory it is standing in.
        if backend == "mxc" && !write.iter().any(|p| p == cwd) {
            write.push(cwd.to_path_buf());
        }
        let read = fs.read_only.clone();

        let mut denies = Vec::new();
        for deny in crate::profile::credential_denies() {
            if exposed.iter().any(|label| label.as_str() == deny.label) {
                continue;
            }
            // The two `.saife` trees are the supervisor's control plane; the
            // rest are credential stores. The distinction matters to the reader:
            // a store cannot be exposed, a control-plane tree is never even
            // offered (`--expose-credential` refuses it by name).
            let class = match deny.class {
                crate::profile::CredentialClass::Secret if deny.label.starts_with("saife") => {
                    DenyClass::ControlPlane
                }
                crate::profile::CredentialClass::Secret => DenyClass::CredentialStore,
                crate::profile::CredentialClass::ToolCredential => DenyClass::CredentialTool,
            };
            denies.push(DenyRule {
                path: deny.path,
                class,
            });
        }
        for path in &fs.deny {
            denies.push(DenyRule {
                path: path.clone(),
                class: DenyClass::PolicyDeny,
            });
        }
        let effective = crate::profile::effective_denies(exposed)?;
        for path in effective
            .policy
            .dirs
            .iter()
            .chain(effective.policy.files.iter())
        {
            denies.push(DenyRule {
                path: path.clone(),
                class: DenyClass::PolicyDeny,
            });
        }

        let net = match net {
            crate::net::NetworkConfig::Blocked => NetSummary {
                blocked: true,
                allow: Vec::new(),
                prompt: false,
            },
            crate::net::NetworkConfig::Allow {
                allow_domain,
                prompt_enabled,
                ..
            } => NetSummary {
                blocked: false,
                allow: allow_domain.clone(),
                prompt: *prompt_enabled,
            },
        };

        Ok(Self {
            sid: sid.to_string(),
            backend,
            write,
            read,
            denies,
            net,
            workload_timeout_secs,
        })
    }

    /// Publish the mount on a session's registry.
    ///
    /// The registry insert cannot fail for a duplicate unless something else
    /// already claimed `caps` - in which case the session must refuse rather
    /// than pick a winner, which is what the caller does with the error.
    pub fn install(facade: &FacadeRegistry, policy: Arc<Policy>) -> anyhow::Result<()> {
        let operations = vec![
            Operation {
                method: "GET".to_string(),
                path: CARD_PATH.to_string(),
            },
            Operation {
                method: "GET".to_string(),
                path: CHECK_PATH.to_string(),
            },
        ];
        facade.insert_local(LocalMount::new(MOUNT, operations, Arc::new(Handle(policy))))
    }

    fn answer(&self, method: &str, origin_form: &str) -> LocalReply {
        // The proxy's declaration check already refused every undeclared pair;
        // this is the handler's own belt-and-braces, and it answers the same
        // token so a caller cannot learn two vocabularies.
        if !method.eq_ignore_ascii_case("GET") {
            return LocalReply::bad_request(undeclared().to_string());
        }
        let (path, query) = origin_form.split_once('?').unwrap_or((origin_form, ""));
        match path {
            CARD_PATH => LocalReply::ok_json(self.card()),
            CHECK_PATH => self.check(query),
            _ => LocalReply::not_found(undeclared().to_string()),
        }
    }

    fn check(&self, query: &str) -> LocalReply {
        let params = query_params(query);
        let Some(raw_path) = params
            .iter()
            .find(|(key, _)| key == "path")
            .map(|(_, value)| value.clone())
        else {
            return LocalReply::bad_request(error_body("path_missing", None));
        };
        let Some(mode) = params
            .iter()
            .find(|(key, _)| key == "mode")
            .and_then(|(_, value)| Mode::parse(value))
        else {
            return LocalReply::bad_request(error_body("mode_invalid", None));
        };
        let path = Path::new(&raw_path);
        // An absolute path only: a relative one has no meaning outside the
        // workload's own working directory, and answering it would be a guess.
        if !path.is_absolute() {
            return LocalReply::bad_request(error_body("path_not_absolute", None));
        }
        LocalReply::ok_json(self.verdict(path, mode))
    }

    fn verdict(&self, path: &Path, mode: Mode) -> String {
        // Deny first. `SetEntriesInAclW` orders DENY_ACCESS ahead of every allow
        // in the DACL, and the mxc policy refuses a deny-vs-path overlap the same
        // way; an oracle that answered "granted" inside a deny would be wrong in
        // the one direction that matters.
        if let Some(rule) = self.matching_deny(path) {
            return serde_json::json!({
                "schema": 1,
                "path": path.display().to_string(),
                "mode": mode.token(),
                "decision": "denied",
                "reason": rule.class.token(),
            })
            .to_string();
        }
        let writable = self
            .write
            .iter()
            .any(|grant| crate::profile::path_covers(grant, path));
        let readable = writable
            || self
                .read
                .iter()
                .any(|grant| crate::profile::path_covers(grant, path));
        let granted = match mode {
            Mode::Write => writable,
            Mode::Read | Mode::Exec => readable,
        };
        if granted {
            let reason = if writable {
                "granted_readwrite"
            } else {
                "granted_read_only"
            };
            return serde_json::json!({
                "schema": 1,
                "path": path.display().to_string(),
                "mode": mode.token(),
                "decision": "granted",
                "reason": reason,
            })
            .to_string();
        }
        serde_json::json!({
            "schema": 1,
            "path": path.display().to_string(),
            "mode": mode.token(),
            "decision": "unlisted",
            "reason": "no_grant",
            "hint": "not granted by this session: try it once, and report the path rather than working around it",
        })
        .to_string()
    }

    /// The most specific deny that covers `path`.
    ///
    /// Most specific, not first: a file deny inside a denied tree names the class
    /// the reader needs, and `~/.gradle/gradle.properties` must not be reported
    /// as the `~/.gradle` grant it sits in.
    fn matching_deny(&self, path: &Path) -> Option<&DenyRule> {
        self.denies
            .iter()
            .filter(|rule| crate::profile::path_covers(&rule.path, path))
            .max_by_key(|rule| rule.path.as_os_str().len())
    }

    fn card(&self) -> String {
        let classes: Vec<&'static str> = self
            .denies
            .iter()
            .map(|rule| rule.class.token())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        serde_json::json!({
            "schema": 1,
            "session": self.sid,
            "backend": self.backend,
            "mount": format!("{MOUNT}.sandbox.invalid"),
            "filesystem": {
                "write": self.write.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
                "read_only": self.read.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
                // Classes, never paths: see the module doc.
                "denied_classes": classes,
            },
            "network": {
                "posture": if self.net.blocked { "blocked" } else { "allow_list" },
                "allow": self.net.allow,
                "prompt": self.net.prompt,
            },
            "limits": { "workload_timeout_secs": self.workload_timeout_secs },
            "how_to_ask": "GET /check?path=<absolute>&mode=read|write|exec",
        })
        .to_string()
    }
}

/// The `LocalFacade` shim: the registry holds `Arc<dyn LocalFacade>`, and the
/// policy is shared with the caller that built it.
struct Handle(Arc<Policy>);

impl LocalFacade for Handle {
    fn handle(&self, method: &str, origin_form: &str) -> LocalReply {
        self.0.answer(method, origin_form)
    }
}

fn undeclared() -> serde_json::Value {
    serde_json::json!({
        "schema": 1,
        "decision": "unlisted",
        "reason": "capability_operation_not_declared",
    })
}

fn error_body(reason: &str, detail: Option<&str>) -> String {
    let mut body = serde_json::json!({ "schema": 1, "reason": reason });
    if let Some(detail) = detail {
        body["detail"] = serde_json::Value::String(detail.to_string());
    }
    body.to_string()
}

/// `key=value` pairs, percent-decoded.
///
/// A flag (`?path`) yields an empty value, which every caller here treats as
/// missing. `+` stays a literal: this is a path query, not a form body, and a
/// plus in a Windows file name must not become a space.
fn query_params(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (percent_decode(key), percent_decode(value))
        })
        .collect()
}

/// Minimal `%XX` decoding. A malformed escape is kept verbatim rather than
/// dropped: a path the caller mistyped must come back as itself in the echo.
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) = (hex(bytes[index + 1]), hex(bytes[index + 2]))
        {
            out.push(high * 16 + low);
            index += 3;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(write: &[&str], read: &[&str], denies: &[(&str, DenyClass)]) -> Policy {
        let fs = FilesystemSlice {
            allow: write.iter().map(PathBuf::from).collect(),
            read_only: read.iter().map(PathBuf::from).collect(),
            deny: Vec::new(),
        };
        Policy {
            sid: "test-session".to_string(),
            backend: "appcontainer",
            write: fs.allow,
            read: fs.read_only,
            denies: denies
                .iter()
                .map(|(path, class)| DenyRule {
                    path: PathBuf::from(path),
                    class: *class,
                })
                .collect(),
            net: NetSummary {
                blocked: true,
                allow: Vec::new(),
                prompt: false,
            },
            workload_timeout_secs: 1800,
        }
    }

    fn verdict_of(policy: &Policy, path: &str, mode: &str) -> serde_json::Value {
        let reply = policy.check(&format!("path={path}&mode={mode}"));
        assert_eq!(reply.status, "200 OK", "body: {}", reply.body);
        serde_json::from_str(&reply.body).expect("a verdict is JSON")
    }

    #[test]
    fn a_write_grant_answers_granted_for_all_three_modes() {
        let p = policy(&[r"C:\work\repo"], &[], &[]);
        for mode in ["read", "write", "exec"] {
            let v = verdict_of(&p, r"C:\work\repo\src\main.rs", mode);
            assert_eq!(v["decision"], "granted", "mode {mode}: {v}");
            assert_eq!(v["reason"], "granted_readwrite");
        }
    }

    #[test]
    fn a_read_only_grant_grants_read_and_exec_but_not_write() {
        let p = policy(&[], &[r"C:\Program Files\Toolchain"], &[]);
        assert_eq!(
            verdict_of(&p, r"C:\Program Files\Toolchain\lib", "read")["decision"],
            "granted"
        );
        assert_eq!(
            verdict_of(&p, r"C:\Program Files\Toolchain\lib", "exec")["reason"],
            "granted_read_only"
        );
        let write = verdict_of(&p, r"C:\Program Files\Toolchain\lib", "write");
        assert_eq!(write["decision"], "unlisted", "{write}");
        assert_eq!(write["reason"], "no_grant");
    }

    #[test]
    fn a_deny_beats_a_covering_grant_and_names_its_class() {
        let p = policy(
            &[r"C:\work"],
            &[],
            &[(r"C:\work\.ssh", DenyClass::CredentialStore)],
        );
        let v = verdict_of(&p, r"C:\work\.ssh\id_ed25519", "read");
        assert_eq!(v["decision"], "denied");
        assert_eq!(v["reason"], "credential_store");
        // The echo is what the caller asked about; the RULE's path never appears.
        // (The card test is the one that pins "no deny path in an answer".)
        assert_eq!(v["path"], r"C:\work\.ssh\id_ed25519");
    }

    #[test]
    fn the_most_specific_deny_names_the_class() {
        let p = policy(
            &[r"C:\work"],
            &[],
            &[
                (r"C:\work", DenyClass::PolicyDeny),
                (r"C:\work\secret.txt", DenyClass::CredentialStore),
            ],
        );
        assert_eq!(
            verdict_of(&p, r"C:\work\secret.txt", "read")["reason"],
            "credential_store"
        );
        assert_eq!(
            verdict_of(&p, r"C:\work\other.txt", "read")["reason"],
            "policy_deny"
        );
    }

    #[test]
    fn a_missing_path_answers_exactly_like_an_existing_unlisted_one() {
        let p = policy(&[r"C:\work"], &[], &[]);
        let missing = verdict_of(&p, r"D:\does\not\exist\at-all\x.txt", "read");
        assert_eq!(missing["decision"], "unlisted");
        assert_eq!(missing["reason"], "no_grant");
        // The oracle cannot tell them apart, which is what keeps it from being an
        // existence probe: both answers carry only the path the caller sent.
        assert!(missing["hint"].as_str().is_some());
    }

    #[test]
    fn win32_spellings_of_one_directory_compare_equal() {
        let p = policy(&[r"C:\work\repo"], &[], &[]);
        assert_eq!(verdict_of(&p, "c:/WORK/repo", "write")["decision"], "granted");
        assert_eq!(
            verdict_of(&p, r"C:\\work\\repo\\src\\..\\src", "write")["decision"],
            "granted"
        );
        assert_eq!(
            verdict_of(&p, r"\\?\C:\work\repo", "write")["decision"],
            "granted"
        );
    }

    #[test]
    fn the_card_names_deny_classes_and_never_a_denied_path() {
        let p = policy(
            &[r"C:\work\repo"],
            &[r"C:\toolchain"],
            &[(r"C:\Users\someone\.ssh", DenyClass::CredentialStore)],
        );
        let card: serde_json::Value =
            serde_json::from_str(&p.answer("GET", "/").body).expect("card is JSON");
        assert_eq!(card["filesystem"]["write"][0], r"C:\work\repo");
        assert_eq!(card["filesystem"]["read_only"][0], r"C:\toolchain");
        assert_eq!(card["filesystem"]["denied_classes"][0], "credential_store");
        let text = card.to_string();
        assert!(!text.contains(".ssh"), "no deny path may appear: {text}");
        assert!(!text.contains("someone"), "no home directory name either");
    }

    #[test]
    fn the_card_reports_the_network_posture_it_was_resolved_with() {
        let blocked = policy(&[], &[], &[]);
        let card: serde_json::Value =
            serde_json::from_str(&blocked.answer("GET", "/").body).unwrap();
        assert_eq!(card["network"]["posture"], "blocked");
        assert_eq!(card["network"]["allow"].as_array().unwrap().len(), 0);

        let mut allow = policy(&[], &[], &[]);
        allow.net = NetSummary {
            blocked: false,
            allow: vec!["*.crates.io".to_string()],
            prompt: true,
        };
        let card: serde_json::Value = serde_json::from_str(&allow.answer("GET", "/").body).unwrap();
        assert_eq!(card["network"]["posture"], "allow_list");
        assert_eq!(card["network"]["allow"][0], "*.crates.io");
        assert_eq!(card["network"]["prompt"], true);
    }

    #[test]
    fn a_percent_encoded_path_is_decoded() {
        let p = policy(&[r"C:\work space"], &[], &[]);
        let v = verdict_of(&p, "C%3A%5Cwork%20space%5Cfile.txt", "write");
        assert_eq!(v["decision"], "granted", "{v}");
    }

    #[test]
    fn a_missing_or_invalid_query_is_a_400_with_a_reason_token() {
        let p = policy(&[r"C:\work"], &[], &[]);
        let missing = p.check("mode=read");
        assert_eq!(missing.status, "400 Bad Request");
        assert!(missing.body.contains("path_missing"), "{}", missing.body);

        let bad_mode = p.check(&format!("path={}&mode=delete", r"C:\work\a"));
        assert_eq!(bad_mode.status, "400 Bad Request");
        assert!(bad_mode.body.contains("mode_invalid"), "{}", bad_mode.body);

        let relative = p.check("path=work/a&mode=read");
        assert_eq!(relative.status, "400 Bad Request");
        assert!(
            relative.body.contains("path_not_absolute"),
            "{}",
            relative.body
        );
    }

    #[test]
    fn an_undeclared_path_is_refused_by_the_handler_too() {
        let p = policy(&[], &[], &[]);
        let reply = p.answer("GET", "/admin?path=x");
        assert_eq!(reply.status, "404 Not Found");
        assert!(reply.body.contains("capability_operation_not_declared"));
        assert_eq!(p.answer("POST", "/check").status, "400 Bad Request");
    }

    #[test]
    fn mxc_grants_the_workspace_even_with_an_empty_profile() {
        let fs = FilesystemSlice::default();
        let net = crate::net::NetworkConfig::Blocked;
        let mxc = Policy::for_session(
            "mxc",
            "sid",
            Path::new(r"C:\work\repo"),
            &fs,
            &[],
            &net,
            1800,
        )
        .expect("policy");
        assert!(
            mxc.write.iter().any(|p| p == Path::new(r"C:\work\repo")),
            "mxc always writes the workspace: {:?}",
            mxc.write
        );

        let appcontainer = Policy::for_session(
            "appcontainer",
            "sid",
            Path::new(r"C:\work\repo"),
            &fs,
            &[],
            &net,
            1800,
        )
        .expect("policy");
        assert!(
            !appcontainer
                .write
                .iter()
                .any(|p| p == Path::new(r"C:\work\repo")),
            "the AppContainer backend grants the cwd only with --allow-cwd"
        );
    }

    #[test]
    fn an_exposed_credential_is_not_reported_as_denied() {
        let fs = FilesystemSlice::default();
        let net = crate::net::NetworkConfig::Blocked;
        let home = std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .expect("USERPROFILE");
        let cargo = home.join(".cargo");
        let exposed = vec!["cargo".to_string()];
        let policy = Policy::for_session(
            "appcontainer",
            "sid",
            &home,
            &fs,
            &exposed,
            &net,
            1800,
        )
        .expect("policy");
        let rules: Vec<&PathBuf> = policy.denies.iter().map(|r| &r.path).collect();
        assert!(
            !rules.contains(&&cargo),
            "an exposed credential is a grant, not a deny"
        );
    }
}
