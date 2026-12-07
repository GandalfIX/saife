//! The capability oracle: what the policy says about one operation, asked
//! cheaply and answered without touching the filesystem.
//!
//! `saife run` installs this as a local facade mount, so any tool inside the
//! session can ask two questions: what is this session granted (`GET /`), and
//! may I read, write or execute this one path, or reach this one host
//! (`GET /check?path=…&mode=…`, `GET /check?host=…&mode=connect`). The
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

/// The modes an answer covers: three for a path, one for a host.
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
    /// `host` replaces `path`: the question is egress, and the answer comes from
    /// the network slice instead of the filesystem one.
    Connect,
}

impl Mode {
    fn parse(text: &str) -> Option<Self> {
        match text.to_ascii_lowercase().as_str() {
            "read" => Some(Mode::Read),
            "write" => Some(Mode::Write),
            "exec" | "execute" => Some(Mode::Exec),
            "connect" => Some(Mode::Connect),
            _ => None,
        }
    }

    fn token(self) -> &'static str {
        match self {
            Mode::Read => "read",
            Mode::Write => "write",
            Mode::Exec => "exec",
            Mode::Connect => "connect",
        }
    }
}

/// The network half of the card. The egress allow-list is not a secret from the
/// workload: the workload is the thing the list exists to constrain.
#[derive(Clone, Debug)]
struct NetSummary {
    blocked: bool,
    allow: Vec<String>,
    deny: Vec<String>,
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

/// The vectors a backend actually hands to its enforcement layer.
///
/// Built by the backend, from the same values it passes to the launch: the
/// `MxcFilesystemInput` on one path, the applied `AllowEntry` list on the other.
/// A re-derivation from the profile was this module's first shape, and it missed
/// every per-session addition the backends make - the workspace mxc prepends, the
/// launcher's own directory, `.sandbox/<sid>` and its shims, the ancestor
/// traverse grants - so the oracle and the `SESSION_START` leaf disagreed about
/// the same run.
pub struct Applied {
    /// The backend's own name, for the card.
    pub backend: &'static str,
    /// Paths the workload may write.
    pub write: Vec<PathBuf>,
    /// Paths it may read and execute but not write.
    pub read: Vec<PathBuf>,
    /// Paths with a deny rule. Classified here; only the builtin classes are ever
    /// confirmed by [`Policy::verdict`].
    pub denied: Vec<PathBuf>,
}

impl Policy {
    /// Build the oracle's view from the vectors the backend applies.
    pub fn from_applied(
        applied: Applied,
        sid: &str,
        net: &crate::net::NetworkConfig,
        workload_timeout_secs: u32,
    ) -> Self {
        let denies: Vec<DenyRule> = applied
            .denied
            .iter()
            .map(|path| DenyRule {
                path: path.clone(),
                class: class_for_path(path),
            })
            .collect();
        let write = applied.write;
        let read = applied.read;
        let backend = applied.backend;

        let net = match net {
            crate::net::NetworkConfig::Blocked => NetSummary {
                blocked: true,
                allow: Vec::new(),
                deny: Vec::new(),
                prompt: false,
            },
            crate::net::NetworkConfig::Allow {
                allow_domain,
                deny_domain,
                prompt_enabled,
                ..
            } => NetSummary {
                blocked: false,
                allow: allow_domain.clone(),
                deny: deny_domain.clone(),
                prompt: *prompt_enabled,
            },
        };

        Self {
            sid: sid.to_string(),
            backend,
            write,
            read,
            denies,
            net,
            workload_timeout_secs,
        }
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
            CARD_PATH => LocalReply::ok_json_decision(self.card(), "card"),
            CHECK_PATH => self.check(query),
            _ => LocalReply::not_found(undeclared().to_string()),
        }
    }

    fn check(&self, query: &str) -> LocalReply {
        let params = query_params(query);
        let param = |name: &str| {
            params
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
        };
        // Mode first: it decides which parameter the question is even about.
        let Some(mode) = param("mode").and_then(|value| Mode::parse(&value)) else {
            return LocalReply::bad_request(error_body("mode_invalid", None));
        };
        if mode == Mode::Connect {
            let Some(raw_host) = param("host") else {
                return LocalReply::bad_request(error_body("host_missing", None));
            };
            let Some(host) = normalize_host(&raw_host) else {
                return LocalReply::bad_request(error_body("host_invalid", None));
            };
            return self.net_verdict(&host);
        }
        let Some(raw_path) = param("path") else {
            return LocalReply::bad_request(error_body("path_missing", None));
        };
        let path = Path::new(&raw_path);
        // An absolute path only: a relative one has no meaning outside the
        // workload's own working directory, and answering it would be a guess.
        if !path.is_absolute() {
            return LocalReply::bad_request(error_body("path_not_absolute", None));
        }
        self.verdict(path, mode)
    }

    fn verdict(&self, path: &Path, mode: Mode) -> LocalReply {
        // Deny first. `SetEntriesInAclW` orders DENY_ACCESS ahead of every allow
        // in the DACL, and the mxc policy refuses a deny-vs-path overlap the same
        // way; an oracle that answered "granted" inside a deny would be wrong in
        // the one direction that matters.
        if let Some(rule) = self.matching_deny(path) {
            // A builtin credential store is public knowledge, and naming its
            // class is the one sentence an agent can act on. An OPERATOR or
            // machine-policy deny is not: answering `denied` would confirm a
            // guessed path against the operator's own list, so those fall
            // through to `unlisted` and the caller learns nothing it did not
            // already assume. The trade is stated in the plan.
            if rule.class != DenyClass::PolicyDeny {
                return LocalReply::ok_json_decision(
                    serde_json::json!({
                        "schema": 1,
                        "path": path.display().to_string(),
                        "mode": mode.token(),
                        "decision": "denied",
                        "reason": rule.class.token(),
                    })
                    .to_string(),
                    "denied",
                );
            }
            // An operator deny stops here: it must not fall through to a
            // covering grant (that would answer `granted` for a path the launch
            // refuses), and it must not answer `denied` either (that would
            // confirm a guessed path against the operator's own list). It gets
            // the same answer an ungranted path gets, and the caller's action -
            // try once, report - is the same one.
            return LocalReply::ok_json_decision(
                serde_json::json!({
                    "schema": 1,
                    "path": path.display().to_string(),
                    "mode": mode.token(),
                    "decision": "unlisted",
                    "reason": "no_grant",
                    "hint": "not granted by this session: try it once, and report the path rather than working around it",
                })
                .to_string(),
                "unlisted",
            );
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
        // `Connect` never reaches here: `check` answers it from the network
        // slice before the path is even read. Write is the only mode that a
        // read-only grant does not cover.
        let granted = if mode == Mode::Write { writable } else { readable };
        if granted {
            let reason = if writable {
                "granted_readwrite"
            } else {
                "granted_read_only"
            };
            return LocalReply::ok_json_decision(
                serde_json::json!({
                    "schema": 1,
                    "path": path.display().to_string(),
                    "mode": mode.token(),
                    "decision": "granted",
                    "reason": reason,
                })
                .to_string(),
                "granted",
            );
        }
        LocalReply::ok_json_decision(
            serde_json::json!({
                "schema": 1,
                "path": path.display().to_string(),
                "mode": mode.token(),
                "decision": "unlisted",
                "reason": "no_grant",
                "hint": "not granted by this session: try it once, and report the path rather than working around it",
            })
            .to_string(),
            "unlisted",
        )
    }

    /// The egress answer, in the same three values as the filesystem one.
    ///
    /// The order mirrors the proxy's decision leg: a hard-denied name and a
    /// blocked posture both answer before any list does, and the deny list is
    /// consulted before the allow list because there too a deny wins.
    ///
    /// What this cannot see is the RESOLVED address: the proxy refuses an
    /// allow-listed name that lands in a private range (M9), and answering that
    /// would mean resolving, which is a network operation the oracle must not
    /// perform. The `granted` answer therefore carries the caveat instead of a
    /// guess.
    fn net_verdict(&self, host: &str) -> LocalReply {
        // The proxy refuses a loopback or unspecified LITERAL before it consults
        // anything (`G-44`), so this is the one egress decision the oracle can
        // make exactly: no resolution, no state.
        let loopback_literal = host
            .parse::<std::net::IpAddr>()
            .is_ok_and(crate::net::matcher::is_loopback_or_unspecified);
        let (decision, reason, note) = if loopback_literal {
            ("denied", "loopback_refused", None)
        } else if crate::net::matcher::is_hard_denied_host(host) {
            ("denied", "hard_deny", None)
        } else if self.net.blocked {
            ("denied", "network_blocked", None)
        } else if self
            .net
            .deny
            .iter()
            .any(|entry| crate::net::matcher::matches(host, entry))
        {
            ("denied", "host_denied", None)
        } else if self
            .net
            .allow
            .iter()
            .any(|entry| crate::net::matcher::matches(host, entry))
        {
            (
                "granted",
                "allowed",
                Some(
                    "name-level static rule: the resolved address and a learned deny can still \
                     refuse it",
                ),
            )
        } else {
            (
                "unlisted",
                "no_static_rule",
                Some(
                    "the static policy does not list this host; a learned entry or a prompt \
                     answer may still admit it - try it once",
                ),
            )
        };
        let mut body = serde_json::json!({
            "schema": 1,
            "host": host,
            "mode": "connect",
            "decision": decision,
            "reason": reason,
            // What this answer covers, in the answer: the static allow/deny
            // lists. The proxy also consults the learned store and the operator's
            // standing prompt answers, which change during a session, so an
            // `unlisted` here is "no rule lists it", never "the session will ask".
            "scope": "static_rules_only",
            "prompt": self.net.prompt,
        });
        if let Some(note) = note {
            body["note"] = serde_json::Value::String(note.to_string());
        }
        LocalReply::ok_json_decision(body.to_string(), decision)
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
                "deny": self.net.deny,
                "prompt": self.net.prompt,
            },
            "limits": { "workload_timeout_secs": self.workload_timeout_secs },
            "how_to_ask": "GET /check?path=<absolute>&mode=read|write|exec, or host=<name>&mode=connect",
        })
        .to_string()
    }
}

/// The class one builtin deny belongs to.
///
/// The two `.saife` trees are the supervisor's control plane; the rest are
/// credential stores. The distinction matters to the reader: a store can be
/// exposed per session, a control-plane tree is never even offered
/// (`--expose-credential` refuses it by name).
fn class_of(deny: &crate::profile::CredentialDeny) -> DenyClass {
    match deny.class {
        crate::profile::CredentialClass::Secret if deny.label.starts_with("saife") => {
            DenyClass::ControlPlane
        }
        crate::profile::CredentialClass::Secret => DenyClass::CredentialStore,
        crate::profile::CredentialClass::ToolCredential => DenyClass::CredentialTool,
    }
}

/// The class a deny path belongs to, for a host-side reader (`saife ps`).
///
/// Only the class is exported. A caller holding a path already knows it; what
/// must never be exported is the deny LIST, which is what an agent's transcript
/// would carry out of the machine.
pub fn deny_class_token(path: &Path) -> &'static str {
    class_for_path(path).token()
}

/// The class a deny path belongs to.
///
/// Equality, not containment: `path_covers` answers "is this inside that", and
/// both directions must hold for two spellings to name the same object.
fn class_for_path(path: &Path) -> DenyClass {
    let same = |deny: &crate::profile::CredentialDeny| {
        crate::profile::path_covers(&deny.path, path) && crate::profile::path_covers(path, &deny.path)
    };
    match crate::profile::credential_denies()
        .iter()
        .find(|deny| same(deny))
    {
        Some(deny) => class_of(deny),
        None => DenyClass::PolicyDeny,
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

/// A host as the answer echoes it: lower case, no trailing dot, no port.
///
/// A numeric `:port` suffix is dropped rather than refused - a caller that writes
/// `example.com:443` is asking about the host, and no allow-list entry carries a
/// port. Anything else with an authority separator in it is not a host this
/// endpoint can answer about, and guessing would be worse than a refusal. An
/// IPv6 literal is refused for the same reason: it needs brackets, and the query
/// grammar here does not carry them.
fn normalize_host(raw: &str) -> Option<String> {
    let host = raw.trim();
    if host.is_empty() || host.contains(['/', '\\', ' ', '@']) {
        return None;
    }
    // A literal IPv6 address carries colons that are not a port, and a URL spells
    // it in brackets. Both forms name the same host; neither has an allow-list
    // entry to match, and both must still reach the loopback refusal.
    if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        return Some(v6.to_string());
    }
    if host.starts_with('[') && host.ends_with(']') {
        return host[1..host.len() - 1]
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .map(|v6| v6.to_string());
    }
    let host = match host.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name,
        Some(_) => return None,
        None => host,
    };
    if host.is_empty() || host.contains(':') {
        return None;
    }
    Some(host.trim_end_matches('.').to_ascii_lowercase())
}

/// A protocol error body: a reason token, and NO `decision`.
///
/// A caller that branches on `decision` alone must not read "no rule grants it"
/// out of a malformed request, so the field is absent here and in
/// [`error_body`] - by construction, not by a convention the next caller forgets.
fn undeclared() -> serde_json::Value {
    serde_json::json!({
        "schema": 1,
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

    /// The egress half, as `from_applied` would receive it.
    fn net(allow: &[&str], deny: &[&str], prompt: bool) -> NetSummary {
        NetSummary {
            blocked: false,
            allow: allow.iter().map(|s| s.to_string()).collect(),
            deny: deny.iter().map(|s| s.to_string()).collect(),
            prompt,
        }
    }

    fn policy(write: &[&str], read: &[&str], denies: &[(&str, DenyClass)]) -> Policy {
        Policy {
            sid: "test-session".to_string(),
            backend: "appcontainer",
            write: write.iter().map(PathBuf::from).collect(),
            read: read.iter().map(PathBuf::from).collect(),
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
                deny: Vec::new(),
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
        // An OPERATOR deny answers like any other unlisted path: confirming it
        // would let a caller test guesses against the operator's own list.
        let operator = verdict_of(&p, r"C:\work\other.txt", "read");
        assert_eq!(operator["decision"], "unlisted", "{operator}");
        assert_eq!(operator["reason"], "no_grant");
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
        allow.net = net(&["*.crates.io"], &["static.crates.io"], true);
        let card: serde_json::Value = serde_json::from_str(&allow.answer("GET", "/").body).unwrap();
        assert_eq!(card["network"]["posture"], "allow_list");
        assert_eq!(card["network"]["allow"][0], "*.crates.io");
        assert_eq!(card["network"]["deny"][0], "static.crates.io");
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
    fn a_policy_built_from_the_applied_vectors_reports_exactly_those() {
        let applied = Applied {
            backend: "mxc",
            // What the backend actually wrote, including the entries a profile
            // re-derivation used to miss: the workspace it prepends and the
            // launcher's own directory.
            write: vec![PathBuf::from(r"C:\work\repo")],
            read: vec![PathBuf::from(r"C:\toolchain\bin")],
            denied: vec![crate::profile::credential_denies()
                .iter()
                .find(|deny| deny.label == "ssh")
                .expect("the ssh deny is a builtin")
                .path
                .clone()],
        };
        let p = Policy::from_applied(
            applied,
            "sid",
            &crate::net::NetworkConfig::Blocked,
            1800,
        );
        let card: serde_json::Value = serde_json::from_str(&p.answer("GET", "/").body).unwrap();
        assert_eq!(card["filesystem"]["write"][0], r"C:\work\repo");
        assert_eq!(card["filesystem"]["read_only"][0], r"C:\toolchain\bin");
        assert_eq!(card["filesystem"]["denied_classes"][0], "credential_store");

        // The vectors ARE the answer: a path outside them is unlisted even if a
        // profile in the same run would have granted it.
        assert!(
            Policy::from_applied(
                Applied {
                    backend: "appcontainer",
                    write: Vec::new(),
                    read: Vec::new(),
                    denied: Vec::new(),
                },
                "sid",
                &crate::net::NetworkConfig::Blocked,
                1800,
            )
            .check(&format!("path={}&mode=write", r"C:\work\repo\a"))
            .body
            .contains("unlisted")
        );
    }

    #[test]
    fn a_deny_class_comes_from_the_path_not_from_the_backend() {
        // Real entries from this host: a synthetic `C:\Users\u\...` matches no
        // builtin and would test the fallback only.
        let builtin = crate::profile::credential_denies();
        let by_label = |label: &str| {
            builtin
                .iter()
                .find(|deny| deny.label == label)
                .map(|deny| deny.path.clone())
                .unwrap_or_else(|| panic!("no builtin deny labelled {label}"))
        };
        assert_eq!(deny_class_token(&by_label("ssh")), "credential_store");
        assert_eq!(deny_class_token(&by_label("saife-local")), "control_plane");

        let tool = builtin
            .iter()
            .find(|deny| deny.class == crate::profile::CredentialClass::ToolCredential)
            .expect("a tool credential exists");
        assert_eq!(deny_class_token(&tool.path), "credential_tool");

        assert_eq!(
            deny_class_token(std::path::Path::new(r"C:\work\private")),
            "policy_deny"
        );
    }


    fn host_verdict(policy: &Policy, host: &str) -> serde_json::Value {
        let reply = policy.check(&format!("host={host}&mode=connect"));
        assert_eq!(reply.status, "200 OK", "body: {}", reply.body);
        serde_json::from_str(&reply.body).expect("a verdict is JSON")
    }

    #[test]
    fn a_blocked_session_denies_every_host() {
        let p = policy(&[], &[], &[]);
        let v = host_verdict(&p, "crates.io");
        assert_eq!(v["decision"], "denied");
        assert_eq!(v["reason"], "network_blocked");
    }

    #[test]
    fn a_denied_host_stays_denied_when_an_allow_entry_matches_it() {
        let mut p = policy(&[], &[], &[]);
        p.net = net(&["*.crates.io"], &["static.crates.io"], true);
        let denied = host_verdict(&p, "static.crates.io");
        assert_eq!(denied["decision"], "denied", "{denied}");
        assert_eq!(denied["reason"], "host_denied");
    }

    #[test]
    fn a_wildcard_allow_entry_covers_the_apex_and_its_subdomains_only() {
        let mut p = policy(&[], &[], &[]);
        p.net = net(&["*.crates.io"], &[], true);
        assert_eq!(host_verdict(&p, "crates.io")["decision"], "granted");
        assert_eq!(host_verdict(&p, "index.crates.io")["decision"], "granted");
        // A suffix does not cross a dot: the classic allowlist confusion.
        assert_eq!(
            host_verdict(&p, "crates.io.evil.example")["decision"],
            "unlisted"
        );
    }

    #[test]
    fn an_unlisted_host_states_the_prompt_setting_without_predicting_it() {
        let mut prompting = policy(&[], &[], &[]);
        prompting.net = net(&[], &[], true);
        let v = host_verdict(&prompting, "example.com");
        assert_eq!(v["decision"], "unlisted");
        // The reason must not claim what the session WILL do: a learned entry or
        // a standing prompt answer can admit it, and the oracle reads neither.
        assert_eq!(v["reason"], "no_static_rule");
        assert_eq!(v["scope"], "static_rules_only");
        assert_eq!(v["prompt"], true);

        let mut headless = policy(&[], &[], &[]);
        headless.net = net(&[], &[], false);
        let v = host_verdict(&headless, "example.com");
        assert_eq!(v["decision"], "unlisted");
        assert_eq!(v["reason"], "no_static_rule");
        assert_eq!(v["prompt"], false);
    }

    #[test]
    fn a_loopback_literal_is_refused_like_the_proxy_refuses_it() {
        let mut p = policy(&[], &[], &[]);
        // Allow-listed and still refused: the proxy checks the literal first, so
        // an oracle that honoured the list would answer `granted` for a target
        // that can never leave the machine.
        p.net = net(&["*"], &[], true);
        for literal in ["127.0.0.1", "::1", "0.0.0.0"] {
            let v = host_verdict(&p, literal);
            assert_eq!(v["decision"], "denied", "{literal}: {v}");
            assert_eq!(v["reason"], "loopback_refused", "{literal}");
        }
    }

    #[test]
    fn a_hard_denied_name_is_denied_even_when_it_is_allow_listed() {
        let mut p = policy(&[], &[], &[]);
        p.net = net(&["metadata.google.internal"], &[], true);
        let v = host_verdict(&p, "metadata.google.internal");
        assert_eq!(v["decision"], "denied", "{v}");
        assert_eq!(v["reason"], "hard_deny");
    }

    #[test]
    fn a_host_asked_with_a_port_is_answered_about_the_host() {
        let mut p = policy(&[], &[], &[]);
        p.net = net(&["*.crates.io"], &[], true);
        let v = host_verdict(&p, "API.Crates.IO:443");
        assert_eq!(v["decision"], "granted", "{v}");
        assert_eq!(v["host"], "api.crates.io", "the answer echoes the host only");
    }

    #[test]
    fn a_value_that_is_not_a_host_is_a_400_and_a_missing_one_names_itself() {
        let p = policy(&[], &[], &[]);
        let missing = p.check("mode=connect");
        assert_eq!(missing.status, "400 Bad Request");
        assert!(missing.body.contains("host_missing"), "{}", missing.body);
        // A protocol error carries no `decision`: a caller that branches on it
        // must not read a policy answer out of a malformed request.
        assert!(!missing.body.contains("\"decision\""), "{}", missing.body);

        for bad in ["http://example.com/x", "user@example.com", "a b"] {
            let reply = p.check(&format!("host={bad}&mode=connect"));
            assert_eq!(reply.status, "400 Bad Request", "{bad}: {}", reply.body);
            assert!(reply.body.contains("host_invalid"), "{bad}: {}", reply.body);
        }
    }
}
