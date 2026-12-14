//! Plugins: host-side sidecars a sandboxed workload reaches only through the
//! session proxy.
//!
//! A plugin is a directory under a *plugin root* — `%USERPROFILE%\.saife\plugins\<name>\`
//! by default, plus any `--plugin-dir <PATH>` the operator names, in the order
//! given — holding a `plugin.json` manifest and whatever its sidecar needs beside
//! it (the POC sample is `python sidecar.py`). The supervisor reads the manifest,
//! starts the sidecar **outside** the container on host loopback with a
//! per-session facade token, waits for its health probe, and registers the mount
//! in [`FacadeRegistry`].
//!
//! Inside the container the workload can only name
//! `http://<mount>.sandbox.invalid/…`: the session proxy recognises the reserved
//! suffix ([`facade_mount`]), relays the request to the sidecar's loopback port
//! with the facade token, and never dials the name (it does not resolve). A
//! `CONNECT` to the same host is refused, so TLS cannot be tunnelled past the
//! check.
//!
//! # Two roots, one trust rule
//!
//! Explicit `--plugin-dir` roots are searched first, then the global root; the
//! first hit for a name wins and a later root is *shadowed*, never merged.
//!
//! Nothing inside a workspace is discovered implicitly. A cloned repository must
//! never gain host-side process execution from the act of running `saife run`
//! in it, so repo-local plugins are usable only when the operator names the
//! directory on the command line.
//!
//! # The deputy boundary
//!
//! The sidecar runs with the supervisor's own token and its network access;
//! whatever it exposes, the untrusted workload can call. That is why a manifest
//! declares `operations` rather than proxying arbitrary URLs, and why the
//! transport is a plain-HTTP facade with its own per-session token instead of a
//! second loopback port or a socket.

// A build WITHOUT `mxc-backend` refuses `--plugin` by name
// (`plugin_unsupported_backend`) because plugins are wired on the MXC session
// path only, so the supervisor half of this module has no reachable production
// caller there — and the manifest is a CONTRACT whose later fields (`secrets`,
// `operations`, `version`) are validated but intentionally unconsumed until the
// secret milestone. Both facts are stated once, here, instead of as a dozen
// per-item gates that would also drop these tests from the
// `--no-default-features` lane. The always-compiled half (`FacadeRegistry`,
// `FacadeTarget`, `facade_mount`) is used by `net::proxy` in every build, and
// every item below has a caller or a test in the default lane.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result, anyhow, bail};
use serde::Deserialize;

mod proc;
/// The sidecar supervisor: spawn, health gate, teardown.
pub mod sidecar;

/// The reserved host suffix that turns a mount into a facade host.
///
/// `.invalid` is RFC 2606 reserved, so this name never resolves anywhere.
pub const FACADE_SUFFIX: &str = ".sandbox.invalid";

/// The manifest file's name inside a plugin directory.
pub const PLUGIN_ENTRY: &str = "plugin.json";

/// The label printed for the global root in refusals and docs.
pub const GLOBAL_ROOT_LABEL: &str = r"%USERPROFILE%\.saife\plugins";

/// One plugin's parsed `plugin.json`.
///
/// `deny_unknown_fields` is deliberate: a typo in a key must be a refusal, not a
/// silently ignored setting on a process that runs with the supervisor's rights.
#[derive(Debug, Clone, Deserialize)]
/// The manifest IS the validated contract: every field is checked on load, and the
/// ones the POC does not consume yet stay parseable rather than being deleted and
/// silently accepting the same keys again later.
#[allow(dead_code)]
#[serde(deny_unknown_fields)]
pub struct PluginManifest {
    /// Manifest schema. Required: an unversioned manifest is not guessable.
    ///
    /// Validated on load; no production caller branches on it yet.
    pub schema_version: u32,
    /// Must equal the directory name (checked by [`read_manifest`]).
    pub name: String,
    /// Documented in the manifest; unread by the POC.
    #[serde(default)]
    pub version: Option<String>,
    /// Documented in the manifest; unread by the POC.
    #[serde(default)]
    pub description: Option<String>,
    /// The facade label: exactly one lowercase DNS label, no dots.
    pub mount: String,
    /// `command[0]` is a program resolved through `PATH`/`PATHEXT`; the rest are
    /// arguments. The sidecar's cwd is the plugin directory.
    pub command: Vec<String>,
    pub health: HealthSpec,
    /// The operations this plugin exposes. Parsed and validated; the POC relays
    /// `GET` only and does not enforce the list itself (the sample sidecar
    /// enforces its own paths).
    /// Declared and validated; the supervisor does not enforce it yet.
    #[serde(default)]
    pub operations: Vec<Operation>,
    /// Secret **names** only. The POC parses and validates these but resolves
    /// none of them: no value is read, stored or passed to the sidecar.
    /// Declared and validated; nothing is resolved until the secret milestone.
    #[serde(default)]
    pub secrets: Vec<SecretDecl>,
    /// Non-secret configuration, one env var per entry
    /// (`SIDECAR_CFG_<UPPER_SNAKE>`; `upstream` also arrives as
    /// `SIDECAR_UPSTREAM`).
    #[serde(default)]
    pub config: BTreeMap<String, String>,
}

/// How the supervisor waits for a sidecar to become usable.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthSpec {
    /// Absolute path (must start with `/`) polled with `GET … HTTP/1.0`.
    pub path: String,
    /// Total budget for the gate.
    pub timeout_ms: u64,
    /// Pause between probes.
    pub interval_ms: u64,
}

/// One `(method, path)` a plugin declares.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    pub method: String,
    pub path: String,
}

/// A secret the plugin wants, by **name**. Unused by the POC (see
/// [`PluginManifest::secrets`]).
#[derive(Debug, Clone, Deserialize)]
/// Declared but not consumed by the POC (see [`PluginManifest::secrets`]).
#[allow(dead_code)]
#[serde(deny_unknown_fields)]
pub struct SecretDecl {
    pub name: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub pattern: Option<String>,
}

/// One loaded plugin: the directory that is the sidecar's cwd, and its manifest.
#[derive(Debug, Clone)]
pub struct Plugin {
    pub dir: PathBuf,
    pub manifest: PluginManifest,
}

/// One place plugins are looked up, with the label a refusal prints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginRoot {
    pub label: String,
    pub path: PathBuf,
}

/// A mount the facade may relay to: the sidecar's loopback port and the token
/// only the supervisor and that sidecar know.
///
/// `Debug` is hand-written and redacts the token: a `{:?}` of session state must
/// not put a credential in a log line.
#[derive(Clone)]
pub struct FacadeTarget {
    pub mount: String,
    pub port: u16,
    pub token: String,
    /// The `(method, path)` pairs the manifest declares. The proxy refuses anything
    /// else with 403: the list was parsed, documented as the plugin's exposed
    /// surface, and never consulted, so the reviewed declaration was not a control.
    pub operations: Vec<Operation>,
}

impl std::fmt::Debug for FacadeTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FacadeTarget")
            .field("mount", &self.mount)
            .field("port", &self.port)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// A mount served inside the supervisor process: no listener, no port, no token.
///
/// The relay path exists for a sidecar, because a sidecar is a separate process
/// reachable only over loopback and it must be able to tell a supervisor request
/// from a direct one. A capability that is a pure function of session state has
/// nothing to relay to, and giving it a listener would open a host port and mint
/// a credential for no isolation: the answer already lives in the supervisor's
/// own memory, and the workload is the only party the answer is for.
pub trait LocalFacade: Send + Sync {
    /// Answer one request the mount already declared. `origin_form` is the path
    /// plus its query, exactly as the workload sent it: the declaration check
    /// strips the query to match, and the handler is where it means something.
    fn handle(&self, method: &str, origin_form: &str) -> LocalReply;
}

/// One local answer: a status line and a body.
///
/// Headers are the proxy's business (it always answers `Connection: close` and
/// a JSON content type for this route), so a handler cannot smuggle a header
/// into a response the workload reads.
#[derive(Debug, Clone)]
pub struct LocalReply {
    pub status: &'static str,
    pub body: String,
    /// The answer the handler reached, for the audit leaf the proxy writes
    /// (`granted` / `denied` / `unlisted`, or `card`). `None` on a protocol error:
    /// a malformed request decided nothing, and the chain must not say it did.
    pub decision: Option<&'static str>,
}

impl LocalReply {
    /// A 200 whose body is a policy answer: the decision is what the leaf records.
    pub fn ok_json_decision(body: String, decision: &'static str) -> Self {
        Self {
            status: "200 OK",
            body,
            decision: Some(decision),
        }
    }

    pub fn bad_request(body: String) -> Self {
        Self {
            status: "400 Bad Request",
            body,
            decision: None,
        }
    }

    pub fn not_found(body: String) -> Self {
        Self {
            status: "404 Not Found",
            body,
            decision: None,
        }
    }

    /// The status code, for a leaf that records it.
    pub fn status_code(&self) -> u16 {
        self.status
            .split(' ')
            .next()
            .and_then(|code| code.parse().ok())
            .unwrap_or(0)
    }
}

/// A local mount: the manifest's declared operations, and the handler behind them.
///
/// `Clone` because [`FacadeRoute`] is cloned out of the registry for each request
/// (the registry cannot hand out a reference under its lock). Cloning shares the
/// handler: the policy lives for the session either way.
#[derive(Clone)]
pub struct LocalMount {
    pub mount: String,
    pub operations: Vec<Operation>,
    handler: std::sync::Arc<dyn LocalFacade>,
}

impl LocalMount {
    pub fn new(
        mount: &str,
        operations: Vec<Operation>,
        handler: std::sync::Arc<dyn LocalFacade>,
    ) -> Self {
        Self {
            mount: mount.to_string(),
            operations,
            handler,
        }
    }

    pub fn handle(&self, method: &str, origin_form: &str) -> LocalReply {
        self.handler.handle(method, origin_form)
    }
}

impl std::fmt::Debug for LocalMount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalMount")
            .field("mount", &self.mount)
            .field("operations", &self.operations)
            .finish()
    }
}

/// What a mount is served by: a sidecar over loopback, or the supervisor itself.
#[derive(Clone, Debug)]
pub enum FacadeRoute {
    Relay(FacadeTarget),
    Local(LocalMount),
}

impl FacadeRoute {
    pub fn mount(&self) -> &str {
        match self {
            FacadeRoute::Relay(t) => &t.mount,
            FacadeRoute::Local(t) => &t.mount,
        }
    }

    /// The `(method, path)` pairs the proxy will relay or answer. One accessor
    /// for both kinds: the declaration is the reviewed surface either way, and a
    /// local mount must not be the one kind whose declaration is not checked.
    pub fn operations(&self) -> &[Operation] {
        match self {
            FacadeRoute::Relay(t) => &t.operations,
            FacadeRoute::Local(t) => &t.operations,
        }
    }
}

/// This session's mounts.
///
/// Interior mutability is what lets the supervisor keep the order "proxy binds,
/// then plugins spawn": the listener holds one `Arc` of this registry from the
/// moment it exists, and every mount it can serve is inserted afterwards. A
/// request that arrives before its mount is registered answers `404` — an empty
/// registry is a valid, fully-closed state (the AppContainer path and
/// `--block-net` both use it).
#[derive(Debug, Default)]
pub struct FacadeRegistry {
    by_mount: Mutex<HashMap<String, FacadeRoute>>,
}

impl FacadeRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a relay mount. A duplicate is refused: two mounts answering for
    /// one facade host would make the audit useless and the routing arbitrary.
    pub fn insert(&self, target: FacadeTarget) -> Result<()> {
        self.insert_route(FacadeRoute::Relay(target))
    }

    /// Register a mount the supervisor answers itself.
    pub fn insert_local(&self, mount: LocalMount) -> Result<()> {
        self.insert_route(FacadeRoute::Local(mount))
    }

    fn insert_route(&self, route: FacadeRoute) -> Result<()> {
        let name = route.mount().to_string();
        let mut map = self.by_mount.lock().unwrap_or_else(|e| e.into_inner());
        if map.contains_key(&name) {
            bail!(
                "facade_mount_taken: a mount named `{name}` is already registered in this session"
            );
        }
        map.insert(name, route);
        Ok(())
    }

    /// The relay target for `mount`, for the tests that assert what a sidecar
    /// mount points at. Production code asks [`route`], because one accessor for
    /// both kinds is what keeps a local mount from skipping the declaration check.
    ///
    /// [`route`]: FacadeRegistry::route
    #[cfg(test)]
    pub fn lookup(&self, mount: &str) -> Option<FacadeTarget> {
        match self.route(mount) {
            Some(FacadeRoute::Relay(target)) => Some(target),
            _ => None,
        }
    }

    /// What serves `mount`, if anything.
    pub fn route(&self, mount: &str) -> Option<FacadeRoute> {
        self.by_mount
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(mount)
            .cloned()
    }
}

/// The mount a facade host names, or `None` when `host` is an ordinary host.
///
/// Exactly one label under [`FACADE_SUFFIX`]: `tngtech.sandbox.invalid` is a
/// mount, while the bare suffix, a two-label prefix (`a.b.sandbox.invalid`) and
/// a lookalike (`x.sandbox.invalid.evil.com`) are not. The case-insensitive
/// compare is on ASCII bytes only, and `get()` keeps a multi-byte host from
/// panicking at a non-boundary index.
pub fn facade_mount(host: &str) -> Option<&str> {
    let idx = host.len().checked_sub(FACADE_SUFFIX.len())?;
    let suffix = host.get(idx..)?;
    if !suffix.eq_ignore_ascii_case(FACADE_SUFFIX) {
        return None;
    }
    let label = host.get(..idx)?;
    if label.is_empty() || label.contains('.') {
        return None;
    }
    Some(label)
}

/// A mount name: one lowercase DNS label, `^[a-z0-9][a-z0-9-]{0,30}$`.
///
/// A dot is refused rather than truncated: `a.b` in a mount would forge a second
/// label in the facade host and let one plugin answer for a name it does not own.
pub fn validate_mount(mount: &str) -> Result<()> {
    let bytes = mount.as_bytes();
    let first_ok = bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let rest_ok = bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
    if !first_ok || !rest_ok || bytes.len() > 31 {
        bail!(
            "plugin_manifest_invalid: mount `{mount}` is not one lowercase DNS label (`^[a-z0-9][a-z0-9-]{{0,30}}$`)"
        );
    }
    Ok(())
}

/// The global plugin root, `%USERPROFILE%\.saife\plugins`.
///
/// `USERPROFILE` rather than a hardcoded account: this file ships to machines
/// whose user is not the developer's.
pub fn global_plugins_root() -> Result<PathBuf> {
    let profile = std::env::var_os("USERPROFILE").context(
        "plugin_roots_unresolved: USERPROFILE is not set, so the global plugin root has no location",
    )?;
    Ok(PathBuf::from(profile).join(".saife").join("plugins"))
}

/// The roots for one session, in discovery order: `--plugin-dir` values exactly
/// as given, then the global root.
pub fn plugin_roots_in(global: &Path, plugin_dirs: &[PathBuf]) -> Vec<PluginRoot> {
    let mut roots: Vec<PluginRoot> = plugin_dirs
        .iter()
        .map(|p| PluginRoot {
            label: format!("--plugin-dir {}", p.display()),
            path: p.clone(),
        })
        .collect();
    roots.push(PluginRoot {
        label: GLOBAL_ROOT_LABEL.to_string(),
        path: global.to_path_buf(),
    });
    roots
}

/// [`plugin_roots_in`] with the global root taken from the environment.
pub fn plugin_roots(plugin_dirs: &[PathBuf]) -> Result<Vec<PluginRoot>> {
    Ok(plugin_roots_in(&global_plugins_root()?, plugin_dirs))
}

/// One `--plugin-config <plugin>.<key>=<value>` override: a single `config`
/// entry of a single plugin, for one session.
///
/// Why the flag exists: a plugin's NAME keys its directory, its policy path and
/// its credential, so giving two sessions different policies used to mean two
/// installed plugins and two copies of the code. An override lets one directory
/// serve several policies - the operator's command line decides which, exactly
/// as it decides `--plugin-dir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigOverride {
    pub plugin: String,
    pub key: String,
    pub value: String,
}

impl std::fmt::Display for ConfigOverride {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}={}", self.plugin, self.key, self.value)
    }
}

/// Parse one `--plugin-config` value: `<plugin>.<key>=<value>`.
///
/// The plugin name and the key are labels, so the FIRST `.` separates them and
/// the FIRST `=` ends the pair; the value keeps every later `.` and `=`, because
/// a Windows path has both. A control character in the value is refused: the
/// value becomes an environment variable for the sidecar, and a newline there
/// would be a second entry in an `env` block.
pub fn parse_config_override(raw: &str) -> Result<ConfigOverride> {
    let invalid = || {
        anyhow!(
            "plugin_config_invalid: `{raw}` is not <plugin>.<key>=<value> \
             (e.g. gh-gateway.policy_file=C:\\me\\gh-acme.json)"
        )
    };
    let (pair, value) = raw.split_once('=').ok_or_else(invalid)?;
    let (plugin, key) = pair.split_once('.').ok_or_else(invalid)?;
    if plugin.is_empty() || key.is_empty() {
        return Err(invalid());
    }
    validate_plugin_name(plugin)
        .with_context(|| format!("plugin_config_invalid: `{raw}` names an invalid plugin"))?;
    let key_ok = key
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if !key_ok {
        bail!("plugin_config_invalid: key `{key}` must be a lowercase label");
    }
    if value.is_empty() {
        bail!(
            "plugin_config_invalid: `{raw}` sets `{plugin}.{key}` to nothing; \
             a config value is never empty, and an unset value is what the \
             manifest already has"
        );
    }
    if value.chars().any(char::is_control) {
        bail!("plugin_config_invalid: the value of `{plugin}.{key}` contains a control character");
    }
    Ok(ConfigOverride {
        plugin: plugin.to_string(),
        key: key.to_string(),
        value: value.to_string(),
    })
}

/// Parse every `--plugin-config` value, refusing a key set twice for one plugin.
///
/// Two overrides of one key would make the winner a matter of argv order, which
/// is the kind of silent "last one wins" this project refuses elsewhere.
pub fn parse_config_overrides(raw: &[String]) -> Result<Vec<ConfigOverride>> {
    let mut out: Vec<ConfigOverride> = Vec::with_capacity(raw.len());
    for item in raw {
        let parsed = parse_config_override(item)?;
        if out
            .iter()
            .any(|seen| seen.plugin == parsed.plugin && seen.key == parsed.key)
        {
            bail!(
                "plugin_config_duplicate: `{}.{}` is set twice; give it one value",
                parsed.plugin,
                parsed.key
            );
        }
        out.push(parsed);
    }
    Ok(out)
}

/// Every override must name a plugin this session loads.
///
/// Refused before anything spawns: an override for a plugin nobody asked for is
/// a typo, and silently ignoring it would leave the session running with the
/// manifest's value while the operator believes otherwise.
pub fn check_overrides_name_loaded_plugins(
    plugins: &[String],
    overrides: &[ConfigOverride],
) -> Result<()> {
    for ov in overrides {
        if !plugins.iter().any(|name| name == &ov.plugin) {
            bail!(
                "plugin_config_unknown_plugin: `{}` is not one of --plugin {:?}; \
                 an override cannot introduce a plugin",
                ov.plugin,
                plugins
            );
        }
    }
    Ok(())
}

/// Apply this plugin's overrides to its manifest, refusing a key it does not declare.
///
/// The manifest is the allow-list: `--plugin-config` may change a value the
/// shipped manifest already has (`policy_file`, a limit), never add one. Without
/// that rule the flag would be "inject arbitrary configuration into a sidecar's
/// environment", which is a different and larger power than the operator typed.
pub fn apply_config_overrides(
    manifest: &mut PluginManifest,
    plugin: &str,
    overrides: &[ConfigOverride],
) -> Result<()> {
    for ov in overrides.iter().filter(|ov| ov.plugin == plugin) {
        if !manifest.config.contains_key(&ov.key) {
            bail!(
                "plugin_config_key_undeclared: `{plugin}` declares no `config.{}` \
                 (declared: {:?}); a manifest is the allow-list of what may be set",
                ov.key,
                manifest.config.keys().collect::<Vec<_>>()
            );
        }
        manifest.config.insert(ov.key.clone(), ov.value.clone());
    }
    Ok(())
}

/// Load a plugin by name from the session's roots.
pub fn load_plugin(name: &str, plugin_dirs: &[PathBuf]) -> Result<Plugin> {
    let roots = plugin_roots(plugin_dirs)?;
    load_plugin_from(&roots, name)
}

/// Load a plugin by name from an explicit root list (first hit wins).
///
/// A name found in no root is a refusal that names the name **and every root
/// searched**, so an operator can see which `--plugin-dir` was consulted and in
/// what order.
pub fn load_plugin_from(roots: &[PluginRoot], name: &str) -> Result<Plugin> {
    validate_plugin_name(name)?;
    let mut searched = Vec::with_capacity(roots.len());
    for root in roots {
        searched.push(root.label.clone());
        let dir = root.path.join(name);
        let manifest_path = dir.join(PLUGIN_ENTRY);
        // An explicit --plugin-dir shadows the installed plugin of the same name.
        // That is sometimes intentional and sometimes a checkout quietly replacing
        // a reviewed plugin with its own copy, so say it out loud: the operator
        // named a directory, not which manifest they were trusting.
        if root.label != GLOBAL_ROOT_LABEL
            && manifest_path.exists()
            && roots
                .iter()
                .find(|r| r.label == GLOBAL_ROOT_LABEL)
                .is_some_and(|global| global.path.join(name).join(PLUGIN_ENTRY).exists())
        {
            eprintln!(
                "[saife] warning: plugin `{name}` from {} shadows the installed copy in {}; \
                 the shadowing manifest is the one that will run",
                root.path.join(name).display(),
                roots
                    .iter()
                    .find(|r| r.label == GLOBAL_ROOT_LABEL)
                    .map(|r| r.path.join(name).display().to_string())
                    .unwrap_or_default()
            );
        }
        if manifest_path.is_file() {
            let manifest = read_manifest(&manifest_path, name)?;
            return Ok(Plugin { dir, manifest });
        }
    }
    bail!(
        "plugin_not_found: {name} (searched: {})",
        searched.join(", ")
    )
}

/// A plugin name is one directory label. Dots and separators are refused so a
/// name can never address a path outside its root.
pub(crate) fn validate_plugin_name(name: &str) -> Result<()> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if !valid {
        bail!(
            "plugin_name_invalid: `{name}` (one directory label: lowercase letters, digits, `-`, `_`)"
        );
    }
    Ok(())
}

/// Read + validate one manifest. Every refusal below is a named error: the
/// session path prints it as-is and exits 5.
fn read_manifest(path: &Path, requested: &str) -> Result<PluginManifest> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("plugin_manifest_unreadable: {}", path.display()))?;
    let manifest: PluginManifest = serde_json::from_str(&raw)
        .map_err(|e| anyhow::anyhow!("plugin_manifest_invalid: {}: {e}", path.display()))?;
    if manifest.name != requested {
        bail!(
            "plugin_name_mismatch: {} declares `{}` but its directory is `{requested}`",
            path.display(),
            manifest.name
        );
    }
    validate_mount(&manifest.mount)?;
    if manifest.command.is_empty() || manifest.command[0].trim().is_empty() {
        bail!(
            "plugin_manifest_invalid: {}: `command` must start with a program",
            path.display()
        );
    }
    if !manifest.health.path.starts_with('/') {
        bail!(
            "plugin_manifest_invalid: {}: `health.path` must be an absolute path",
            path.display()
        );
    }
    if manifest.health.timeout_ms == 0 || manifest.health.interval_ms == 0 {
        bail!(
            "plugin_manifest_invalid: {}: `health.timeout_ms` and `health.interval_ms` must be non-zero",
            path.display()
        );
    }
    for operation in &manifest.operations {
        validate_operation(operation)
            .map_err(|e| anyhow::anyhow!("plugin_manifest_invalid: {}: {e}", path.display()))?;
    }
    Ok(manifest)
}

/// One declared `(method, path)`.
///
/// `path` may end in a single `*`, meaning "this prefix and below" — the shape an
/// HTTP gateway route declares (`/rest/api/3/*`). Everything else is refused here
/// rather than at request time: a declaration is the operator's reviewed surface,
/// so a malformed one must not silently match nothing, and it must not match more
/// than it says. Two stars (`/a/**`) and a star in the middle (`/a/*/b`) are both
/// refused because their meaning would be a pattern language this code does not
/// implement.
fn validate_operation(operation: &Operation) -> Result<()> {
    if operation.method.is_empty()
        || !operation.method.bytes().all(|b| b.is_ascii_alphabetic())
    {
        bail!(
            "operation method `{}` is not an HTTP token (letters only)",
            operation.method
        );
    }
    let path = operation.path.as_str();
    if !path.starts_with('/') {
        bail!("operation path `{path}` must start with `/`");
    }
    if path.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
        bail!("operation path `{path}` must not contain whitespace or control characters");
    }
    let stars = path.matches('*').count();
    if stars > 1 || (stars == 1 && !path.ends_with('*')) {
        bail!("operation path `{path}` may use `*` only as its final character");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn scratch(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "sandbox-plugin-{label}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A valid manifest with `extra` spliced in before the closing brace.
    fn manifest_json(name: &str, mount: &str, extra: &str) -> String {
        format!(
            r#"{{"schema_version":1,"name":"{name}","mount":"{mount}",
               "command":["python","sidecar.py"],
               "health":{{"path":"/status","timeout_ms":15000,"interval_ms":250}},
               "operations":[{{"method":"GET","path":"/"}}]{extra}}}"#
        )
        .replace('\n', "")
    }

    fn install(root: &Path, name: &str, body: &str) {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(PLUGIN_ENTRY), body).unwrap();
    }

    // ---- the repo sample is the parser's fixture -------------------------

    #[test]
    fn the_repo_sample_manifest_parses_and_validates() {
        let json = include_str!("../../plugins/tngtech/plugin.json");
        let m: PluginManifest = serde_json::from_str(json).expect("the sample must parse");
        validate_mount(&m.mount).expect("the sample's mount must be valid");
        assert_eq!(m.schema_version, 1);
        assert_eq!(m.name, "tngtech");
        assert_eq!(m.mount, "tngtech");
        assert_eq!(m.health.path, "/status");
        assert_eq!(m.health.timeout_ms, 15000);
        assert_eq!(m.health.interval_ms, 250);
        assert_eq!(m.command.first().map(String::as_str), Some("python"));
        assert_eq!(
            m.config.get("upstream").map(String::as_str),
            Some("https://www.tngtech.com/")
        );
        assert!(m.secrets.is_empty(), "the POC plugin needs no secret");
        assert_eq!(m.operations.len(), 1);
        assert_eq!(m.operations[0].method, "GET");
        assert_eq!(m.operations[0].path, "/");
    }

    // ---- declared operations ---------------------------------------------

    /// A path is exact or a prefix; there is no pattern language. The operator's
    /// declaration is the control, so a shape this code cannot honour is refused
    /// at load rather than quietly matching nothing at request time.
    #[test]
    fn an_operation_path_is_exact_or_a_trailing_prefix() {
        for good in ["/", "/build", "/rest/api/3/*", "/*"] {
            let op = Operation {
                method: "GET".into(),
                path: good.into(),
            };
            validate_operation(&op).unwrap_or_else(|e| panic!("{good} must be accepted: {e}"));
        }
        for bad in [
            "",              // no leading slash
            "rest/api/3",    // no leading slash
            "/rest/*/issue", // a star in the middle
            "/rest/**",      // two stars
            "/rest/ issue",  // whitespace
            "/rest/\u{7f}",  // control character
        ] {
            let op = Operation {
                method: "GET".into(),
                path: bad.into(),
            };
            assert!(
                validate_operation(&op).is_err(),
                "{bad:?} must be refused as a declared path"
            );
        }
    }

    #[test]
    fn an_operation_method_must_be_a_token() {
        for bad in ["", "GE T", "GET\r\nX: y", "get2"] {
            let op = Operation {
                method: bad.into(),
                path: "/".into(),
            };
            assert!(
                validate_operation(&op).is_err(),
                "{bad:?} must be refused as a method"
            );
        }
        let op = Operation {
            method: "PATCH".into(),
            path: "/".into(),
        };
        validate_operation(&op).unwrap();
    }

    // ---- M14: every shipped manifest must load ----------------------------

    /// One `config` key to the env var `sidecar.rs` exports it as
    /// (`SIDECAR_CFG_<UPPER_SNAKE>`; `env_key`: uppercase, non-alphanumeric
    /// → `_`). A mirror for tests in this module — the mapping itself is
    /// pinned in `sidecar::tests::config_keys_become_upper_snake_env_names`.
    fn sidecar_cfg_env(key: &str) -> String {
        let suffix: String = key
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .collect();
        format!("SIDECAR_CFG_{suffix}")
    }

    /// Every manifest under the repo's `plugins/` must survive the real
    /// loader. The parser's only shipped-manifest fixture used to be
    /// `plugins/tngtech`, so a manifest the whole supervisor could not even
    /// read (`ssh-gateway`, M14) shipped unnoticed.
    #[test]
    fn every_shipped_plugin_manifest_parses_and_validates() {
        let plugins = Path::new(env!("CARGO_MANIFEST_DIR")).join("plugins");
        let mut dirs: Vec<PathBuf> = std::fs::read_dir(&plugins)
            .unwrap_or_else(|e| panic!("the crate ships plugins/ next to Cargo.toml: {e}"))
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        assert!(
            dirs.len() >= 2,
            "expected the shipped plugins under {}, found {}",
            plugins.display(),
            dirs.len()
        );
        for dir in &dirs {
            let manifest_path = dir.join(PLUGIN_ENTRY);
            assert!(
                manifest_path.is_file(),
                "a plugin directory without a {}: {}",
                PLUGIN_ENTRY,
                dir.display()
            );
            let name = dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_else(|| panic!("plugin dir name is not UTF-8: {}", dir.display()));
            read_manifest(&manifest_path, name).unwrap_or_else(|e| {
                panic!("{}: {e}", manifest_path.display());
            });
        }
    }

    /// M14: `config` is `BTreeMap<String, String>`, so a JSON *number* in a
    /// shipped manifest is a parse refusal (`plugin_manifest_invalid`), never
    /// a value. Pin that the shipped `ssh-gateway` config parses, that each
    /// entry reaches the sidecar under the env name its Python actually
    /// reads, and that `max_concurrent` is a positive integer string (the
    /// sidecar's `int()` fallback would silently mask a typo as 4).
    #[test]
    fn the_shipped_ssh_gateway_config_reaches_the_sidecar_as_strings() {
        let json = include_str!("../../plugins/ssh-gateway/plugin.json");
        let m: PluginManifest = serde_json::from_str(json).unwrap_or_else(|e| {
            panic!(
                "plugins/ssh-gateway/plugin.json must parse: \
                 every `config` value is a string (M14): {e}"
            );
        });
        assert!(!m.config.is_empty(), "ssh-gateway declares config entries");
        let sidecar = include_str!("../../plugins/ssh-gateway/sidecar.py");
        for (key, value) in &m.config {
            let env_name = sidecar_cfg_env(key);
            assert!(
                sidecar.contains(&env_name),
                "the sidecar never reads {env_name} (config key {key:?}): \
                 every shipped config entry must reach the sidecar"
            );
            assert!(
                !value.trim().is_empty(),
                "config key {key:?} must not ship an empty value"
            );
        }
        let raw = m
            .config
            .get("max_concurrent")
            .expect("ssh-gateway declares `max_concurrent`");
        let parsed: u32 = raw.parse().unwrap_or_else(|_| {
            panic!("`max_concurrent` must be a positive integer string, got {raw:?}")
        });
        assert!(parsed > 0);
    }

    // ---- validation matrix -----------------------------------------------

    #[test]
    fn a_missing_schema_version_is_refused() {
        let root = scratch("no-schema");
        install(
            &root,
            "x",
            r#"{"name":"x","mount":"x","command":["python"],
                "health":{"path":"/status","timeout_ms":1,"interval_ms":1}}"#,
        );
        let err = load_plugin_from(&global_only(&root), "x")
            .expect_err("a manifest without schema_version must be refused");
        assert!(
            err.to_string().contains("schema_version"),
            "the refusal must name the missing field: {err}"
        );
    }

    #[test]
    fn an_unknown_manifest_field_is_refused() {
        let root = scratch("unknown-field");
        install(&root, "x", &manifest_json("x", "x", r#","surprise":true"#));
        let err = load_plugin_from(&global_only(&root), "x")
            .expect_err("deny_unknown_fields must refuse a stray key");
        assert!(
            err.to_string().contains("unknown field"),
            "the refusal must name the unknown field: {err}"
        );
    }

    #[test]
    fn mount_must_be_one_lowercase_dns_label() {
        for bad in [
            "",
            "Tngtech",
            "has.dot",
            "-lead",
            "with space",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert!(
                validate_mount(bad).is_err(),
                "mount {bad:?} must be refused"
            );
        }
        for good in ["tngtech", "a", "a1-b2", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"] {
            validate_mount(good).unwrap_or_else(|e| panic!("mount {good:?} must be valid: {e}"));
        }
    }

    #[test]
    fn an_empty_mount_is_refused_by_the_loader() {
        let root = scratch("empty-mount");
        install(&root, "x", &manifest_json("x", "", ""));
        let err =
            load_plugin_from(&global_only(&root), "x").expect_err("an empty mount must be refused");
        assert!(err.to_string().contains("mount"), "got: {err}");
    }

    #[test]
    fn a_command_that_does_not_start_with_a_program_is_refused() {
        let root = scratch("no-command");
        install(
            &root,
            "x",
            r#"{"schema_version":1,"name":"x","mount":"x","command":[],
                "health":{"path":"/status","timeout_ms":1,"interval_ms":1}}"#,
        );
        let err = load_plugin_from(&global_only(&root), "x")
            .expect_err("an empty command must be refused");
        assert!(err.to_string().contains("command"), "got: {err}");
    }

    #[test]
    fn a_health_path_that_is_not_absolute_is_refused() {
        let root = scratch("bad-health");
        install(
            &root,
            "x",
            r#"{"schema_version":1,"name":"x","mount":"x","command":["python"],
                "health":{"path":"status","timeout_ms":1,"interval_ms":1}}"#,
        );
        let err = load_plugin_from(&global_only(&root), "x")
            .expect_err("a relative health path must be refused");
        assert!(err.to_string().contains("health.path"), "got: {err}");
    }

    #[test]
    fn a_plugin_name_that_is_a_path_is_refused() {
        let root = scratch("bad-name");
        for bad in ["../escape", "a/b", "..", "Upper"] {
            let err = load_plugin_from(&global_only(&root), bad)
                .expect_err("a name that is not one directory label must be refused");
            assert!(
                err.to_string().contains("plugin_name_invalid"),
                "got: {err}"
            );
        }
    }

    // ---- discovery: two root kinds, first hit wins -----------------------

    fn global_only(global: &Path) -> Vec<PluginRoot> {
        plugin_roots_in(global, &[])
    }

    #[test]
    fn explicit_roots_are_searched_before_the_global_root() {
        let global = scratch("order-global");
        let a = scratch("order-a");
        let b = scratch("order-b");
        let roots = plugin_roots_in(&global, &[a.clone(), b.clone()]);
        assert_eq!(roots.len(), 3);
        assert_eq!(roots[0].label, format!("--plugin-dir {}", a.display()));
        assert_eq!(roots[1].label, format!("--plugin-dir {}", b.display()));
        assert_eq!(roots[2].label, GLOBAL_ROOT_LABEL);
        assert_eq!(roots[2].path, global);
    }

    #[test]
    fn the_first_root_holding_a_name_shadows_later_ones() {
        let global = scratch("shadow-global");
        let explicit = scratch("shadow-explicit");
        install(&global, "x", &manifest_json("x", "from-global", ""));
        install(&explicit, "x", &manifest_json("x", "from-explicit", ""));

        let roots = plugin_roots_in(&global, std::slice::from_ref(&explicit));
        let loaded = load_plugin_from(&roots, "x").expect("the explicit copy must load");
        assert_eq!(
            loaded.manifest.mount, "from-explicit",
            "an explicit root must shadow the global copy, never merge with it"
        );
        assert_eq!(
            loaded.dir,
            explicit.join("x"),
            "the sidecar's cwd is the hit"
        );
    }

    #[test]
    fn a_name_found_in_no_root_names_the_name_and_every_root_searched() {
        let global = scratch("missing-global");
        let explicit = scratch("missing-explicit");
        let roots = plugin_roots_in(&global, std::slice::from_ref(&explicit));
        let err = load_plugin_from(&roots, "tngtech").expect_err("nothing is installed here");
        let msg = err.to_string();
        assert!(msg.starts_with("plugin_not_found: tngtech"), "got: {msg}");
        assert!(
            msg.contains(&format!("--plugin-dir {}", explicit.display())),
            "the refusal must list each explicit root: {msg}"
        );
        assert!(msg.contains(GLOBAL_ROOT_LABEL), "got: {msg}");
    }

    // ---- H3's mitigations that DO exist -----------------------------------
    // docs/design/2026-11-09-security-review-verdicts.md § H3 (verdict: partial):
    // the missing `env_clear` is deferred because a malicious plugin is already
    // supervisor-privileged code — and *is* out of reach, because (a) the
    // workload cannot install one (`.saife` is a builtin deny, pinned in
    // `net/mxc/live.rs`) and (b) plugin roots come only from the operator.
    // These tests pin (b), the mitigation this module owns.

    /// Plugin roots are exactly what the operator named plus the install root.
    /// Nothing is discovered implicitly — no workspace, no cwd, no repo-local
    /// `.saife/plugins` — so a cloned repository cannot gain a host-side
    /// sidecar by being run in (the module doc's trust rule).
    #[test]
    fn plugin_roots_come_only_from_the_operator_or_the_install_root() {
        let global = scratch("roots-operator-global");
        let workspace = scratch("roots-operator-workspace");
        install(
            &workspace,
            "planted",
            &manifest_json("planted", "planted", ""),
        );

        // No `--plugin-dir` given: exactly one root, the install root. The
        // process's cwd must not appear on its own.
        let roots = plugin_roots_in(&global, &[]);
        assert_eq!(
            roots.len(),
            1,
            "only the install root may be searched without an operator flag: {roots:?}"
        );
        assert_eq!(roots[0].label, GLOBAL_ROOT_LABEL);
        assert_eq!(roots[0].path, global);
        let cwd = std::env::current_dir().expect("cwd");
        assert!(
            !roots.iter().any(|r| r.path == cwd),
            "the cwd must never become an implicit plugin root: {roots:?}"
        );

        // A plugin planted in a workspace directory is invisible: the name is
        // refused, and the refusal lists only the roots actually searched.
        let err = load_plugin_from(&roots, "planted")
            .expect_err("a workspace plugin the operator did not name must not load");
        let msg = err.to_string();
        assert!(msg.starts_with("plugin_not_found: planted"), "got: {msg}");
        assert!(
            !msg.contains(&workspace.display().to_string()),
            "the workspace must not appear as a searched root: {msg}"
        );
    }

    /// The install root must stay inside the tree every launch denies: if
    /// `global_plugins_root()` ever moves out of `~/.saife`, the workload could
    /// write a plugin that executes host-side on the next run, and the
    /// control-plane deny tests in `net/mxc/live.rs` would no longer cover this
    /// module. Green by construction; this is the coupling that makes H3's
    /// "the workload cannot install one" true.
    #[test]
    fn the_install_root_lives_inside_the_denied_control_plane() {
        let root = global_plugins_root().expect("USERPROFILE is set on every Windows host");
        let denied: Vec<std::path::PathBuf> = crate::profile::credential_denies()
            .into_iter()
            .filter(|c| c.kind == crate::profile::DenyKind::Dir)
            .map(|c| c.path)
            .collect();
        assert!(
            denied.iter().any(|d| crate::profile::path_covers(d, &root)),
            "the global plugin root {} must sit inside one of the builtin deny \
             trees {denied:?}",
            root.display()
        );
    }

    // ---- registry --------------------------------------------------------

    fn target(mount: &str, port: u16) -> FacadeTarget {
        FacadeTarget {
            operations: vec![Operation { method: "GET".into(), path: "/".into() }],
            mount: mount.to_string(),
            port,
            token: "0123456789abcdef0123456789abcdef".to_string(),
        }
    }

    #[test]
    fn the_registry_refuses_a_duplicate_mount() {
        let reg = FacadeRegistry::new();
        reg.insert(target("tngtech", 1)).expect("first insert");
        let err = reg
            .insert(target("tngtech", 2))
            .expect_err("a duplicate mount must be refused");
        assert!(err.to_string().contains("facade_mount_taken"), "got: {err}");
        assert_eq!(
            reg.lookup("tngtech").map(|t| t.port),
            Some(1),
            "the refusal must not replace the registered target"
        );
    }

    #[test]
    fn lookup_returns_none_for_an_unregistered_mount() {
        let reg = FacadeRegistry::new();
        assert!(reg.lookup("nope").is_none());
        reg.insert(target("tngtech", 9)).unwrap();
        let hit = reg.lookup("tngtech").expect("registered");
        assert_eq!(hit.port, 9);
        assert!(
            !format!("{hit:?}").contains(&hit.token),
            "Debug must redact the token"
        );
    }

    // ---- facade host parsing --------------------------------------------

    #[test]
    fn facade_hosts_are_exactly_one_label_under_the_reserved_suffix() {
        assert_eq!(facade_mount("tngtech.sandbox.invalid"), Some("tngtech"));
        assert_eq!(
            facade_mount("TNGTECH.Sandbox.Invalid"),
            Some("TNGTECH"),
            "the suffix compare is case-insensitive"
        );
        assert_eq!(
            facade_mount("sandbox.invalid"),
            None,
            "the bare suffix names no mount"
        );
        assert_eq!(
            facade_mount("tngtech.sandbox.invalid.evil.com"),
            None,
            "a lookalike suffix is not a facade host"
        );
        assert_eq!(facade_mount("a.b.sandbox.invalid"), None, "two labels");
        assert_eq!(facade_mount(".sandbox.invalid"), None, "no label");
        assert_eq!(facade_mount("api.example.com"), None);
    }
    /// The plugin name grammar: one directory label - lowercase, digits, `-`,
    /// `_`, at most 64 characters. Every refusal keeps a path traversal or a
    /// case mismatch out of a directory join.
    #[test]
    fn validate_plugin_name_is_one_lowercase_label() {
        for ok in ["saife-stats", "a1_b", "x", &"a".repeat(64)] {
            validate_plugin_name(ok).unwrap_or_else(|e| panic!("`{ok}` must pass: {e}"));
        }
        for bad in ["", "UPPER", "dot.ted", "sp ace", "sl/ash", "back\\slash", "..", "\u{e4}"] {
            assert!(validate_plugin_name(bad).is_err(), "`{bad}` must be refused");
        }
        let long = "a".repeat(65);
        assert!(validate_plugin_name(&long).is_err(), "65 characters is one too many");
    }

    /// A manifest is validated on load, and each refusal is named: the name must
    /// match its directory, the program must be spelled, the health path
    /// absolute, and both health terms non-zero. The `||`-widen mutants let a
    /// half-broken manifest through.
    #[test]
    fn a_manifest_is_validated_field_by_field() {
        // Per-process name: two test binaries (a parallel worktree, a
        // `cargo-mutants` copy of the tree) share %TEMP%, and a fixed name
        // lets one run delete the other's fixture mid-test.
        let dir = std::env::temp_dir().join(format!("saife-plugin-manifest-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let write = |file: &std::path::Path, body: &str| std::fs::write(file, body).unwrap();
        let valid = |name: &str, extra: &str| {
            format!(
                r#"{{"schema_version":1,"name":"{name}","mount":"m","command":["prog"{extra}],
                    "health":{{"path":"/healthz","timeout_ms":1000,"interval_ms":100}}}}"#
            )
        };

        let ok = dir.join("ok.json");
        write(&ok, &valid("ok", ""));
        let m = read_manifest(&ok, "ok").expect("a complete manifest loads");
        assert_eq!(m.name, "ok");
        assert_eq!(m.command, vec!["prog".to_string()]);

        // The name must equal the requested one (the directory it lives in).
        let wrong_name = dir.join("wrong.json");
        write(&wrong_name, &valid("other", ""));
        assert!(read_manifest(&wrong_name, "ok").is_err(), "a name mismatch is refused");

        // A blank program in a non-empty command list is refused: the `||`
        // widening would accept it.
        let blank = dir.join("blank.json");
        write(&blank, &valid("blank", "").replace(r#"["prog"]"#, r#"["  "]"#));
        assert!(read_manifest(&blank, "blank").is_err(), "a blank program is refused");

        // A relative health path is refused.
        let rel = dir.join("rel.json");
        write(&rel, &valid("rel", "").replace("/healthz", "healthz"));
        assert!(read_manifest(&rel, "rel").is_err(), "a relative health path is refused");

        // Either zero health term is refused (the `||` widening would accept
        // one zero when the other is set).
        let zero = dir.join("zero.json");
        write(&zero, &valid("zero", "").replace("\"interval_ms\":100", "\"interval_ms\":0"));
        assert!(read_manifest(&zero, "zero").is_err(), "a zero interval is refused");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    // ---- --plugin-config ----------------------------------------------------

    fn one_manifest() -> PluginManifest {
        serde_json::from_str(
            r#"{"schema_version":1,"name":"gh-gateway","mount":"gh",
                "command":["python","sidecar.py"],
                "health":{"path":"/status","timeout_ms":1000,"interval_ms":100},
                "config":{"policy_file":"%USERPROFILE%/default.json"}}"#,
        )
        .expect("the minimal manifest")
    }

    #[test]
    fn a_config_override_parses_the_documented_shape() {
        let ov = parse_config_override(r"gh-gateway.policy_file=C:\me\gh-acme.json").unwrap();
        assert_eq!(ov.plugin, "gh-gateway");
        assert_eq!(ov.key, "policy_file");
        assert_eq!(ov.value, r"C:\me\gh-acme.json");
        assert_eq!(ov.to_string(), r"gh-gateway.policy_file=C:\me\gh-acme.json");
    }

    #[test]
    fn a_config_override_refuses_every_malformed_shape() {
        // One case per clause: no `=`, no `.`, empty plugin, empty key, empty
        // value, an uppercase plugin (labels are lowercase), a key that is not a
        // label, and a control character (which would be a second env entry).
        for raw in [
            "no-equals",
            "no-dot=value",
            ".key=value",
            "plugin.=value",
            "plugin.key=",
            "Plugin.key=value",
            "plugin.Key=value",
            "plugin.key=a
b",
        ] {
            let err = parse_config_override(raw)
                .err()
                .unwrap_or_else(|| panic!("must refuse {raw:?}"));
            assert!(
                format!("{err:#}").contains("plugin_config_invalid"),
                "the refusal must be named: {err:#}"
            );
        }
    }

    #[test]
    fn one_key_set_twice_is_refused_rather_than_last_one_wins() {
        let raw = [
            "gh-gateway.policy_file=a.json".to_string(),
            "gh-gateway.policy_file=b.json".to_string(),
        ];
        let err = parse_config_overrides(&raw).unwrap_err();
        assert!(format!("{err:#}").contains("plugin_config_duplicate"));
    }

    #[test]
    fn an_override_for_a_plugin_this_session_does_not_load_is_refused() {
        let ovs = parse_config_overrides(&["tngtech.upstream=x".to_string()]).unwrap();
        let err = check_overrides_name_loaded_plugins(&["gh-gateway".to_string()], &ovs)
            .unwrap_err();
        assert!(format!("{err:#}").contains("plugin_config_unknown_plugin"));
    }

    #[test]
    fn an_override_changes_a_declared_key_and_may_not_add_one() {
        let mut manifest = one_manifest();
        let ovs = parse_config_overrides(&[
            "gh-gateway.policy_file=%USERPROFILE%/acme.json".to_string()
        ])
        .unwrap();
        apply_config_overrides(&mut manifest, "gh-gateway", &ovs).unwrap();
        assert_eq!(
            manifest.config.get("policy_file").map(String::as_str),
            Some("%USERPROFILE%/acme.json"),
            "the override reaches the value the sidecar's environment is built from"
        );

        // A key the manifest does not declare is not a config value: it is an
        // environment variable nobody shipped.
        let undeclared =
            parse_config_overrides(&["gh-gateway.token=secret".to_string()]).unwrap();
        let err = apply_config_overrides(&mut manifest, "gh-gateway", &undeclared).unwrap_err();
        assert!(format!("{err:#}").contains("plugin_config_key_undeclared"));
        assert!(
            !manifest.config.contains_key("token"),
            "a refused override must not land in the manifest"
        );
    }
}
