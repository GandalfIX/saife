//! Where a credential lives: Windows Credential Manager, one entry per
//! `saife/<plugin>/<NAME>`, read by the supervisor only.
//!
//! The `SecretStore` trait exists so the launch path can be tested without a
//! credential vault: the tests inject [`MemoryStore`], and no test ever writes to
//! the operator's real store.
//!
//! # Why CredMan and not a file
//!
//! A file under `%LOCALAPPDATA%` is readable by the sandboxed workload, because
//! the workload runs as the same user with a filesystem policy that grants
//! `%APPDATA%` (only `.ssh`, `.aws`, `.azure` and `.gnupg` are denied). CredMan
//! entries are reached through LSASS by target name, not by opening a path, so a
//! workload cannot find them by listing a directory. That is a weaker boundary
//! than it sounds — see the note on the store's real threat model in
//! `docs/USER-GUIDE.md` — but it is strictly better than a file the workload can
//! read.

use anyhow::{Context, Result, bail};
use windows::Win32::Foundation::FILETIME;
use windows::Win32::Security::Credentials::{
    CREDENTIALW, CRED_TYPE_GENERIC, CRED_PERSIST_LOCAL_MACHINE, CredDeleteW, CredEnumerateW,
    CredFree, CredReadW, CredWriteW,
};
use windows::core::HSTRING;

use super::SecretValue;

/// The prefix every entry this supervisor owns starts with.
pub const TARGET_PREFIX: &str = "saife/";

/// One stored credential, without its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretMeta {
    /// The full target, `saife/<plugin>/<NAME>`.
    pub target: String,
    /// The plugin the entry belongs to, from the target.
    pub plugin: String,
    /// The declared name, from the target.
    pub name: String,
    /// Eight hex characters of SHA-256 of the value. Never the value.
    pub fingerprint: String,
}

/// Read, write and remove this user's credentials.
///
/// `&self` and `Send + Sync` because the launch path resolves several names in
/// one pass and tests hand a `&dyn SecretStore` to functions that also spawn
/// processes.
pub trait SecretStore: Send + Sync {
    /// The value stored at `target`, or `None` when the entry does not exist.
    ///
    /// Reached from `resolve` (the MXC session path) and from the tests; the CLI
    /// uses `write`, `list` and `delete`. Expected to be unreferenced in a build
    /// without `mxc-backend`.
    #[cfg_attr(not(feature = "mxc-backend"), allow(dead_code))]
    fn read(&self, target: &str) -> Result<Option<SecretValue>>;
    /// Create or replace `target`.
    fn write(&self, target: &str, value: &SecretValue) -> Result<()>;
    /// Remove `target`; `false` when it did not exist.
    fn delete(&self, target: &str) -> Result<bool>;
    /// Every entry this supervisor owns, optionally only one plugin's.
    fn list(&self, plugin: Option<&str>) -> Result<Vec<SecretMeta>>;
}

/// Whether `name` can become `SIDECAR_SECRET_<NAME>` without escaping anything.
///
/// Uppercase letters, digits and `_`, starting with a letter: the name is used as
/// an environment-variable suffix, so a name that is not a legal env-var suffix
/// would either be unreadable by the sidecar or (worse) silently address a
/// different variable.
pub fn validate_secret_name(name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    let ok = !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_uppercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_');
    if !ok {
        bail!(
            "secret_name_invalid: `{name}` (uppercase letters, digits and `_`, starting with a letter)"
        );
    }
    Ok(())
}

/// The CredMan target for one plugin's secret.
///
/// The plugin label is part of the target so one plugin's store entry cannot be
/// addressed by another plugin's manifest: `saife/jira/API_TOKEN` and
/// `saife/github/API_TOKEN` are different entries, and an operator reading
/// `saife secret list` sees which plugin owns each one.
pub fn target_for(plugin: &str, name: &str) -> Result<String> {
    crate::plugin::validate_plugin_name(plugin)?;
    validate_secret_name(name)?;
    Ok(format!("{TARGET_PREFIX}{plugin}/{name}"))
}

/// Split a target back into `(plugin, name)`, or `None` for a foreign entry.
fn parse_target(target: &str) -> Option<(String, String)> {
    let rest = target.strip_prefix(TARGET_PREFIX)?;
    let (plugin, name) = rest.split_once('/')?;
    if plugin.is_empty() || name.is_empty() || name.contains('/') {
        return None;
    }
    Some((plugin.to_string(), name.to_string()))
}

/// `ERROR_NOT_FOUND` as an HRESULT, which is how the CredMan wrappers report a
/// missing target.
///
/// `CredReadW` does not return a distinguishable status: it fails, and the code
/// is the only way to tell "no such credential" from "the vault refused you".
/// Treating both as `None` would make a locked vault read as an empty store.
const ERROR_NOT_FOUND_HRESULT: i32 = 0x8007_0490u32 as i32;

fn is_not_found(error: &windows::core::Error) -> bool {
    error.code().0 == ERROR_NOT_FOUND_HRESULT
}

/// The real store: Windows Credential Manager, generic credentials, user scope.
#[derive(Debug, Default, Clone, Copy)]
pub struct CredManStore;

impl CredManStore {
    pub fn new() -> Self {
        Self
    }
}

impl SecretStore for CredManStore {
    fn read(&self, target: &str) -> Result<Option<SecretValue>> {
        // The out-parameter starts UNINITIALISED, not null. `CredReadW` writes it
        // on success and `assume_init` is the only read, so the pointer is never a
        // null that a later deref could trust. Starting at `null_mut()` is what
        // `rust/access-invalid-pointer` reports - correctly, since a null start is
        // indistinguishable from a dangling pointer to the analysis, and a guard
        // does not change that (docs/plans/2026-10-26-codeql-triage.md, C3).
        let mut out = std::mem::MaybeUninit::<*mut CREDENTIALW>::uninit();
        // SAFETY: `target` is a valid HSTRING for the call's duration and `out` is
        // a valid out-pointer for exactly that type. On success the callee
        // allocates, and we free exactly that pointer below.
        let result = unsafe {
            CredReadW(
                &HSTRING::from(target),
                CRED_TYPE_GENERIC,
                None,
                out.as_mut_ptr(),
            )
        };
        match result {
            Ok(()) => {}
            Err(e) if is_not_found(&e) => return Ok(None),
            Err(e) => {
                return Err(anyhow::anyhow!(
                    "secret_store_unreadable: {target}: {e}"
                ));
            }
        }
        // SAFETY: a successful `CredReadW` wrote one valid pointer (the only branch
        // that reaches here), and the struct's blob pointer/size describe a buffer
        // inside the same allocation. The bytes are copied before it is freed.
        let credential = unsafe { out.assume_init() };
        let value = unsafe {
            let c = &*credential;
            let size = c.CredentialBlobSize as usize;
            // An empty blob can come back with a NULL pointer, and
            // `from_raw_parts` requires a non-null pointer even when the length is
            // zero. A stored-but-empty value is empty, not a fault.
            let text = if size == 0 {
                Ok("")
            } else {
                let bytes = std::slice::from_raw_parts(c.CredentialBlob, size);
                std::str::from_utf8(bytes).map_err(|_| {
                    anyhow::anyhow!("secret_store_not_utf8: {target} is not a UTF-8 string")
                })
            };
            CredFree(credential as *const std::ffi::c_void);
            text.map(|t| SecretValue::new(t.to_string()))
        }?;
        Ok(Some(value))
    }

    fn write(&self, target: &str, value: &SecretValue) -> Result<()> {
        let blob = value.expose().as_bytes();
        if blob.len() > 2560 {
            // CRED_MAX_CREDENTIAL_BLOB_SIZE. Refusing here beats a truncated
            // credential that fails at the upstream with a confusing 401.
            bail!(
                "secret_too_long: {target} is {} bytes; Credential Manager accepts 2560",
                blob.len()
            );
        }
        let target = HSTRING::from(target);
        let user = HSTRING::from("");
        let credential = CREDENTIALW {
            Flags: Default::default(),
            Type: CRED_TYPE_GENERIC,
            TargetName: windows::core::PWSTR(target.as_ptr() as *mut u16),
            Comment: windows::core::PWSTR::null(),
            LastWritten: FILETIME::default(),
            CredentialBlobSize: blob.len() as u32,
            // The API takes a mutable pointer but does not write through it; the
            // value lives in the caller's `SecretValue` for the call's duration.
            CredentialBlob: blob.as_ptr() as *mut u8,
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            AttributeCount: 0,
            Attributes: std::ptr::null_mut(),
            TargetAlias: windows::core::PWSTR::null(),
            UserName: windows::core::PWSTR(user.as_ptr() as *mut u16),
        };
        // SAFETY: the struct and every pointer it holds are valid for the
        // duration of the call, and `CredWriteW` copies them.
        unsafe { CredWriteW(&credential, 0) }
            .with_context(|| format!("secret_store_unwritable: {}", target))
    }

    fn delete(&self, target: &str) -> Result<bool> {
        // SAFETY: plain call with a valid string and no out-parameters.
        match unsafe { CredDeleteW(&HSTRING::from(target), CRED_TYPE_GENERIC, None) } {
            Ok(()) => Ok(true),
            Err(e) if is_not_found(&e) => Ok(false),
            Err(e) => Err(anyhow::anyhow!("secret_store_unwritable: {target}: {e}")),
        }
    }

    fn list(&self, plugin: Option<&str>) -> Result<Vec<SecretMeta>> {
        let filter = match plugin {
            Some(p) => {
                crate::plugin::validate_plugin_name(p)?;
                format!("{TARGET_PREFIX}{p}/*")
            }
            None => format!("{TARGET_PREFIX}*"),
        };
        let mut count: u32 = 0;
        let mut array: *mut *mut CREDENTIALW = std::ptr::null_mut();
        // SAFETY: valid filter, valid out-pointers. On success the callee
        // allocates one array of pointers; `CredFree` releases that array once.
        let result = unsafe {
            CredEnumerateW(&HSTRING::from(filter.as_str()), None, &mut count, &mut array)
        };
        match result {
            Ok(()) => {}
            Err(e) if is_not_found(&e) => return Ok(Vec::new()),
            Err(e) => return Err(anyhow::anyhow!("secret_store_unreadable: {filter}: {e}")),
        }
        let mut out = Vec::with_capacity(count as usize);
        // SAFETY: `count` entries were written and the array is not aliased.
        unsafe {
            for i in 0..count as usize {
                let credential = *array.add(i);
                if credential.is_null() {
                    continue;
                }
                let c = &*credential;
                let target = c.TargetName.to_string().unwrap_or_default();
                let Some((plugin, name)) = parse_target(&target) else {
                    // Another tool's entry on a shared machine: not ours to
                    // list, and the name would be useless to the operator.
                    continue;
                };
                let blob = std::slice::from_raw_parts(
                    c.CredentialBlob,
                    c.CredentialBlobSize as usize,
                );
                // A blob that is not UTF-8 still exists; it just has no
                // fingerprint. Listing it by name beats hiding it.
                let fingerprint = match std::str::from_utf8(blob) {
                    Ok(text) => SecretValue::new(text).fingerprint(),
                    Err(_) => "????????".to_string(),
                };
                out.push(SecretMeta {
                    target,
                    plugin,
                    name,
                    fingerprint,
                });
            }
            CredFree(array as *const std::ffi::c_void);
        }
        out.sort_by(|a, b| (&a.plugin, &a.name).cmp(&(&b.plugin, &b.name)));
        Ok(out)
    }
}

/// An in-memory store for tests. Never installed anywhere.
#[cfg(test)]
#[derive(Debug, Default)]
pub struct MemoryStore {
    entries: std::sync::Mutex<std::collections::BTreeMap<String, String>>,
}

#[cfg(test)]
impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed an entry without going through `write` (tests build stores directly).
    pub fn seeded(entries: &[(&str, &str)]) -> Self {
        let store = Self::default();
        for (target, value) in entries {
            store
                .entries
                .lock()
                .expect("memory store lock")
                .insert((*target).to_string(), (*value).to_string());
        }
        store
    }
}

#[cfg(test)]
impl SecretStore for MemoryStore {
    fn read(&self, target: &str) -> Result<Option<SecretValue>> {
        Ok(self
            .entries
            .lock()
            .expect("memory store lock")
            .get(target)
            .map(|v| SecretValue::new(v.clone())))
    }

    fn write(&self, target: &str, value: &SecretValue) -> Result<()> {
        self.entries
            .lock()
            .expect("memory store lock")
            .insert(target.to_string(), value.expose().to_string());
        Ok(())
    }

    fn delete(&self, target: &str) -> Result<bool> {
        Ok(self
            .entries
            .lock()
            .expect("memory store lock")
            .remove(target)
            .is_some())
    }

    fn list(&self, plugin: Option<&str>) -> Result<Vec<SecretMeta>> {
        let entries = self.entries.lock().expect("memory store lock");
        let mut out = Vec::new();
        for (target, value) in entries.iter() {
            let Some((owner, name)) = parse_target(target) else {
                continue;
            };
            if plugin.is_some_and(|p| p != owner) {
                continue;
            }
            out.push(SecretMeta {
                target: target.clone(),
                plugin: owner,
                name,
                fingerprint: SecretValue::new(value.clone()).fingerprint(),
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_target_names_the_plugin_so_two_plugins_cannot_share_one_entry() {
        assert_eq!(target_for("jira", "API_TOKEN").unwrap(), "saife/jira/API_TOKEN");
        assert_ne!(
            target_for("jira", "API_TOKEN").unwrap(),
            target_for("github", "API_TOKEN").unwrap()
        );
    }

    #[test]
    fn a_secret_name_must_be_an_env_var_suffix() {
        for good in ["A", "API_TOKEN", "TOKEN_2"] {
            validate_secret_name(good).unwrap_or_else(|e| panic!("{good}: {e}"));
        }
        for bad in ["", "api_token", "1TOKEN", "TOKEN-NAME", "TO KEN", "TOKEN/NAME"] {
            assert!(validate_secret_name(bad).is_err(), "{bad} must be refused");
        }
    }

    /// A target is the only thing a plugin manifest names, so a plugin label that
    /// could escape its own entry (a dot, a slash, a separator) has to be refused
    /// here rather than at the store.
    #[test]
    fn a_target_refuses_a_plugin_label_that_is_not_one_directory_name() {
        for bad in ["../jira", "jira/sub", "", "JIRA"] {
            assert!(target_for(bad, "API_TOKEN").is_err(), "{bad} must be refused");
        }
    }

    #[test]
    fn foreign_entries_are_not_listed() {
        let store = MemoryStore::seeded(&[
            ("saife/jira/API_TOKEN", "one"),
            ("saife/github/API_TOKEN", "two"),
            ("other/jira/API_TOKEN", "not ours"),
            ("saife/", "no name"),
        ]);
        let all = store.list(None).unwrap();
        assert_eq!(all.len(), 2, "{all:?}");
        assert_eq!(all[0].plugin, "github");
        assert_eq!(all[1].plugin, "jira");
        let jira = store.list(Some("jira")).unwrap();
        assert_eq!(jira.len(), 1);
        assert_eq!(jira[0].target, "saife/jira/API_TOKEN");
    }

    #[test]
    fn a_listing_carries_a_fingerprint_and_never_the_value() {
        let store = MemoryStore::seeded(&[("saife/jira/API_TOKEN", "s3cr3t")]);
        let listing = store.list(None).unwrap();
        let rendered = format!("{listing:?}");
        assert!(!rendered.contains("s3cr3t"), "listing leaked: {rendered}");
        assert_eq!(listing[0].fingerprint.len(), 8);
    }

    #[test]
    fn read_write_delete_round_trip() {
        let store = MemoryStore::new();
        let target = target_for("jira", "API_TOKEN").unwrap();
        assert!(store.read(&target).unwrap().is_none());
        store.write(&target, &SecretValue::new("v1")).unwrap();
        assert_eq!(store.read(&target).unwrap().unwrap().expose(), "v1");
        store.write(&target, &SecretValue::new("v2")).unwrap();
        assert_eq!(store.read(&target).unwrap().unwrap().expose(), "v2");
        assert!(store.delete(&target).unwrap());
        assert!(!store.delete(&target).unwrap());
        assert!(store.read(&target).unwrap().is_none());
    }
}
