//! Credentials the sandboxed workload never holds.
//!
//! Three pieces, each with one job:
//!
//! * [`SecretValue`] — the type that makes a leak an accident that cannot
//!   compile into `Debug`, `Display`, JSON or an audit leaf.
//! * [`SecretStore`] — where the value lives between sessions (Windows
//!   Credential Manager, `saife/<plugin>/<NAME>`).
//! * [`resolve`] — the launch-time step that turns a manifest's declared
//!   **names** into a sidecar's environment, and refuses the session when a
//!   required name has no value.
//!
//! # The one rule this module exists to enforce
//!
//! A manifest names a secret; it never holds one. A profile, a route table and an
//! audit leaf can all be read by the workload, so none of them may carry a value.
//! The value crosses exactly one boundary — into the sidecar's environment, which
//! exists outside the container — and nothing inside the container ever receives
//! it.

pub mod store;
pub mod value;

use anyhow::{Result, bail};

pub use store::{CredManStore, SecretStore, target_for, validate_secret_name};
pub use value::SecretValue;

use crate::plugin::PluginManifest;

/// One resolved name/value pair, in manifest order.
///
/// `Debug` is derived and that is safe: `SecretValue`'s own `Debug` prints a
/// marker, so the derived output can never contain a value.
#[derive(Debug)]
pub struct ResolvedSecret {
    pub name: String,
    pub value: SecretValue,
}

impl ResolvedSecret {
    /// The environment variable the sidecar reads it from:
    /// `SIDECAR_SECRET_<NAME>`.
    pub fn env_name(&self) -> String {
        secret_env_name(&self.name)
    }
}

/// The environment variable a secret **name** becomes.
///
/// One spelling, used by the spawn path and by the diagnostic that says which
/// variable a sidecar will not see. A second `format!` at the call site is how
/// the two drift.
pub fn secret_env_name(name: &str) -> String {
    format!("SIDECAR_SECRET_{name}")
}

/// Read every secret `manifest` declares, in declaration order.
///
/// A required name with no stored value is a refusal **before any process
/// starts** (`secret_missing`), for the same reason the sidecar health gate fails
/// closed: asking for a capability and silently not getting it is the failure
/// mode this project exists to prevent. An optional name that is absent is
/// skipped, so a plugin can degrade honestly (its sidecar sees no
/// `SIDECAR_SECRET_*` for it and refuses the route that needs it).
///
/// Reached only from the MXC session path (plugins are `--backend mxc` only), so
/// the function has no caller in a build without that feature.
#[cfg_attr(not(feature = "mxc-backend"), allow(dead_code))]
pub fn resolve(
    manifest: &PluginManifest,
    store: &dyn SecretStore,
) -> Result<Vec<ResolvedSecret>> {
    let mut resolved = Vec::with_capacity(manifest.secrets.len());
    for declared in &manifest.secrets {
        validate_secret_name(&declared.name)?;
        let target = target_for(&manifest.name, &declared.name)?;
        match store.read(&target)? {
            Some(value) => resolved.push(ResolvedSecret {
                name: declared.name.clone(),
                value,
            }),
            None if declared.required => {
                bail!(
                    "secret_missing{{{}/{}}}: no stored value; run `saife secret set {} {}`",
                    manifest.name,
                    declared.name,
                    manifest.name,
                    declared.name
                );
            }
            None => {
                if std::env::var_os("SAIFE_DIAG").is_some() {
                    // The derived environment-variable name is not printed: it is
                    // built from the secret's name, and CodeQL classifies anything
                    // derived from a secret as clear-text logging - a classification
                    // worth keeping true by not printing the derivation at all.
                    eprintln!(
                        "[saife] SAIFE_DIAG: plugin '{}' declares optional secret '{}' with no stored value; the sidecar will see no value for it",
                        manifest.name, declared.name
                    );
                }
            }
        }
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugin::PluginManifest;

    fn manifest(name: &str, secrets: &str) -> PluginManifest {
        let json = format!(
            r#"{{"schema_version":1,"name":"{name}","mount":"{name}",
                "command":["python","sidecar.py"],
                "health":{{"path":"/status","timeout_ms":1000,"interval_ms":100}},
                "secrets":{secrets}}}"#
        );
        serde_json::from_str(&json).expect("the test manifest must parse")
    }

    #[test]
    fn a_required_secret_is_resolved_in_declaration_order() {
        let m = manifest(
            "jira",
            r#"[{"name":"API_TOKEN","required":true},{"name":"USER","required":true}]"#,
        );
        let store = store::MemoryStore::seeded(&[
            ("saife/jira/API_TOKEN", "token-value"),
            ("saife/jira/USER", "bot@example.test"),
        ]);
        let resolved = resolve(&m, &store).unwrap();
        assert_eq!(resolved.len(), 2);
        assert_eq!(resolved[0].name, "API_TOKEN");
        assert_eq!(resolved[0].value.expose(), "token-value");
        assert_eq!(resolved[0].env_name(), "SIDECAR_SECRET_API_TOKEN");
        assert_eq!(resolved[1].name, "USER");
    }

    #[test]
    fn a_missing_required_secret_refuses_and_names_the_command() {
        let m = manifest("jira", r#"[{"name":"API_TOKEN","required":true}]"#);
        let store = store::MemoryStore::seeded(&[]);
        let error = resolve(&m, &store).unwrap_err().to_string();
        assert!(error.contains("secret_missing{jira/API_TOKEN}"), "{error}");
        assert!(error.contains("saife secret set jira API_TOKEN"), "{error}");
    }

    #[test]
    fn a_missing_optional_secret_is_skipped() {
        let m = manifest(
            "jira",
            r#"[{"name":"API_TOKEN","required":true},{"name":"EXTRA","required":false}]"#,
        );
        let store = store::MemoryStore::seeded(&[("saife/jira/API_TOKEN", "v")]);
        let resolved = resolve(&m, &store).unwrap();
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].name, "API_TOKEN");
    }

    /// One plugin's manifest cannot read another plugin's entry, even when the
    /// name matches.
    #[test]
    fn resolution_reads_only_the_manifest_own_namespace() {
        let m = manifest("jira", r#"[{"name":"API_TOKEN","required":true}]"#);
        let store = store::MemoryStore::seeded(&[("saife/github/API_TOKEN", "other")]);
        let error = resolve(&m, &store).unwrap_err().to_string();
        assert!(error.contains("secret_missing"), "{error}");
    }

    /// The refusal message is what reaches a terminal and a bug report, so it
    /// must not contain the value it is talking about.
    #[test]
    fn no_rendered_form_of_a_resolution_contains_a_value() {
        let m = manifest("jira", r#"[{"name":"API_TOKEN","required":true}]"#);
        let store = store::MemoryStore::seeded(&[("saife/jira/API_TOKEN", "s3cr3t-value")]);
        let resolved = resolve(&m, &store).unwrap();
        let rendered = format!("{resolved:?}");
        assert!(!rendered.contains("s3cr3t"), "resolution leaked: {rendered}");
        assert!(rendered.contains("API_TOKEN"));
    }
}
