pub mod intent;
pub mod learned;
pub mod loopback;
pub mod matcher;
/// MXC `processcontainer` containment backend (ADR-0004 Option A). Compiled
/// only with the `mxc-backend` feature; the AppContainer supervisor stays the
/// default backend (P3 flips it).
#[cfg(feature = "mxc-backend")]
pub mod mxc;
/// S-3: which process owns a proxied connection, evidence only until S-4
/// consumes it.
pub mod owner;
pub mod profile;
pub mod prompt;
pub mod proxy;
pub mod token;
pub mod upstream;

use crate::net::token::RunToken;
use crate::profile::NetworkSlice;

/// Default workload term in seconds: the `limits.workloadTimeoutSecs` default
/// (30 min), and the number [`crate::net::mxc::WORKLOAD_BUDGET`] is built from
/// (P2.1 review, item 6).
///
/// The session bound is new in P2.1 (the container used to have no deadline at
/// all), so a profile whose workload legitimately runs longer — a cold build, a
/// large download — must raise it. The default exists to bound a wedged child,
/// not to size a normal run.
pub const DEFAULT_WORKLOAD_TIMEOUT_SECS: u32 = 30 * 60;

/// Ceiling for the `limits` terms (`limits.workloadTimeoutSecs`): 7 days.
///
/// A guard against an absurd value, not a platform limit: the container's
/// `timeout_ms` is a `u32` of milliseconds (~49.7 days), so anything up to the cap
/// survives the arithmetic intact and nothing wraps. Seven days covers the case the
/// cap has to serve -- an agent left running over a weekend -- while still refusing
/// a value that can only mean a typo, which falls back to the default with a
/// warning.
///
/// This is a backstop, not the mechanism for multi-day sessions: a wedged session
/// holding a seven-day deadline is still wrong, which is what an idle watchdog is
/// for. Raise this constant only together with the container contract, whose
/// `u32` milliseconds saturate there.
pub const MAX_WORKLOAD_TIMEOUT_SECS: u32 = 7 * 24 * 60 * 60;

/// The fully-resolved network configuration for a session.
#[derive(Debug, Clone)]
pub enum NetworkConfig {
    /// `--block-net` / `none` profile: no proxy, no network capability.
    Blocked,
    /// Allow-list mode: proxy started on a random loopback port.
    ///
    /// `proxy_port` and `token` are placeholders filled in by the proxy
    /// layer when the proxy-bootstrap path lands (currently deferred —
    /// see `main.rs`). Held in the config so the resolved form stays
    /// self-describing for diagnostics and the US-3 follow-up.
    #[allow(dead_code)]
    Allow {
        allow_domain: Vec<String>,
        /// Domains always denied, checked before `allow_domain` (deny wins).
        /// Merged from the profile `network.denyDomain` and the CLI `--deny-domain`.
        deny_domain: Vec<String>,
        /// Whether the interactive prompt is shown for unlisted hosts ([G-47]).
        /// Defaults to `true` unless the profile sets `promptEnabled: false` or
        /// the CLI passes `--no-prompt`.
        prompt_enabled: bool,
        /// Action when a host is unavailable / the prompt times out: `"deny"`
        /// (default) or `"allow"`. Profile-only ([G-48]).
        on_unavailable: String,
        /// Upstream proxy URL. Parsed now, consumed in Phase 4.
        ///
        /// The two session-deadline terms (`promptTimeoutSecs`,
        /// `workloadTimeoutSecs`) are NOT here: they are top-level `limits`
        /// ([`crate::profile::LimitsSlice`]) because they bound the session, not
        /// the network policy — a `--block-net` session uses the same terms.
        upstream_proxy: Option<String>,
        profile_name: Option<String>,
        proxy_port: Option<u16>,
        token: Option<String>,
    },
}

impl NetworkConfig {
    pub fn is_blocked(&self) -> bool {
        matches!(self, NetworkConfig::Blocked)
    }

    /// Reserved for the proxy-bootstrap path (currently the supervisor
    /// dispatches on `is_blocked` alone). Tracked by the US-3 follow-up.
    #[allow(dead_code)]
    pub fn needs_proxy(&self) -> bool {
        matches!(self, NetworkConfig::Allow { .. })
    }
}

/// Proxy configuration injected into the sandboxed child's environment.
/// Carries only what the env block needs; `ProxyConfig` (used by
/// `net::proxy::spawn`) additionally holds the session id and allow-list
/// which the child process does not see.
///
/// `token` is a [`RunToken`], not a `String` (P1.6(c)). The env block
/// interpolates it into `HTTP_PROXY`/`HTTPS_PROXY` as `userinfo`
/// (`http://sandbox:<token>@127.0.0.1:<port>`), where `@` would end the userinfo
/// early and `/` would end the authority - i.e. an unsafe value there changes
/// *which host or port the child is told to use*, while the supervisor goes on
/// proving the port it actually bound. `mxc::proxy_url` has always rejected such
/// a value; this edge had no check at all, only a `String` that anybody could
/// build. Typing the field is the check: the only values that can reach the
/// interpolation are ones a `RunToken` produced.
pub struct ProxyEnv {
    pub port: u16,
    pub token: RunToken,
}

/// [`resolve_network_with`] with the facade flag off.
///
/// Kept for the resolution table tests, which read better without a trailing
/// `false`; the supervisor always goes through `resolve_network_with`, because it
/// is the one caller that knows whether plugins were requested.
#[cfg(test)]
pub fn resolve_network(
    profile_net: &NetworkSlice,
    cli_block_net: bool,
    cli_allow_domain: &[String],
    cli_deny_domain: &[String],
    cli_no_prompt: bool,
    cli_network_profile: Option<&str>,
) -> NetworkConfig {
    resolve_network_with(
        profile_net,
        cli_block_net,
        cli_allow_domain,
        cli_deny_domain,
        cli_no_prompt,
        cli_network_profile,
        false,
    )
}

/// [`resolve_network`] with the plugin-facade flag.
///
/// A session that requested a plugin needs the LISTENER, because the facade route
/// exists only in the proxy — but it must not gain an ORIGIN. With
/// `facade_requested` the two "nothing to enforce, skip the proxy" short-circuits
/// are skipped and the resolved `Allow` keeps exactly the allow-list the operator
/// declared (usually empty, i.e. every non-facade host is denied or prompted as
/// before). An explicit block still wins: `--block-net` and the `none` network
/// profile name resolve to `Blocked`, so this function grants nothing — the
/// listener such a session gets is `start_session_proxy`'s `serve_without_egress`
/// decision, and it carries `ProxyConfig::blocked` (T6.1).
#[allow(clippy::too_many_arguments)]
pub fn resolve_network_with(
    profile_net: &NetworkSlice,
    cli_block_net: bool,
    cli_allow_domain: &[String],
    cli_deny_domain: &[String],
    cli_no_prompt: bool,
    cli_network_profile: Option<&str>,
    facade_requested: bool,
) -> NetworkConfig {
    let block = cli_block_net
        || profile_net.block_net
        || cli_network_profile == Some("none")
        || profile_net.profile_name.as_deref() == Some("none");
    if block {
        return NetworkConfig::Blocked;
    }

    let mut allow: Vec<String> = Vec::new();

    let profile_name = cli_network_profile
        .map(|s| s.to_string())
        .or_else(|| profile_net.profile_name.clone());

    if let Some(name) = &profile_name {
        if let Some(builtin) = crate::net::profile::builtin_profile(name) {
            allow.extend(builtin);
        } else if name != "none" {
            eprintln!("[saife] warning: unknown network profile `{name}`");
        }
    }

    allow.extend(profile_net.allow_domain.iter().cloned());
    allow.extend(cli_allow_domain.iter().cloned());
    allow = dedupe(allow);

    // Merge deny-list from profile + CLI (deny wins over allow; checked first
    // by the proxy/prompt layer).
    let mut deny: Vec<String> = Vec::new();
    deny.extend(profile_net.deny_domain.iter().cloned());
    deny.extend(cli_deny_domain.iter().cloned());
    deny = dedupe(deny);

    // [G-47] prompt defaults to ON when the network is active, unless the
    // profile explicitly sets `promptEnabled: false` or the CLI passes
    // `--no-prompt`.
    let prompt_enabled = !cli_no_prompt && profile_net.prompt_enabled.unwrap_or(true);

    // [G-48] `onUnavailable` defaults to "deny". Profile-only field.
    // Validated against {"deny", "allow"}: an invalid value (e.g. a typo like
    // "denie") falls back to "deny" with a warning, so the resolved
    // `NetworkConfig::Allow.on_unavailable` is always either "deny" or
    // "allow" — the prompt layer (D-3.5) can then match it deterministically.
    let on_unavailable = match profile_net.on_unavailable.as_deref() {
        Some(v) if v == "deny" || v == "allow" => v.to_string(),
        Some(invalid) => {
            eprintln!(
                "[saife] invalid onUnavailable value \"{invalid}\", defaulting to \"deny\""
            );
            "deny".to_string()
        }
        None => "deny".to_string(),
    };

    // The two session-deadline terms are NOT resolved here any more: they live in
    // the profile's top-level `limits` section and are clamped by
    // `crate::profile::LimitsSlice::resolve`, which is where the session budget is
    // built from them. This slice never carried them (2026-10-25).

    // Deny-by-default: when neither an allow-list nor a deny-list is present,
    // there is nothing to enforce — skip the proxy entirely. This also avoids
    // spurious "deferred" warnings when the user passes no network flags at
    // all (the common case).
    if allow.is_empty() && deny.is_empty() && !facade_requested {
        return NetworkConfig::Blocked;
    }
    // Allow-list mode: an empty allow-list is Blocked only when the prompt is
    // off. When the prompt is on, an empty allow-list means "prompt for
    // everything" (the deny-list still hard-denies its entries).
    if allow.is_empty() && !prompt_enabled && !facade_requested {
        return NetworkConfig::Blocked;
    }

    NetworkConfig::Allow {
        allow_domain: allow,
        deny_domain: deny,
        prompt_enabled,
        on_unavailable,
        upstream_proxy: profile_net.upstream_proxy.clone(),
        profile_name,
        proxy_port: None,
        token: None,
    }
}

fn dedupe(v: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(v.len());
    for s in v {
        let key = s.to_ascii_lowercase();
        if seen.insert(key) {
            out.push(s);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_slice() -> NetworkSlice {
        NetworkSlice::default()
    }

    #[test]
    fn block_net_flag_wins_even_with_profile() {
        let cfg = resolve_network(&empty_slice(), true, &[], &[], false, Some("minimal"));
        assert!(cfg.is_blocked());
    }

    #[test]
    fn none_profile_via_profile_name_blocks() {
        let slice = NetworkSlice {
            profile_name: Some("none".into()),
            ..Default::default()
        };
        let cfg = resolve_network(&slice, false, &[], &[], false, None);
        assert!(cfg.is_blocked());
    }

    #[test]
    fn none_profile_via_cli_blocks() {
        let cfg = resolve_network(&empty_slice(), false, &[], &[], false, Some("none"));
        assert!(cfg.is_blocked());
    }

    #[test]
    fn minimal_profile_plus_cli_allow_domain_merges() {
        let cfg = resolve_network(
            &empty_slice(),
            false,
            &["github.com".into()],
            &[],
            false,
            Some("minimal"),
        );
        match cfg {
            NetworkConfig::Allow { allow_domain, .. } => {
                // minimal includes api.openai.com etc. but not github.com
                assert!(allow_domain.iter().any(|d| d == "api.openai.com"));
                assert!(allow_domain.iter().any(|d| d == "github.com"));
            }
            NetworkConfig::Blocked => panic!("expected Allow"),
        }
    }

    #[test]
    fn unknown_profile_does_not_crash() {
        // Returns Allow with just CLI/domain entries; warning printed to stderr.
        let cfg = resolve_network(
            &empty_slice(),
            false,
            &["example.com".into()],
            &[],
            false,
            Some("bogus"),
        );
        match cfg {
            NetworkConfig::Allow { allow_domain, .. } => {
                assert_eq!(allow_domain, vec!["example.com".to_string()]);
            }
            NetworkConfig::Blocked => panic!("expected Allow"),
        }
    }

    #[test]
    fn dedupe_is_case_insensitive() {
        let slice = NetworkSlice {
            allow_domain: vec!["api.anthropic.com".into(), "API.ANTHROPIC.COM".into()],
            ..Default::default()
        };
        let cfg = resolve_network(&slice, false, &[], &[], false, None);
        match cfg {
            NetworkConfig::Allow { allow_domain, .. } => {
                assert_eq!(allow_domain.len(), 1);
            }
            NetworkConfig::Blocked => panic!("expected Allow"),
        }
    }

    #[test]
    fn a_facade_only_session_gets_a_listener_and_no_origin() {
        // `--plugin` needs the proxy (that is where the facade route lives), but
        // it must not grant an origin: the allow-list stays empty and prompting
        // stays off, so every non-facade host is denied exactly as before.
        let cfg = resolve_network_with(&empty_slice(), false, &[], &[], true, None, true);
        match cfg {
            NetworkConfig::Allow {
                allow_domain,
                prompt_enabled,
                ..
            } => {
                assert!(
                    allow_domain.is_empty(),
                    "the facade must not add an allowed domain"
                );
                assert!(!prompt_enabled, "no-prompt still means no prompting");
            }
            other => panic!("expected a listener for a facade-only session, got {other:?}"),
        }
    }

    #[test]
    fn block_net_still_resolves_to_blocked_with_a_facade() {
        // `--block-net` grants no origin and no prompt, so resolution stays
        // `Blocked` even when a facade was requested. The LISTENER such a session
        // needs is the supervisor's decision (`serve_without_egress` in
        // `start_session_proxy`), and what it starts is a listener with
        // `blocked: true` — never an `Allow` whose empty lists are one learned
        // entry, or one dialog, away from an origin (T6.1).
        let cfg = resolve_network_with(&empty_slice(), true, &[], &[], false, None, true);
        assert!(cfg.is_blocked(), "--block-net must still win over --plugin");
    }

    #[test]
    fn without_a_facade_an_empty_network_is_still_blocked() {
        assert!(
            resolve_network_with(&empty_slice(), false, &[], &[], false, None, false).is_blocked(),
            "the facade flag is the only thing that keeps an empty network alive"
        );
    }

    #[test]
    fn empty_everything_yields_blocked() {
        // Deny-by-default: no flags + no profile + no allow-list → Blocked
        // (not Allow-with-empty-list, which would spuriously trigger the
        // proxy + deferred-warning path).
        let cfg = resolve_network(&empty_slice(), false, &[], &[], false, None);
        assert!(matches!(cfg, NetworkConfig::Blocked));
    }

    #[test]
    fn block_net_in_profile_slice_blocks() {
        let slice = NetworkSlice {
            block_net: true,
            ..Default::default()
        };
        let cfg = resolve_network(&slice, false, &[], &[], false, None);
        assert!(cfg.is_blocked());
    }

    #[test]
    fn json_allow_domain_only_propagates() {
        let slice = NetworkSlice {
            allow_domain: vec!["api.anthropic.com".into()],
            ..Default::default()
        };
        let cfg = resolve_network(&slice, false, &[], &[], false, None);
        match cfg {
            NetworkConfig::Allow { allow_domain, .. } => {
                assert_eq!(allow_domain, vec!["api.anthropic.com".to_string()]);
            }
            NetworkConfig::Blocked => panic!("expected Allow"),
        }
    }

    #[test]
    fn cli_profile_name_overrides_slice_profile_name() {
        let slice = NetworkSlice {
            profile_name: Some("minimal".into()),
            ..Default::default()
        };
        let cfg = resolve_network(&slice, false, &[], &[], false, Some("developer"));
        match cfg {
            NetworkConfig::Allow { allow_domain, .. } => {
                // developer includes github.com, minimal does not.
                assert!(allow_domain.iter().any(|d| d == "github.com"));
                assert_eq!(
                    allow_domain.len(),
                    crate::net::profile::builtin_profile("developer")
                        .unwrap()
                        .len()
                );
            }
            NetworkConfig::Blocked => panic!("expected Allow"),
        }
    }

    #[test]
    fn no_prompt_flag_disables_prompt() {
        let slice = NetworkSlice {
            allow_domain: vec!["a.com".into()],
            ..Default::default()
        };
        let cfg = resolve_network(&slice, false, &["a.com".into()], &[], true, None);
        match cfg {
            NetworkConfig::Allow { prompt_enabled, .. } => assert!(!prompt_enabled),
            _ => panic!("expected Allow"),
        }
    }

    #[test]
    fn prompt_defaults_on_when_network_active() {
        let slice = NetworkSlice {
            allow_domain: vec!["a.com".into()],
            ..Default::default()
        };
        let cfg = resolve_network(&slice, false, &["a.com".into()], &[], false, None);
        match cfg {
            NetworkConfig::Allow { prompt_enabled, .. } => assert!(prompt_enabled),
            _ => panic!("expected Allow"),
        }
    }

    #[test]
    fn deny_domain_merged_from_profile_and_cli() {
        let slice = NetworkSlice {
            allow_domain: vec!["a.com".into()],
            deny_domain: vec!["*.profile-evil.com".into()],
            ..Default::default()
        };
        let cfg = resolve_network(
            &slice,
            false,
            &["a.com".into()],
            &["*.cli-evil.com".into()],
            false,
            None,
        );
        match cfg {
            NetworkConfig::Allow { deny_domain, .. } => {
                assert!(deny_domain.iter().any(|d| d == "*.profile-evil.com"));
                assert!(deny_domain.iter().any(|d| d == "*.cli-evil.com"));
            }
            _ => panic!("expected Allow"),
        }
    }

    #[test]
    fn on_unavailable_defaults_to_deny() {
        let slice = NetworkSlice {
            allow_domain: vec!["a.com".into()],
            ..Default::default()
        };
        let cfg = resolve_network(&slice, false, &["a.com".into()], &[], false, None);
        match cfg {
            NetworkConfig::Allow { on_unavailable, .. } => assert_eq!(on_unavailable, "deny"),
            _ => panic!("expected Allow"),
        }
    }

    #[test]
    fn profile_prompt_enabled_false_overrides_default() {
        let slice = NetworkSlice {
            allow_domain: vec!["a.com".into()],
            prompt_enabled: Some(false),
            ..Default::default()
        };
        let cfg = resolve_network(&slice, false, &["a.com".into()], &[], false, None);
        match cfg {
            NetworkConfig::Allow { prompt_enabled, .. } => assert!(!prompt_enabled),
            _ => panic!("expected Allow"),
        }
    }

    #[test]
    fn on_unavailable_invalid_value_falls_back_to_deny() {
        // A typo like "denie" must not silently pass through; the resolved
        // on_unavailable is always either "deny" or "allow" so the prompt
        // layer (D-3.5) can match it deterministically.
        let slice = NetworkSlice {
            allow_domain: vec!["a.com".into()],
            on_unavailable: Some("denie".into()),
            ..Default::default()
        };
        let cfg = resolve_network(&slice, false, &["a.com".into()], &[], false, None);
        match cfg {
            NetworkConfig::Allow { on_unavailable, .. } => {
                assert_eq!(
                    on_unavailable, "deny",
                    "invalid onUnavailable must fall back to \"deny\""
                );
            }
            _ => panic!("expected Allow"),
        }
    }

    #[test]
    fn deny_only_mode_prompts_for_everything_not_denied() {
        // allow empty + deny non-empty + prompt on → Allow (prompt for
        // everything not in the deny-list). Exercises the branch where
        // allow.is_empty() && !deny.is_empty() skips the first Blocked
        // check and prompt_enabled keeps it off the second.
        let slice = NetworkSlice {
            deny_domain: vec!["*.evil.com".into()],
            ..Default::default()
        };
        let cfg = resolve_network(&slice, false, &[], &["*.evil.com".into()], false, None);
        match cfg {
            NetworkConfig::Allow {
                allow_domain,
                deny_domain,
                prompt_enabled,
                ..
            } => {
                assert!(
                    allow_domain.is_empty(),
                    "allow-list should be empty in deny-only mode"
                );
                assert_eq!(deny_domain, vec!["*.evil.com".to_string()]);
                assert!(
                    prompt_enabled,
                    "prompt must be on so empty allow means prompt-for-all"
                );
            }
            _ => panic!("expected Allow in deny-only mode"),
        }
    }

    #[test]
    fn no_prompt_with_deny_only_yields_blocked() {
        // allow empty + deny non-empty + prompt off → Blocked. The deny-list
        // alone can't form a usable Allow config when there is nothing to
        // allow and no prompt to ask the user. Exercises the
        // `allow.is_empty() && !prompt_enabled → Blocked` branch (deny
        // non-empty is required to reach it; otherwise the earlier
        // `allow.is_empty() && deny.is_empty()` check intercepts).
        let slice = NetworkSlice {
            deny_domain: vec!["*.evil.com".into()],
            ..Default::default()
        };
        let cfg = resolve_network(&slice, false, &[], &["*.evil.com".into()], true, None);
        assert!(
            matches!(cfg, NetworkConfig::Blocked),
            "no-prompt + deny-only must be Blocked"
        );
    }
    /// Every term of the block decision blocks ON ITS OWN: a widening of the
    /// `||` chain (`a && b || c`) silently permits a session one flag asked to
    /// block.
    #[test]
    fn each_block_term_blocks_alone() {
        use crate::profile::NetworkSlice;

        let empty = NetworkSlice::default();
        let resolve = |slice: &NetworkSlice, cli_block: bool, profile: Option<&str>| {
            super::resolve_network_with(slice, cli_block, &[], &[], true, profile, false)
        };

        // 1. --block-net alone.
        assert!(resolve(&empty, true, None).is_blocked(), "--block-net blocks");
        // 2. The profile's own block_net alone.
        let prof = NetworkSlice {
            block_net: true,
            ..Default::default()
        };
        assert!(resolve(&prof, false, None).is_blocked(), "profile block_net blocks");
        // 3. --network-profile none alone.
        assert!(resolve(&empty, false, Some("none")).is_blocked(), "CLI `none` blocks");
        // 4. The profile's name "none" alone.
        let prof = NetworkSlice {
            profile_name: Some("none".into()),
            ..Default::default()
        };
        assert!(resolve(&prof, false, None).is_blocked(), "profile `none` blocks");
    }

    /// The two predicate forms the supervisor dispatches on: blocked is exactly
    /// Blocked, needs_proxy exactly Allow.
    #[test]
    fn the_network_predicates_match_their_variants() {
        let allowed = NetworkConfig::Allow {
            allow_domain: vec!["a.example".into()],
            deny_domain: Vec::new(),
            prompt_enabled: true,
            on_unavailable: "deny".into(),
            upstream_proxy: None,
            profile_name: None,
            proxy_port: None,
            token: None,
        };
        assert!(!allowed.is_blocked());
        assert!(allowed.needs_proxy());
        assert!(NetworkConfig::Blocked.is_blocked());
        assert!(!NetworkConfig::Blocked.needs_proxy());
    }

    /// The onUnavailable whitelist: both valid spellings pass through, an
    /// invalid one degrades to deny (with a warning the test does not read).
    /// The guard-widening mutants drop one of the two valid spellings onto the
    /// invalid path.
    #[test]
    fn on_unavailable_keeps_both_valid_spellings() {
        use crate::profile::NetworkSlice;

        let resolve = |value: &str| {
            let prof = NetworkSlice {
                on_unavailable: Some(value.to_string()),
                ..Default::default()
            };
            // One allow entry: a fully empty slice is deny-by-default Blocked.
            let allows = ["a.example".to_string()];
            match super::resolve_network_with(&prof, false, &allows, &[], true, None, false) {
                super::NetworkConfig::Allow { on_unavailable, .. } => on_unavailable,
                super::NetworkConfig::Blocked => panic!("an allow entry resolves to Allow"),
            }
        };
        assert_eq!(resolve("deny"), "deny");
        assert_eq!(resolve("allow"), "allow");
        assert_eq!(resolve("denie"), "deny", "an invalid value degrades to deny");
        assert_eq!(resolve(""), "deny", "an empty value degrades to deny");
    }

}
