# Per-session plugin configuration — one plugin directory, many policies

**Goal:** one `gh-gateway` (and one of any other plugin) on disk, with the policy and
credential chosen per session, so "session A sees repo X, session B sees repo Y" needs
no second plugin directory and no second copy of the code.

**The problem, precisely:** a plugin's *name* is currently its only selector. It keys
the directory (`<root>/<name>/plugin.json`), the policy path (the manifest's
`config.policy_file`) and the credential (`saife/<plugin>/<NAME>`, resolved by
`src/secret/mod.rs` from `manifest.name`). A session cannot override any of the three,
so the only way to give two sessions different policies is to install two plugin names —
and with that, two copies of the manifest, at least, and a hard-linked `sidecar.py`
(WORKAROUND, `plugins/gh-gateway/new-instance.ps1`).

---

## 1. Decisions

**D-1 — Add `--plugin-config <plugin>.<key>=<value>` (repeatable) to `saife run`.**
It overrides one `config` entry of one plugin for one session. The operator's command
line stays the trust decision, exactly like `--plugin-dir`.

```
saife run --plugin gh-gateway --plugin-config gh-gateway.policy_file=%USERPROFILE%\.saife\gh-acme.json -- <agent>
```

Rejected: reading the policy from the workspace (a workload-writable file could widen its
own policy — the sandbox would configure its own escape), and auto-discovery of a policy
next to the plugin (it re-creates the "which file won" ambiguity that
`policy_unusable` exists to kill).

**D-2 — Only keys the manifest already declares in `config` may be overridden.** A key
the manifest does not have is refused (`plugin_config_key_undeclared`), so the flag
cannot introduce configuration the shipped manifest never had. No new manifest field, no
schema change: the allow-list is the manifest itself.

**D-3 — Refusals are fail-closed and named.** Unknown plugin (`plugin_config_unknown_plugin`),
undeclared key (`plugin_config_key_undeclared`), malformed pair
(`plugin_config_invalid`), and two overrides for one key in one session
(`plugin_config_duplicate`). Each refuses the session before any sidecar spawns.

**D-4 — The override is auditable.** The session's root audit leaf records
`plugin_config: {plugin, key, value}` — the value is a path or a limit, never a secret
(`secrets[]` stays the only secret channel).

**D-5 — A policy may name its credential, so one token per policy is possible.**
A second, plugin-side change: with `secrets: []` (or the name declared optional), the
policy gains `credential: "ACME_TOKEN"`, and the sidecar reads
`saife/<plugin>/ACME_TOKEN` from Credential Manager itself (it already runs host-side as
the user, and `SIDECAR_PLUGIN` tells it the namespace). Today one plugin name means one
token, which forces either "one token that reaches both repositories" or a plugin per
repository. With D-5, a session's *policy file* carries {verbs, repos, credential}, and
the plugin directory carries code only.

Rejected for now: letting `--plugin-config` name a secret — `set` reads from stdin to keep
values out of argv and history, and an argv-borne secret would undo that.

---

## 2. Slices, each with the test that pins it

| # | slice | test |
|---|---|---|
| 1 | parse `--plugin-config` into `Vec<(plugin, key, value)>` | clap accepts repeatables; `-h` names the shape |
| 2 | validate against the loaded manifest before the spawn | table test over the four refusals; a refused session spawns nothing |
| 3 | apply the override to the sidecar's environment | the sidecar sees the overridden `SIDECAR_CFG_<KEY>`; the un-overridden keys are unchanged |
| 4 | audit leaf records the override | leaf contains plugin/key/value, and no `SIDECAR_SECRET_*` value appears |
| 5 | sidecar: policy `credential` key, read from CredMan | unit test with a fake store; live: `/status` reports `credential: true` for a policy naming a stored name |
| 6 | docs: plugin README drops the "instance per repository" workaround | the two-session recipe becomes one directory, two policy files |

## 3. What changes for an operator

Before: one plugin directory per repository set, a hard link per instance, one token per
instance.

After: one `gh-gateway`, N policy files, and a command line that names one:

```powershell
saife run --plugin gh-gateway --plugin-config gh-gateway.policy_file=%USERPROFILE%\.saife\gh-acme.json  -- <agent>
saife run --plugin gh-gateway --plugin-config gh-gateway.policy_file=%USERPROFILE%\.saife\gh-other.json -- <agent>
```

The mount stays `gh` in both, so the agent skill and the audit leaf do not change; the
agent still learns its repositories from `/verbs`.

## 4. Non-goals

- repository-local plugin discovery (a cloned repo must never gain host-side execution);
- carrying plugin config in a *profile* (profiles are filesystem/network rules, and a
  profile can be shipped with a project);
- per-call policy selection (the policy is a launch decision, not a request parameter);
- a policy format that merges sections (D-1 already gives the selector).

## 5. What the first implementation changed

- **The audit record is an appended `PLUGIN_CONFIG` event, not a field in the root
  leaf.** The root is armed before any plugin loads (it must exist even for a session
  that dies in setup), and the override is only validated once a manifest is in hand.
  Appending keeps the chain in the order things actually happened: root, then the
  override, then the spawn.
- **A duplicate `(plugin, key)` pair is refused too** (`plugin_config_duplicate`) — the
  plan only listed the three checks above. Two overrides of one key would make the
  winner a matter of argv order.
- **The credential is resolved environment-first, store-second.** The supervisor still
  resolves the names a manifest declares, so a policy naming the default (`GITHUB_TOKEN`)
  keeps one resolution path; the store is read only when the environment has no value
  for the policy's name. The manifest's `GITHUB_TOKEN` declaration became `required:
  false`, because a required declaration would refuse a session whose policy names a
  different credential.
- **The instance-stamping workaround was deleted** in the same change, not kept beside
  the flag: two ways to do one thing is how a documented path rots.
