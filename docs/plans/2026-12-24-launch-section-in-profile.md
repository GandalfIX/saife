# A `launch` section in the profile — one name, one command line

**Goal:** a repeated launch becomes one short command line. Today the same five
options are retyped for every opencode session:

```powershell
saife run --profile opencode --plugin mcp `
  --plugin-config mcp.policy_file=%USERPROFILE%\.saife\mcp\blender-mcp.json `
  --allow-host-loopback -- opencode --standalone
```

Target:

```powershell
saife run --profile blender-opencode
```

With the workload command in the profile, the operator names the profile and
nothing else.

**The problem, precisely:** the profile carries the durable policy (grants,
network, limits, clipboard, env) and nothing about the launch. Every option that
describes *how this tool is launched* — the plugin, its policy file, the
loopback opt-in, the workload command line — is CLI-only and lives only in the
operator's shell history. The profile is the reusable unit; the launch is not.

A note on `--standalone`: it is opencode's flag, not saife's. It must live in a
file the operator edits when opencode changes, never in `src/harnesses.rs`. The
profile is that file.

---

## 1. Decisions

**D-1 — Add a top-level `launch` section to the profile schema.** It carries
the per-launch options that are CLI-only today, plus the workload command.

```json
{
  "meta": { "name": "blender-opencode", "version": "1.0.0", "schema_version": 1 },
  "extends": ["opencode"],
  "launch": {
    "command": ["opencode", "--standalone"],
    "plugins": ["mcp"],
    "plugin_config": {
      "mcp": { "policy_file": "$USERPROFILE/.saife/mcp/blender-mcp.json" }
    },
    "allow_host_loopback": true
  }
}
```

The child inherits the whole opencode policy (grants, domains, limits,
clipboard) through `extends`. The `launch` section adds only the launch.

`command` is a list of words, never a string with quoting rules. It runs
through the existing `CreateProcessW` path unchanged: no shell, no `PATHEXT`
(`src/bin/saife-launch.rs`), so a `.cmd` shim cannot be named there either.

`plugin_config` values are paths and take the same closed variable set as
`filesystem` (`$USERPROFILE`, `$HOME`, `$APPDATA`, …); an unknown token is a
hard error there too, so the profile stays machine-independent.

**D-2 — The launch section is honoured only from the operator profile store.**
`%USERPROFILE%\.saife\profiles\<name>.json` is the store. A file that carries a
`launch` section and resolves outside it — an absolute path to a tracked sample
or to a cloned repository — is refused by name before anything spawns:

```
launch section in C:\work\repo\profiles\x.json ignored: the launch section is
honoured only inside C:\Users\<you>\.saife\profiles. Copy the file there, or
pass the options on the command line.
```

Refused, not ignored: a session that silently drops `plugins` would start
without its tools and look broken.

The reason is the same one that forbids relative profile paths (CR-10) and
repo-local plugins (`--plugin-dir`): cloning a repository must not gain host
side code execution, loopback reach, or LAN reach from the act of running
`saife run` in it. A policy-only profile outside the store keeps working
exactly as today.

**D-3 — The launch section carries exactly these keys, and no others.**

| key | type | CLI form it replaces |
|---|---|---|
| `command` | array of strings | the words after `--` |
| `plugins` | array of names | `--plugin` |
| `plugin_config` | `{plugin: {key: value}}` | `--plugin-config` |
| `allow_host_loopback` | bool | `--allow-host-loopback` |
| `allow_lan` | bool | `--allow-lan` |
| `runner` | bool | `--runner` |
| `no_capabilities` | bool | `--no-capabilities` |
| `no_interactive` | bool | `--no-interactive` |
| `audit_strict` | bool | `--audit-strict` |

These stay CLI-only, on purpose:

* `--expose-credential` — a loud per-session decision, named on stderr and
  written to the audit leaf. A stored flag makes exposure the quiet default of
  every launch.
* `--plugin-dir` — the trust boundary for host-side plugin code. One store
  rule, one place; a second answer in the profile re-opens the question D-2
  settles.
* `--backend` — machine state (elevation, tier), not workload policy.
* `--sid`, `--print-sid` — debugging.

`--no-prompt` needs no key: `network.prompt_enabled: false` already is it.
`--clipboard` already maps to `ui.clipboard`. The policy flags (`--allow`,
`--read-only`, `--allow-domain`, …) already have their keys.

**D-4 — Merge rules across `extends` follow the existing shape, with one
exception.** Scalars use `Option<T>` so "silent" is not "false"; the child
settles a key, and parents that disagree on a key no child sets are refused the
way `limits` already is. `plugins` concatenates and dedupes. `plugin_config`
merges per `(plugin, key)`, child wins. `command` is the exception: a child's
`command` REPLACES the parent's whole list — concatenating two command lines
produces a third program nobody wrote.

**D-5 — The command line still wins, and still appends.** With a profile that
carries `launch`:

* `--plugin X` appends to `launch.plugins`.
* `--plugin-config P.K=V` overrides the same `(P, K)`; a duplicate for one key
  after the merge is the existing `plugin_config_duplicate` refusal.
* the booleans OR with the profile (`--allow-host-loopback` can add the opt-in,
  no flag removes it).
* a non-empty command after `--` REPLACES `launch.command` wholly. The
  operator who types a command is asking for that command.
* an empty command takes `launch.command`.
* neither present, and no `--print-sid`: today this exits 0 silently. Change it
  to exit 2 with one line naming the two places a command can come from.

**D-6 — `profile show --expanded` prints the launch section, resolved.** The
operator can see the command, the plugin list and the expanded policy path
before a session starts. `profile show` without `--expanded` prints the file as
written, unchanged.

**D-7 — The audit leaf records that the launch came from a profile.** The
session-start leaf already carries the plugin config and the loopback posture.
Add `launch_profile: <name>` when a `launch` section supplied any of them, so an
audit reader can tell a stored launch from a typed command line.

---

## 2. Slices, each with the test that pins it

| # | slice | test |
|---|---|---|
| 1 | `launch` in `RawProfile` (`deny_unknown_fields`), `LaunchedSlice` on `ResolvedProfile`, merge across `extends` | parse: every key; unknown key refused; child `command` replaces; parents disagreeing on a scalar with no child key refused; `plugins` dedupe; `plugin_config` child wins per key |
| 2 | trust boundary | chain sources tracked (`load_raw_chain` keeps the paths); a `launch` profile outside `%USERPROFILE%\.saife\profiles` refuses with the message and the store path; a policy-only profile outside the store still resolves; a store profile that `extends` an outside parent carrying `launch` refuses |
| 3 | command fallback + empty-command refusal | empty CLI crate cmd takes `launch.command`; a CLI cmd replaces it; both empty exits 2 with the one-line message; `--print-sid` with an empty command still prints the sid and exits 0 |
| 4 | wiring + validation order | `plugins`, `plugin_config`, `allow_host_loopback`, `allow_lan`, `runner`, `no_capabilities`, `no_interactive`, `audit_strict` reach `SessionRequest`; `cli::check_host_loopback` runs on the MERGED values (today it runs in `run_cmd` before the profile loads, so a profile setting `allow_host_loopback` beside `network.block_net: true` would slip past it) |
| 5 | `profile show --expanded` + var expansion | expanded view prints `launch` with `$USERPROFILE` expanded; an unset/unknown token is a hard error |
| 6 | audit leaf | `launch_profile` present when the launch came from a profile, absent otherwise; key order stable |
| 7 | docs + sample | USER-GUIDE profile reference, `profiles/README.md`, a tracked `profiles/blender-opencode.json` sample; the fenced-JSON doc sweep resolves the sample inside a temp store |
| 8 | live proof | the real launch: `saife run --profile blender-opencode` starts opencode with the mcp sidecar healthy; `audit show <sid> --json` names the plugin config, `loopback: open-unscoped`, `launch_profile` |

Slice 4 carries the one trap worth naming: the loopback/backend refusal is
decided in `run_cmd` from CLI values, before `run_inner` loads the profile. The
check must move after the merge or run twice.

## 3. What changes for an operator

Before:

```powershell
saife run --profile opencode --plugin mcp `
  --plugin-config mcp.policy_file=%USERPROFILE%\.saife\mcp\blender-mcp.json `
  --allow-host-loopback -- opencode --standalone
```

After — the store holds `blender-opencode.json` (D-1) and:

```powershell
saife run --profile blender-opencode
```

A one-off variation still works and still wins:

```powershell
saife run --profile blender-opencode -- opencode          # no --standalone
saife run --profile blender-opencode --allow-domain foo.com # extra host
```

An opencode upgrade that renames its flag is a one-line edit in the store file,
not a new binary.

## 4. Non-goals

* No new verb (`saife launch`), no alias table, no generated wrapper scripts.
* No hardcoded `opencode --standalone` in `harnesses.rs`.
* No launch section in a committed sample is honoured from the commit itself;
  the sample is a template the operator copies into the store.
* No change to `extends`, `security.groups`, or the network merge.

## 5. Open points

* Whether the empty-command change (D-5) lands in this work or waits: it is a
  behaviour change for a command line that today prints nothing and exits 0.
  Check the harness tests for a case that pins that exit code first.

## 6. What the first implementation changed

* **The sample names the manifest's default policy path.**
  `profiles/blender-opencode.json` carries
  `$USERPROFILE/.saife/mcp/default.json`, not one operator's `blender-mcp.json`:
  a tracked sample must be usable by whoever copies it, and `default.json` is the
  path the shipped `mcp` manifest already declares for `policy_file`.
* **The docs-example sweep writes its fenced examples into the temp store.**
  A documented `launch` example is refused outside `%USERPROFILE%\.saife\profiles`,
  so the sweep (`every_documented_profile_example_still_loads`) now writes the
  extracted example into the temp store it already provisions; an example kept
  elsewhere would fail on the boundary instead of on its content.
* **The empty-command change (D-5) landed with the rest**, as exit 2 and the
  one-line message; `--print-sid` keeps its exit 0 with an empty command.
* **The merged loopback check is a second call.** `run_cmd`'s CLI-only check
  stays as the fast refusal; `run_inner` re-runs `check_host_loopback` on the
  merged values (and on `net_cfg_resolved.is_blocked()`), and prints
  `HOST_LOOPBACK_WARNING` when only the profile opened loopback.
* **Live proof (slice 8), recorded from one run of the built binary:** a store
  profile `launch-smoke` (launch.command only, `block_net`) printed its
  command's output with no CLI flags, exit 0, and its `SESSION_START` leaf
  carried `launch_profile=launch-smoke`, `loopback=closed`, `net_posture=blocked`.
  A second profile adding `plugins:["mcp"]`,
  `plugin_config.mcp.policy_file` and `allow_host_loopback` spawned the mcp
  sidecar, logged `PLUGIN_CONFIG mcp.policy_file=…`, printed its command's
  output, and its leaf carried `launch_profile`, `loopback=open-unscoped`,
  `net_posture=allow_list`. Three refusals were exercised the same way: a
  profile with no command and no `--` (exit 2), loopback beside `block_net` in
  one profile (exit 2), and the same launch profile copied outside the store
  (exit 1, naming the store).

* **Review round (security + style).** `launch.plugin_config` values now refuse
  `$CWD` and `$SID`: the value names a host-side config file, `$CWD` is the
  workload-writable workspace (a checkout could replace its own plugin policy),
  and `$SID` has no value at load time. The `run_inner` merge moved into a pure
  `resolve_launch` with unit tests (`CliLaunch` / `EffectiveLaunch`), the six
  launch booleans accumulate in one map keyed by their refusal key, the loopback
  warning and refusal name the profile when the opt-in came from the profile, and
  the FAQ sentence claiming `profile show --expanded` fails on a missing command
  is corrected (it exits 0 with `"command": null`; the refusal is at run time).
