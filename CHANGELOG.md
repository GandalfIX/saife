# Changelog

All notable changes to SAIFE Sandbox are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version numbers
follow `docs/design/versioning.md`: SemVer adapted to a containment product, where
a change that loosens a default is never a patch. While the project is 0.x, a
minor release may break the profile schema; the error message names the fix.

## [Unreleased]

## [0.10.0] - 2026-12-26

Short harness commands and opt-in skill installation. No profile schema, CLI or
audit format break.

### Added

- **`saife setup --install-skills [harness]` — opt-in skill installation.**
  Embeds the three built-in skills from `contrib/opencode-skill/`
  (`saife-build`, `saife-caps`, `saife-maven`) in the binary and copies all of
  them into `%USERPROFILE%\.config\opencode\skills`. Existing skill folders are
  skipped and reported; `--force` replaces them. Plain `saife setup` keeps its
  check/report behaviour. The target map and skill list are per harness, so
  Claude Code and other harnesses can be added later.
- **Harness commands: `saife start`, `saife continue`, `saife resume`.**
  `saife start [harness]` resolves a curated harness id to its operator-installed
  profile in `%USERPROFILE%\.saife\profiles\`, requires `launch.command`, and
  launches it with the `run` flags layered on top; words after `--` append to
  `launch.command`. Default harness: `opencode`. `saife continue` resumes the
  newest OpenCode session for the current working directory (or `-s <id>` for a
  named session), and `saife resume` shows a numbered picker. Session discovery
  uses the harness's own `session list --format json` and matches the directory
  exactly. A harness name never resolves to a workspace profile. Skills
  provisioning for other harnesses stays out of this slice.

### Behaviour changes

- **Harness commands use `--session <id>` to resume.** `saife continue` and `saife
  resume` append `--session <id>` to `launch.command`; extra words after `--` append
  to that command instead of replacing it (unlike `saife run`). Session discovery
  runs the harness's `session list --format json` on the host with a 15-second
  timeout.
- **`saife setup --install-skills` refuses a junction, symlink or plain file at a
  skill folder on `--force`** instead of removing it, so a link cannot lead to data
  loss outside the skills folder.

### Notes

- The arm64 archive is cross-built on x64 and has not been run on ARM hardware. If it
  misbehaves on an ARM64 machine, the x64 archive under emulation is the fallback while
  the native path is being fixed.
- Session discovery and skill installation target OpenCode only. The per-harness
  lookup tables allow Claude Code and other harnesses later.

## [0.9.0] - 2026-12-25

A profile `launch` section that shortens repeated commands, and an `mxc` session shim
that stops OpenCode's `grep`/`glob` cleanup from hanging on Windows. No profile schema,
CLI or audit format break.

### Added

- **mxc sessions put a `taskkill.cmd` shim first on PATH.** `taskkill` cannot work in
  the mxc tier: it waits at a credential prompt on an open stdin pipe and fails at NUL.
  The shim `<cwd>\.sandbox\<sid>\bin\taskkill.cmd` calls the real tool with stdin from
  NUL, keeps its exit code and adds one `[saife]` line on stderr; the launcher puts the
  directory first on the session PATH through the new `--prepend-path` flag, and the
  session tree is removed at teardown. opencode's grep/glob cleanup now fails fast and
  falls back to its own process kill instead of hanging.- **Profile `launch` section — one name, one command line.** A profile can now carry
  the per-launch options that were CLI-only plus the workload command:
  `command`, `plugins`, `plugin_config`, `allow_host_loopback`, `allow_lan`,
  `runner`, `no_capabilities`, `no_interactive`, `audit_strict`. `saife run --profile
  blender-opencode` replaces the five-flag invocation. CLI flags still layer on top
  (plugins append, a `--plugin-config` for the same key replaces the profile value,
  booleans OR, a command after `--` replaces `launch.command`).
- **The `launch` section is honoured only inside `%USERPROFILE%\.saife\profiles\`.**
  A profile elsewhere that carries one is refused by name before anything spawns:
  cloning a repository must not gain host-side plugin code or wider reach from
  running `saife run` in it. Policy-only profiles outside the store load as before.
- `profile show --expanded` prints the resolved `launch` section, and the audit root
  records `launch_profile: <name>` when the profile supplied a launch option.
- An empty command line with no `launch.command` (and no `--print-sid`) is now a
  usage error (exit 2) instead of a silent exit 0.
- A profile that opens loopback (`launch.allow_host_loopback`) beside
  `network.block_net: true` is refused: the ADR-0007 check now runs on the merged
  values, not only on the CLI flags. When the profile opened loopback, the
  warning and the refusal name the profile field beside the flag-named text.
- `launch.plugin_config` values expand the profile variables **except `$CWD` and
  `$SID`**, which are refused: the value names a file the sidecar reads host-side,
  `$CWD` is the workload-writable workspace (a checkout could replace its own
  plugin policy) and `$SID` is never substituted there.

- **FAQ recipe: isolate OpenCode session data per client scope.** Per-client profiles
  with their own XDG roots keep two `saife run --profile opencode` sessions from sharing
  one SQLite session database, prompt history and cached tool output.

### Behaviour changes

- **mxc sessions that call `taskkill` now fail fast instead of hanging.** The session
  shim `<cwd>\.sandbox\<sid>\bin\taskkill.cmd` puts stdin at NUL, keeps the tool's exit
  code and adds one `[saife]` line on stderr. `taskkill` could not terminate any process
  in the tier before this release (it waited at a credential prompt on an open stdin
  pipe), so no working call is lost. The `/T` tree kill still does not work, and a caller
  that resolves `taskkill.exe` without a shell bypasses the shim.
- **An empty command line with no `launch.command` is now a usage error (exit 2)** instead
  of a silent exit 0.
- **A profile that opens loopback beside `network.block_net: true` is now refused** by name,
  on the merged profile values rather than on CLI flags alone.
- **A profile `launch` section outside `%USERPROFILE%\.saife\profiles\` is refused** before
  anything spawns; cloning a repository cannot gain host-side plugin code or wider reach
  from running `saife run` in it.

### Notes

- The arm64 archive is cross-built on x64 and has not been run on ARM hardware. If it
  misbehaves on an ARM64 machine, the x64 archive under emulation is the fallback while
  the native path is being fixed.
- `taskkill` remains unavailable as a process killer in the `mxc` tier; callers rely on
  their own `TerminateProcess` fallback. The AppContainer backend has no taskkill hang.
- The build runner stays opt-in and never builds with network; loopback stays closed
  unless `--allow-host-loopback` is set.

## [0.8.0] - 2026-12-23

A new host-side capability: one `mcp` plugin hosts several MCP servers for a session
behind the facade, every entry with its own credential, and the relay carries the MCP
request metadata to the server and into the audit leaf. No profile schema, CLI or audit
format break.

### Added

- **`mcp` plugin — many MCP servers behind one mount.** One installed plugin (mount
  `mcp`) serves every MCP server of the session's policy file at
  `http://mcp.sandbox.invalid/mcp/<entry>`, and `GET /servers` lists the session's entry
  names. Two upstream transports per entry: a `stdio` child process (JSON-RPC
  multiplexed by id) or a local Streamable HTTP server the sidecar starts on a free
  loopback port (`{port}` in its command, endpoint `path`, default `/mcp`). All children
  live in the sidecar's job object. The policy key set is closed and any problem refuses
  the whole policy: the sidecar refuses to start (`policy_unusable`, exit 2), naming the
  resolved path and the first problem.
- **Per-entry credentials and per-session server sets.** Each entry names its own
  credential (`credential` + `credential_env`); the sidecar reads `saife/mcp/<NAME>` from
  Credential Manager and gives only that value to that entry's child environment.
  `--plugin-config mcp.policy_file=<path>` selects the policy per session, so one
  install serves sessions with disjoint server sets, or the same server type with
  different users (`jira-a`, `jira-b` in one session: two processes, two tokens, two
  URLs).
- **Both MCP protocol eras behind one URL.** The bridge detects the upstream revision at
  startup (a `server/discover` probe on stdio; a modern probe on HTTP) and performs the
  legacy `initialize` handshake itself once, so a 2025-11-25-era agent and a 2026-07-28
  agent both work; a legacy agent's `initialize` is answered from the stored result.
- **Relay: MCP request metadata headers and audit fields.** The facade relay forwards
  `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, `Mcp-Session-Id`, `Last-Event-ID`
  and the `Mcp-Param-*` family with the client's field-name spelling preserved, and the
  FACADE audit leaf records `mcp_method` and `mcp_name` when the client sent them.
  Credentials and framing fields stay refused.
- **CI** runs the plugin's Python suite (23 tests: policy refusal paths, two entries in
  one sidecar, credential isolation, stdio multiplexing, cancellation, both eras).

### Notes

- The `mcp` plugin is not bundled in the release archive; install it into
  `%USERPROFILE%\.saife\plugins\mcp\` (as `ssh-gateway` is) and write a policy file
  under `%USERPROFILE%\.saife\mcp\`.
- The bridge answers the workload with `application/json` only (no SSE response) and
  replies to a client that closes before the reply with an upstream
  `notifications/cancelled`.
- The arm64 archive is cross-built on an x64 host and has not been run on ARM hardware.
- No profile schema break: `schema_version` stays 1 and a 0.7.1 profile loads unchanged.

## [0.7.1] - 2026-12-16

A patch release: the ssh-gateway plugin now works from a sandbox session on Windows,
because plugin sidecars keep `%PROGRAMDATA%` in their environment. No profile schema, CLI
or audit format change.

### Fixed

- **Sidecar environments keep `%PROGRAMDATA%`.** Windows OpenSSH resolves its system
  config and machine known-hosts store through that variable; with it undefined,
  `ssh.exe` exits 255 and writes nothing to stderr, so the ssh-gateway plugin failed
  with a bare `ssh exit 255:`.

### Notes

- The arm64 archive is cross-built on an x64 host and has not been run on ARM hardware. Its PE
  machine field is checked; the x64 archive is executed by the release probe.
- No profile schema break: `schema_version` stays 1 and a 0.7.0 profile loads unchanged.

## [0.7.0] - 2026-12-15

Credentials the sandbox never holds, a policy the session can be asked about, and an audit trail
that names the binary behind every proxied connection. The release adds a Windows Credential
Manager store with two host-side gateways (`http-gateway`, `gh-gateway`), the
`caps.sandbox.invalid` capability oracle, a per-session clipboard grant, a profile `env` map,
agent-harness readiness in `saife setup --check-only`, and session-scoped allow/deny answers for
a whole suffix. The facade grew the two things a gateway needs — prefix declarations that carry
the query string, and a curated allow-list of client fields — and still forwards no client
credential and no framing field. The AppContainer DACL write moved to ntdll, which removes a
start-up stall on `%TEMP%` workspaces, and the test suite no longer listens on a LAN address.

### Added

- **`saife secret set|list|delete`.** Values live in Windows Credential Manager as
  `saife/<plugin>/<NAME>`; `set` reads from stdin so the value never lands in argv or the shell
  history, and `list` shows plugin, name and an 8-character fingerprint, never the value.

- **`SecretValue`.** No `Serialize`, `Debug` and `Display` print `<redacted>`, bytes zeroed on
  drop. A manifest names a secret; a profile, a route table and an audit leaf can carry the name
  and nothing else.

- **Launch-time resolution with fail-closed semantics.** A required name with no stored value
  refuses the session before any process starts (`secret_missing{<plugin>/<NAME>}`, exit 5); the
  value reaches the sidecar as `SIDECAR_SECRET_<NAME>`.

- **Redacted sidecar log.** When a plugin has secrets, its stdout/stderr are piped through a
  redactor before they reach `%LOCALAPPDATA%\saife\sidecar-logs`, so a sidecar that prints its
  environment cannot leave the value in a file the workload can read.

- **`plugins/http-gateway/`.** Route table (origin, auth, methods, `path_allow`, `path_deny`,
  timeout), four auth shapes, `http://web.sandbox.invalid/<route>/<path>` addressing, streamed
  responses, redirects returned rather than followed, and named refusals. Policy tests run under
  `python -m unittest`; a hermetic Rust leg drives the real sidecar against a loopback origin.
- **`plugins/gh-gateway/`.** The GitHub CLI with a declared surface: `POST /exec` names one verb
  from a policy file (`"pr list"`, `"api"`, …), one repository from an allow-list, and an argument
  array whose tokens are one argv element each. `gh` runs host-side with the stored token, a
  plugin-private `GH_CONFIG_DIR` (the operator's own `gh auth login` never authorises a call), a
  minimal child environment, a bounded reader and a timeout that kill the child. A verb, repo or
  `--repo`/`--hostname` override that is not declared is refused before any process starts. This is
  the shape a sandboxed `gh` needs: the CLI speaks HTTPS only, so the plain-HTTP facade cannot be
  its upstream, and the alternative — a token in the workload's environment — is the leak the
  credential store exists to prevent. An opencode skill ships beside it (`agents/opencode/`) so an
  agent learns the mount, the argv rules and the stdin path instead of trying the real host and
  reporting the policy denial as a bug. `api` is exempt from the `repos` allow-list it cannot
  bound, and a `repo` field on `api` is refused (`api_takes_no_repo`) because `gh api` has no
  `--repo` flag.
- **`--plugin-config <plugin>.<key>=<value>`.** One plugin directory now serves several policies: the
  flag sets a single `config` entry for one session, and the manifest is the allow-list - only a key
  it already declares may be set, so the flag cannot introduce configuration that never shipped.
  Malformed pairs, an unknown plugin, an undeclared key and a key set twice are refused by name
  before any sidecar spawns, and every applied override is printed and appended to the audit chain.
- **A policy may name its credential.** `"credential": "ACME_TOKEN"` in a `gh-gateway` policy makes
  the sidecar resolve `SIDECAR_SECRET_<NAME>` and, failing that, read `saife/<plugin>/<NAME>` from
  Credential Manager itself. The manifest's `GITHUB_TOKEN` becomes an optional default, and a
  session whose credential has no value refuses to start (`credential_missing`) instead of serving
  calls that cannot work. With the policy carrying verbs, repositories and the credential, one
  plugin directory covers every repository set an operator runs.

- **The clipboard is a per-session grant: `--clipboard none|read|write|all`, profile
  `ui.clipboard`.** `none` stays the default and is the `mxc` backend's job-object
  `JOB_OBJECT_UILIMIT_*` mask, which is why a TUI could report "copied" while
  `SetClipboardData` returned `ERROR_ACCESS_DENIED (5)` and nothing reached the
  clipboard (opencode v2, measured 2026-12-07). `write` is the enforceable half:
  the workload may replace the clipboard but not read it, and the shipped
  `opencode.json` asks for it. A read grant is refused by name rather than shipped
  as a capability that does nothing: with the mask lifted, `GetClipboardData`
  still fails `ERROR_INVALID_HANDLE (6)` for the container token. The resolved
  posture is recorded on the `SESSION_START` leaf (`ui_clipboard`), shown by
  `saife ps --json` and filterable with `saife audit show --filter
  "ui_clipboard=write"`. `src/bin/clipboard-probe.exe` is the behavioral
  diagnostic; the live leg (`cargo test --features mxc-backend -- --ignored`)
  pins both outcomes.
- **`saife setup --check-only` reports agent-harness launch readiness.** A new
  `Harnesses` section detects opencode and Claude Code as *absent*, *shim only* (an npm
  `.cmd`/`.ps1` is not a PE image, so it cannot be the workload), *installed but not
  granted* (a real `.exe` the profile cannot see, which a run reports as `0x80070002`),
  *runnable* — and for that one, whether a bare name resolves or only an absolute path
  does — or *profile unusable*, which is its own verdict: a missing or unparsable profile
  is not a grant gap, and reporting it as one sent a fresh machine's operator hunting a
  policy mistake nobody made. The verdict names the file to copy (when the bundle ships
  one) or to fix, `--require` carries that cause into the exit message, and every installed
  copy is considered rather than the first, so a denied install no longer hides a granted
  one. `--require <id>` turns the report into an exit-code gate for unattended setup; the
  host-build gate runs before any host ACL is written. Detection is read-only: no install,
  no network, no launch. The manifest lives in `src/harnesses.rs`; adding a harness is a
  data change.

- **A profile can set the workload's environment: `env`.** A profile now carries a map of
  names to literal values (no `$VAR` expansion, unlike a path), merged across `extends` with
  the child winning a collision - two parents that disagree are a hard error that names both,
  because a silently picked value would differ between a session that extends one parent and
  one that extends both. Both backends apply the map, so the same profile behaves the same
  under AppContainer and MXC. Seven names stay session-owned and cannot be set from a
  profile: `PATH`, `PYTHONPATH`, `SAIFE_SESSION_SID` and the four proxy variables
  (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, `SAIFE_PROXY_PORT`), matched ASCII
  case-insensitively because Windows environment names are - each carries the sandbox's own
  wiring, and a profile that could rewrite it would break the shims, the session marker or
  the egress path it is meant to use.

- **The audit chain records which binary held each proxied connection: `socket_owner`.** The proxy
  authenticates the *session* by run token, so every process in the session could use every
  allow-listed host and the chain could not say which one actually made a request. Every
  CONNECT-family leaf now carries `{status, pid, real_path, sha256}`, measured while the
  connection is live: the exact four-tuple is matched in the kernel TCP table
  (`GetExtendedTcpTable`, both address families), the owning PID is resolved to its image path
  (`QueryFullProcessImageNameW`) and the binary is hashed. `status` is `identified`, `self` (the
  supervisor's own sockets - facade probes, intent endpoints, health checks - which must never
  pass for a workload) or `unknown` (row gone because the client closed first, zero-PID system
  row, ambiguous rows, OS refusal). `unknown` is recorded as a gap, never guessed into an
  identity, and the row's state is ignored on purpose so a half-closed connection still names its
  owner. Evidence only: no decision reads it, which is what makes it safe to land before the
  binary-scoped rules it enables. The measurement runs on a connection the peer has **not**
  authenticated yet, so its cost is bounded: it happens on a blocking thread (the proxy runtime has
  one worker), the digest is capped at 64 MiB and cached per `(path, size, mtime)`, and `/sandbox/*`
  connections skip it because their facade leaves carry no owner field.

- **A session can be asked what it allows: `caps.sandbox.invalid`.** A local facade mount (no
  sidecar, no port, no token) answers two declared operations from the policy the session
  actually applied: `GET /` for the card (write roots, read-only roots, denied CLASSES, network
  posture, limits) and `GET /check?path=<abs>&mode=read|write|exec`, or `host=<name>&mode=connect`
  for egress. The verdict is three-valued - `granted`, `denied` (a rule names the path, and only
  its class is reported), `unlisted` (no rule: default deny, which the OS may still allow) - and
  the filesystem comparison is the same `path_covers` the launch pre-flight uses. The path is
  never opened, so the oracle cannot be used to test for existence. A blocked session binds the
  listener it already had a path for, carrying the `blocked` posture, so the mount costs no
  egress grant. `--no-capabilities` removes the mount. The agent-facing skill and shim are in
  `contrib/opencode-skill/saife-caps/`; the design record is
  `docs/plans/2026-12-06-capability-oracle.md`.

- **The `SESSION_START` leaf records the egress posture** (`net_posture`, `net_allow`), beside the
  filesystem policy it already recorded, so "could this session reach the network?" is answerable
  from the audit chain alone.

- **`saife ps --json` shows what each session was given**, read from that leaf: write and
  read-only roots, denied classes, network posture. `saife ps --all` lists every session rather
  than the newest. A chain whose root cannot be read is reported as a session with an `error` key
  rather than dropped, never as "allowed nothing". The long-standing `running` field is gone:
  nothing measured it and it always said `false`.

- **Session network answers cover a whole suffix.** A "for this session" answer used to be
  exact-host only; the dialog now offers `Allow`/`Deny for this session (*.{suffix})` beside the
  permanent pair. The session memory stores a rule (`SessionAnswer { allow, suffix }`) keyed by
  the host or by `*.{suffix}`, resolved deny-before-allow, exact host before suffix, longest
  suffix wins. The audit names the rule: `scope=session` for a host answer,
  `scope=session_suffix` for a suffix answer, and the decision leaf carries the `suffix` field.
  Session answers stay launch-scoped: cleared by the next launch, never written to the learned
  file.

### Security

- **The three `serde_json` advisories and the `url` advisory are gone.** The lock pinned
  `serde_json` 1.0.154 and `url` 2.5.8, and the supply-chain gate refused both: a `RawValue`
  deserialized out of a `Map` skipped JSON validation (RUSTSEC-2026-0649), a crafted
  `$serde_json::private::RawValue` input bypassed the nesting limit and overflowed the stack
  (RUSTSEC-2026-0650), a `bool` map key with a non-ASCII first byte produced a non-UTF-8 error
  message (RUSTSEC-2026-0659), and `Url::origin()` recursed once per `blob:` prefix until the
  stack died (RUSTSEC-2026-0592). The first two matter here because profile and manifest JSON
  are untrusted input; the lock now carries `serde_json` 1.0.157 and `url` 2.5.9.

- **The signature stack is on `curve25519-dalek` 5.1.0**, through `ed25519-dalek` 3.0.0, which
  closes RUSTSEC-2026-0620 (a scalar-multiplication bug in the AVX-512 backend). Only a nightly
  build with that backend was affected, and no release was ever built that way, but the gate
  refuses the advisory and 4.1.3 has no fix inside its own major version. `ed25519-dalek` 3 has
  no `std` feature (the crate is `no_std`, allocation is opt-in), so the dependency line names
  `zeroize` explicitly: that feature is what keeps the crate's own `ZeroizeOnDrop` on the
  signing key, and no default feature can switch it on now that `std` is gone.

### Changed

- **Facade declarations.** A manifest path ending in `*` declares a prefix and carries the
  workload's query string; an exact path keeps its no-query semantics, and an exact declaration
  wins over a prefix one. A malformed star placement is refused at load.

- **Facade request bodies up to 1 MiB** (from 4 KiB), and a curated allow-list of client fields
  (`content-type`, `accept`, `accept-language`, `if-match`, `if-none-match`, `range`,
  `x-atlassian-token`, `user-agent`) is relayed instead of no header at all. `authorization`,
  `cookie`, `host`, `content-length` and `x-facade-token` still cannot reach a sidecar.

- **The `opencode` profile points `OPENCODE_PTY_BIN` at a path that cannot be spawned.** Inside
  the container the PTY helper publishes its pipe under
  `\Sessions\<n>\AppContainerNamedObjects\<sid>\`, while the client's `WaitNamedPipe` resolves
  the plain `\\.\pipe\<name>` - so a busy instance reads as a failed connect and OpenCode spends
  two 5 s readiness windows before falling back, 10 to 30 s per shell tool call. A spawn error is
  not retried, so the fallback becomes immediate. Persistent terminals stay unavailable, as they
  already were. The measurement and the real upstream fix (Bun must qualify the pipe-wait
  request, or `opencode-pty` must avoid `PIPE_BUSY`) are in
  `docs/notes/2026-12-10-opencode-pty-container-pipes.md`.

- **`chrono` is the one advisory that stays, and `deny.toml` now says why.** It is unmaintained
  in every version (RUSTSEC-2026-0543) and arrives only through the exact-pinned `mxc-sdk` 1.0.1;
  this project has no direct `chrono` use - `src/main.rs` formats its own timestamps to avoid the
  dependency. There is no version to move to and no way to drop it from here, so it carries a
  written ignore that names the exit condition (an `mxc-sdk` bump that leaves `chrono`).

- **Dependencies refreshed, and the console-colour pair is held back on purpose.** The lock moves
  to the current patch releases (`tokio` 1.54.2, `clap` 4.6.10, `serde`/`serde_core`/
  `serde_derive` 1.0.230, `serde_json` 1.0.157, `url` 2.5.9, `sha2` 0.11.3, `socket2` 0.6.7,
  `zeroize` 1.9.2, and thirty more). `serde` 1.0.229 and `pin-project-lite` 0.2.17 were yanked,
  which `yanked = "deny"` also refused. `anstyle-query` 1.1.6 and `anstyle-wincon` 3.0.12 are
  pinned back to 1.1.5 / 3.0.11: their next patch pulls a second `windows-sys` generation
  (0.101 beside 0.61) for console-colour output, and the duplicate-version policy refuses that.

- **`cargo-mutants` installs without `--locked`, so it builds on ARM64.** The lockfile
  `cargo-mutants` 27.1.0 publishes still pins `fs2` 0.4.0 and `jobserver` 0.1.0, which
  pull `winapi` 0.2.8 - a crate whose `ULONG_PTR` is cfg-gated for x86/x86_64 only, so
  `cargo install cargo-mutants --locked` died with `cannot find type ULONG_PTR` on
  `aarch64-pc-windows-msvc` before compiling a single line of the tool. Dropping
  `--locked` keeps the tool version pinned by `--version` and lets cargo resolve
  current transitive releases (`fs2` 0.4.3, `jobserver` 0.1.35, `winapi` 0.3.9), which
  build on both architectures. `packaging/tests/check-devtools.ps1` now fails if the
  flag comes back.

- **The oracle answers from the vectors each backend applies, not from the profile.** A
  profile re-derivation missed the workspace `mxc` prepends, the launcher's own read-only
  directory, `.sandbox/<sid>` and its shims, and the ancestor traverse grants - so the
  oracle and the session's `SESSION_START` leaf disagreed about the same run. `caps::Applied`
  is now built by the backend from the same value it hands its launch, and the AppContainer
  path records the filesystem policy on its root for the first time (`with_filesystem`).

- **A host answer says what it covers.** `unlisted` now carries `reason: no_static_rule`,
  `scope: static_rules_only` and the session's `prompt` setting, instead of the
  `would_prompt` prediction that a learned entry or a standing answer could falsify. A
  loopback literal (`127.0.0.1`, `::1`) is `denied / loopback_refused`, mirroring the
  proxy's first rung.

- **An operator or machine-policy deny is not confirmed.** Only the builtin credential
  classes answer `denied`; a deny the operator or a policy wrote answers like any other
  ungranted path, so the endpoint cannot be used to test guesses against that list.

- **Checks are audited within a budget.** The first eight `GET /check` requests per
  listener write a `CAPABILITY_CHECK` leaf (mount, path, disposition, decision, status);
  past that, one aggregate leaf per window carries `suppressed`, the same arithmetic the
  refusal budget uses. "Was the oracle used to map the sandbox?" is now answerable, and a
  loop cannot flood the chain. `status` is filterable (`status=404`) - it was written
  since P4.1 and never registered.

- **A learned suffix entry resolves to the longest match.** Two covering entries in a profile's
  learned host store were decided by `BTreeMap` order, so `example.com` could beat
  `z.example.com` for `a.z.example.com`. The longest suffix now wins, as it already did in the
  session memory. `matcher::matches_suffix` is the one suffix rule that the allow/deny matcher,
  the learned store and the session memory call.

- **An address literal gets no suffix buttons.** The network prompt offered `*.203.0.113.7` and
  `*.2001:db8::1` labels for IP literals. `dialog_button_ids(host)` now returns eleven buttons
  for a hostname and seven for an address: the four suffix buttons drop out, `once`, this-host
  and `explain more` stay, and the default stays `Deny once`.

- **The whole-crate mutation campaign closed, and the exclusion register was repaired.** Tests
  from the campaign add the boundaries across audit, proxy, prompt, plugin, profile, docker,
  runner and setup, and bound the test waits so a mutant fails instead of hanging the suite. On
  `cargo-mutants` 27.1.0 three field-deletion survivors remain, all a tool limit (`exclude_re`
  does not apply to `delete field ... from struct`). The register (`.cargo/mutants.toml`) had an
  unescaped `||` that alternated with an empty branch and matched every mutant name, and
  line:column anchors that had rotted; every entry now names a function or a file with a written
  reason. Testability changed three shapes: `src/paths.rs` owns the Win32 path-key family for
  `profile` and `net::mxc`; `plugin::proc` separates the process-tree walk (a pure function over
  a snapshot) from the Win32 effect behind a `ProcOps` trait, so no test terminates a walked
  list; and the civil-date inverse has one implementation. Scratch fixtures take a per-process
  name, and `maintenance/` holds the host-repair scripts that left `tests/`.

- **The test suite no longer listens on a non-loopback address.** The forward-path fixtures served
  their stand-in origin on the host's LAN address, and Windows Firewall asks once per executable
  *file* - so every rebuild (and every `cargo-mutants` copy of the tree) produced a new prompt, and
  answering it left an inbound rule per binary. The fixtures now serve the origin on `127.0.0.1`;
  the loopback legs are open only for a listener built by the `cfg(test)`-only `spawn_loopback`, so
  the product rule that refuses loopback targets is unchanged and still pinned by
  `loopback_refused_even_when_allowlisted`. `maintenance/` is new: it holds
  `Remove-StaleSaifeFirewallRules.ps1` (cleans up the rules a host already accumulated) and the
  two AppContainer-ACE recovery scripts that used to sit in `tests/` - they are host repairs, not
  tests, and nothing in the suite calls them.

### Fixed

- **A relayed facade body above 4 KiB was truncated.** `read_body` carried one shared 4 KiB cap
  (the intent API's budget) and the facade path used it while checking `Content-Length` against
  `MAX_FACADE_BODY` (1 MiB). The over-size refusal therefore never fired and the sidecar received a
  half-decoded frame: a `gh pr review --body-file -` body above ~3.9 KiB answered `400 body must
  be JSON` instead of reaching GitHub. The cap is now the caller's — 4 KiB for the intent
  endpoints, 1 MiB for the relay — with a regression test that fails on the shared constant
  (measured before the fix: 4096 bytes relayed, 8196 truncated).

- **The AppContainer DACL write no longer stalls where advapi32's inherited-ACE merge hangs.**
  `set_dacl_kernel` went through advapi32's `SetSecurityInfo`, which consults ntmarta on every
  write that carries an inheritable ACE to recompute the inherited merge - and that walk stalled
  inside `NtClose` on `AppData\Local\Temp`, reproducing from a standalone probe with both DACL
  flags on an idle machine, while the identical write through ntdll's `NtSetSecurityObject`
  returned in 0.01 s. The write is now ntdll-only: no advapi, no ntmarta, no walk, with the same
  security contract (protect flag on the descriptor for protected writes, recompute request for
  normal ones, and the inherited-ACE merge over the DACL `GetNamedSecurityInfoW` returned). One
  measured kernel side effect is handled rather than ignored: a parent DACL write with a new
  inheritable ACE marks every descendant `PROTECTED` with stale inherited ACEs instead of
  recomputing them, so `propagate_grant` snapshots which descendants were protected *before* the
  write and skips only those - without that, the next session's propagation would skip the whole
  workspace tree and the workload would lose access to every pre-existing descendant. A session
  launched from a `%TEMP%` workspace now completes in 0.15 s instead of hanging before spawn;
  `tests/run-tests.ps1 -Backend appcontainer` went from 1/12 to 12/12 on the affected scenarios.

### Behaviour changes

- **`saife ps --json` returns a new shape.** The old object was
  `{"session_id": "<sid>", "running": false}`; it is now
  `{"schema": 1, "session_id": "<sid>", "sessions": [ ... ]}`, with each session read from its
  `SESSION_START` leaf (write and read-only roots, denied classes, network posture, clipboard
  posture, and an `error` key when the chain root cannot be read). The `running` field is gone:
  nothing measured it and it was always `false`. A script that parses the old object must read
  the `sessions` array. `saife ps` without `--json` still prints the newest session id; `--all`
  lists every session.
- **`saife setup --check-only` prints a new `Harnesses` section** for opencode and Claude Code,
  and `--require <id>` turns that section into an exit-code gate: an absent, ungranted, shim-only
  or profile-less install fails the command. Detection is read-only.
- **The shipped `opencode` profile asks for `ui.clipboard: write` and sets `env.OPENCODE_PTY_BIN`
  to a path that cannot be spawned.** A session launched with that profile can now replace the
  clipboard (before it could not; a read grant stays refused), and OpenCode falls back to its
  non-PTY shell path immediately instead of waiting up to 30 s per shell tool call.
- **A session-scoped network answer can cover a suffix, and the prompt button order changed.**
  A hostname dialog now has eleven buttons (`Allow`/`Deny for this session (*.{suffix})` added
  beside the permanent pair); an IP literal has seven, because the suffix buttons drop out. The
  learned store picks the longest covering suffix instead of the first in map order. A decision
  leaf now carries `scope=session_suffix` and `suffix` for that answer; older chains still verify.
- **The capability oracle is on by default: `caps.sandbox.invalid` on the session's local
  facade.** `--no-capabilities` removes the mount. Under `--block-net` an mxc session binds the
  listener it already had and keeps the `blocked` posture, so the mount costs no egress grant; the
  AppContainer backend publishes no mount. Each of the first eight `GET /check` requests per
  listener writes a `CAPABILITY_CHECK` leaf; later requests are summarised per window.
- **A sidecar now receives request bodies up to 1 MiB and the curated client headers**
  (`content-type`, `accept`, `accept-language`, `if-match`, `if-none-match`, `range`,
  `x-atlassian-token`, `user-agent`) that it did not receive before. `authorization`, `cookie`,
  `host`, `content-length` and `x-facade-token` still cannot reach it.
- **A sidecar manifest operation path may use `*` only as its final character.** Two stars or a
  star in the middle are refused at load instead of silently matching nothing or something else.
- **New `SESSION_START` fields and audit leaves:** `net_posture`, `net_allow`, `ui_clipboard`, and
  `socket_owner` on every CONNECT-family leaf. Older chains still verify. `saife audit show
  --filter "ui_clipboard=write"` filters the clipboard posture.
- **A profile may set the workload's environment with `env`**, merged across `extends` with the
  child winning a collision; two parents that disagree on one name are a hard error. `PATH`,
  `PYTHONPATH`, `SAIFE_SESSION_SID` and the four proxy variables stay session-owned and cannot be
  set from a profile.

### Notes

- The arm64 archive is cross-built on an x64 host and has not been run on ARM hardware. Its PE
  machine field is checked; the x64 archive is executed by the release probe.
- No profile schema break: `schema_version` stays 1 and a 0.6.0 profile loads unchanged. `env` and
  `ui.clipboard` are new optional keys; `ui.clipboard` defaults to `none`, which keeps today's
  deny. The new `ps --json` object shape is a CLI contract change, not a profile one.
- `ui.clipboard` accepts `none` and `write`; `read` and `all` are refused by name at launch. With
  the job-object UI mask lifted, `GetClipboardData` still fails `ERROR_INVALID_HANDLE (6)` for the
  container token, so a read grant cannot be honoured and is not shipped as a no-op.
- The capability oracle answers from static rules only: `unlisted` carries
  `reason: no_static_rule` and `scope: static_rules_only` and means the OS may still allow the
  path. The endpoint never opens the path, so it cannot be used to test for existence, and an
  operator or machine-policy deny is not confirmed.
- The session suffix answer is launch-scoped: it is cleared by the next launch and never written
  to the learned file. The suffix is the last two labels, with no public-suffix list, so
  `example.co.uk` offers `*.co.uk` (documented in the USER-GUIDE and the ADR).
- Secrets live in Windows Credential Manager under `saife/<plugin>/<NAME>`; `set` reads the value
  from stdin so it never lands in argv or the shell history. `http-gateway` returns redirects
  instead of following them. `gh-gateway`'s `api` verb is exempt from the `repos` allow-list it
  cannot bound, and a `repo` field on `api` is refused because `gh api` has no `--repo` flag.
- The binaries are unsigned. Signing stays a 1.0 gate; SmartScreen may warn on a first install.

## [0.6.0] - 2026-11-12

The release that turns the credential deny list from one hard-coded opinion into a **classified
floor with two deliberate ways to adjust it**: a machine-wide policy an administrator deploys, and
a per-session exposure an operator names. It also makes every distribution carry its third-party
licenses and SBOMs, and puts the two containment backends behind one trait so the teardown they
share can be tested once.

### Added

- **Machine policy for credential denies (additive).** `%PROGRAMDATA%\saife\deny.d\*.json` adds
  deny entries for every session on the machine, on both backends. Additive by construction: the
  schema has no `allow` key, so a policy can hide more but never un-hide what the code denies, and
  `deny_unknown_fields` refuses a moved key instead of aliasing it. Files load in sorted order;
  an unparseable file, an unknown key, a version this build does not speak, a file that adds
  nothing, or a relative/`..` path refuses the session by name (a policy that cannot be trusted to
  parse cannot be trusted to deny). `$CWD`/`$SID` are refused: a policy names a real path. The
  policy directory itself is denied to the workload - the file names alone say where the org keeps
  secrets.
- **`saife credentials`** prints the effective deny set: every builtin entry with its class, the
  path it covers, and the machine policy's additions with the files they came from. It is the only
  place an operator can see what a session will deny *before* launching it.
- **Credential classes and `--expose-credential <label>`.** The always-denied set is classified:
  `secret` (`.ssh`, `.aws`, `.azure`, `.gnupg`, `~/.config/gcloud`, the tool's own control plane)
  and `tool-credential` (gradle, maven, cargo, git, docker, kube, gh, pypi, nuget). The flag drops
  exactly one `tool-credential` entry for one session, prints the label and path on stderr, and
  records it in the session's root audit leaf (`exposed_credentials`: label, path, class - never
  the value). A `secret` label and an unknown label are refused before a single ACE is written; the
  default stays deny. This is the deliberate-use path for a tool that cannot run otherwise -
  serving the credential without exposing it is F-2 (ADR-0001, selective TLS termination at the
  proxy), which is not in this release.
- **Google Cloud's credential store is denied with the builtin set.** `~/.config/gcloud` and the
  Windows spelling `%APPDATA%\gcloud` hold `credentials.db` and `access_tokens.db` - live OAuth
  tokens. Both are class `secret` and never exposable, matching `.aws` and `.azure`.
- **Third-party licenses and SBOM in every distribution.** `dist/` and every archive carry
  `THIRD-PARTY-LICENSES.md` (the full license text of every dependency compiled into the binaries,
  generated by `cargo about` from `Cargo.lock`) and two CycloneDX 1.6 SBOMs
  (`saife-<version>-sbom-x64/arm64.cdx.json`, generated by `cargo cyclonedx`). The MIT, Apache-2.0,
  BSD, ISC, Unlicense and Unicode-3.0 licenses require the text to be reproduced in every
  distribution of the binary; the EU Cyber Resilience Act requires a machine-readable SBOM. The
  artifacts are generated by `packaging/licenses/generate.ps1` during `build-dist.ps1` and never
  hand-edited: an accepted-license list (`packaging/licenses/about.toml`) fails the build when a
  dependency carries a license outside it, and `release.ps1` refuses an asset that does not
  contain the files (the guard is exercised by `packaging/tests/licenses-guard.ps1`).
- **One-command developer setup.** `pwsh -File start-develop.ps1 -Install` runs
  `packaging/check-prereqs.ps1` and the new `packaging/check-devtools.ps1` (cargo-deny,
  cargo-mutants, cargo-shear, with optional geiger/fuzz/Miri), never elevated, and offers to
  install what is missing. Tools resolve by path rather than by a possibly stale shell `PATH`.

### Changed

- `builtin_deny_dirs()`/`builtin_deny_files()` were replaced by one classified set
  (`credential_denies()`), which both backends consume through `effective_denies()`. The flat
  lists could disagree with each other (they did: the mxc list named four trees, the AppContainer
  list six); one source of truth is what makes "the same deny on both backends" checkable.
- The session root leaf records the machine policy in force (`credential_policy`: dirs, files,
  source file names) when one is deployed, and the exposures when there are any. Both keys are
  omitted otherwise, so "none" stays distinguishable from "not recorded".
- **The two backends sit behind one `ContainmentBackend` trait.** The session flow no longer
  branches into two copies of teardown; the OS primitives are reached through one interface, which
  is what let the teardown be pinned by scenario for the first time (below).
- Teardown postconditions are now scenarios: S-96 asserts the AppContainer profile footprint
  exists during a held session and is gone after it, S-97 the session install tree, S-98 the DACL
  journal file. Each one observes the artifact during the session, so "gone after" cannot pass
  vacuously; mutation-tested by disabling the three mechanisms.
- A DACL journal whose owning process is gone is no longer treated as this run's to restore - a
  recycled PID or a dead child cannot block a journal from being retired.

### Behaviour changes

- `~/.config/gcloud` and `%APPDATA%\gcloud` are denied. A session that could read GCP's
  `credentials.db` or `access_tokens.db` before cannot any more. There is no exposure for them:
  they are class `secret`.
- `~/.config/gh` is now denied as a **tree**. Before 0.6.0 the entry was written as a file deny,
  so the ACE did not inherit and `hosts.yml` inside the directory stayed readable through a grant
  on `~/.config`. A session that read that file (through such a grant) will now be refused at
  start unless it names `--expose-credential gh`.
- A host without `~/.aws`, `~/.azure` or `~/.gnupg` no longer fails its deny ACEs: the missing
  trees are skipped instead of failing the grant pass.

### Notes

- `~/.npmrc` is deliberately **not** denied: npm must read it to find both the registry URL and
  its auth token, so denying it breaks every authenticated install. The token in it stays a
  documented residual.
- Serving a credential without ever making it readable - the proxy injects the header, the file
  never enters the sandbox - is F-2 in ADR-0001 and needs selective TLS termination. Not shipped.

## [0.5.0] - 2026-11-09

The release that adds the **ssh-gateway plugin** and the **declared-loopback session mode**, and
that lands the independent security review of 2026-11-09: 39 findings re-tested against the code,
29 confirmed, 12 partial, 1 wrong (a junction inside the project fails the pack instead of
exfiltrating it). Containment is unchanged or **stricter** throughout; the two behaviour changes
that can refuse something that used to "work" are named under Changed.

### Added

- **ssh-gateway plugin.** A sandboxed workload names a verb on a declared host; the sidecar runs the
  real `ssh` on the host with keys that never enter the container, and the workload receives the
  bytes. This is the designed way out for a tool that sshs to a server - the identity file sits
  behind the `.ssh` deny grant and port 22 is kernel-denied by design - without weakening either.
  Hosts and per-host verb allowlists come from a gateway file; every call is audited twice: one
  `op=FACADE` leaf with the sidecar's own HTTP status, and one structured EXEC line on the sidecar
  log (host, verb, argument digest, sizes, exit, duration).
- **`--allow-host-loopback`** (ADR-0007). The mxc substrate closes loopback as a property of proxy
  mode, not of egress policy, so a per-port allowance - the mechanism the ADR first proposed - does
  not exist. What ships is the honest remainder: a session mode with loopback **open, unscoped and
  unaudited**, internet egress still passing the audited decision pipeline, and the risk printed as
  a pinned startup warning. The session-start leaf records `loopback: open-unscoped`. Gradle builds
  still belong on `--runner`.
- **LAN egress denied by default.** A wildcard allow-list entry resolving into `10/8`,
  `172.16/12`, `192.168/16`, `100.64/10` or `fc00::/7` used to dial the local network and audit as
  allowed; those ranges are now refused on the direct path (`lan_refused`). `--allow-lan` relaxes
  the LAN leg only - loopback and link-local stay refused.
- **Built-in credential-file denies.** The shipped profiles grant `~/.gradle` and `~/.m2` RWX, and
  those trees hold `gradle.properties` and `settings.xml`. Where a whole-directory deny cannot work
  (the pre-flight refuses a grant inside a deny), the files are denied individually:
  `gradle.properties`, `.m2/settings.xml`, `.cargo/credentials.toml`, `.git-credentials`,
  `.docker/config.json`, `.kube/config`, `.config/gh`, `%APPDATA%\NuGet\NuGet.Config`, `.pypirc`.
  (`.npmrc` stays readable on purpose - npm needs the token; the trade-off is in `profiles/README.md`.)
- **`req_id` on request leaves and as an audit filter key.** The admission allow and any post-dial
  deny of the same request share an id, so `--filter req_id=17` selects exactly that request's
  allow+deny, and `audit show` counts a host as contacted only when the terminal disposition is allow.

### Security

- **Deny ACEs carried a zero access mask since the MVP.** A `DENY_ACCESS` ACE with mask 0 intersects
  no requested right, so the six builtin-deny trees and every profile deny denied **nothing**: a
  session granted `--allow $USERPROFILE` could read `~/.ssh`, `~/.aws`, `~/.azure`, `~/.gnupg` and
  both `.saife` trees through the inherited allow. The mask is now `FILE_ALL_ACCESS` with
  propagation, and `path_covers` normalizes like the admission path so a grant spelled into a deny
  cannot slip past the pre-flight.
- **Runner sync-out refused junctions and link entries.** The workload owns the writable project,
  so it could pre-create `build/libs` as a junction and have the supervisor write through it with
  the user's rights; the tar crate's containment check canonicalizes and follows such a junction.
  Entry kinds are pre-scanned, every existing component is checked for reparse points, and the
  destination must resolve under the canonical project - in `sync_out` itself, because the junction
  can be planted while the build runs.
- **The audit chain has one writer per session id**, a lock carrying the holder's pid and creation
  stamp (a crashed run is reaped, a recycled pid is not honoured). `.sig` is published before
  `.root`, each through a sibling temp and `MoveFileExW(REPLACE|WRITE_THROUGH)`, so a kill in
  between reads as INCOMPLETE instead of TAMPERED. Appends after seal are counted and printed
  instead of vanishing, and a failed non-strict write no longer advances the chain - a degraded log
  used to verify as TAMPERED because the next leaf named a parent that was never written.
- **`audit verify` no longer mints a signing key.** It called `ensure()` and installed a fresh trust
  anchor when the key was missing, turning key loss into BAD_SIGNATURE for every old session;
  it reports `KEY_MISSING` and creates nothing. A key fingerprint (`.keyfp`) distinguishes a
  rotation from a substitution (`KEY_CHANGED`), with the honest caveat that a per-session
  fingerprint cannot tell them apart without a trust store.
- **Readers refuse what the writer refuses.** Session ids are validated at both reader entry points
  (a traversal, absolute or UNC id used to read or write outside the session directory), a
  non-ASCII `.sig` is BAD_SIGNATURE instead of a panic, a leaf without `sid` or `seq` is Tampered,
  and `audit show` prints "PRESENT (not verified)" instead of claiming "Sig OK" from file existence.
- **Teardown strips the session's deny ACEs too.** `REVOKE_ACCESS` removes allow ACEs and leaves
  deny ones behind, so the six builtin-deny trees kept a permanent `FILE_ALL_ACCESS` deny for a
  deleted AppContainer SID. Restore rebuilds each journaled DACL without every ACE for the session
  SID (allow, deny, explicit, inherited), merges the journaled prior ACEs back, and applies it -
  copying raw ACEs so other trustees and inherited flags stay byte-identical. Each path is restored
  once; a later journal entry can no longer resurrect dead ACEs.
- **ssh-gateway hardening.** A plugin-local `known_hosts` with `StrictHostKeyChecking=yes` (first
  contact used to be silent TOFU into the user's real `~/.ssh/known_hosts`); framed body reads
  (negative or non-numeric `Content-Length`, `Transfer-Encoding` refused); `ssh.exe` resolved once
  by absolute path instead of through a `PATH` that starts with the plugin directory; the child
  environment cleared and rebuilt from an allowlist, so `AWS_*`, `GITHUB_TOKEN` and proxy variables
  no longer reach a sidecar.
- **Runner hardening.** Build logs are a ring with a line cap and a 4 MiB budget (a build printing
  gigabytes used to fill the supervisor's heap, bounded only by the deadline); the container gets
  `PidsLimit 1024`, 4 CPUs and >= 4 GiB memory (overridable via `SAIFE_RUNNER_*`); the runner token
  compares in constant time; head and body reads have deadlines (408 on timeout); control
  characters are refused in `project` and `paths`; `.sandbox/<sid>` is removed at teardown; and a
  junction or file symlink inside the project is refused by name instead of producing an opaque
  pack failure.
- **Network honesty.** A chained dial deliberately resolves nothing locally, which voids the
  destination hard-deny when the upstream is the loopback bridge this module recommends - dial
  behaviour is unchanged (a local pre-check would false-deny under split-horizon DNS), but a
  loopback upstream now prints a named warning and ADR-0001 states the guarantee's real scope.
  `CONNECT user@host:443` no longer carries userinfo into the decision, `Proxy-Authenticate` /
  `Proxy-Info` are stripped from every relayed head, body reads have a deadline (128 idle
  authenticated connections used to park every permit), and the facade relays the declared path
  while the audit leaf keeps the origin-form.
- **`--allow <path>:write` and `:execute` are refused** with an error naming the supported modes
  (`read`, `readwrite`). Both were parsed and then discarded: every mode except `read` became a
  full RWX grant, while the user guide promised "write only". `:read` now yields RX, `:readwrite`
  and a bare `--allow` yield RWX.
- **The credential-deny base comes from `SHGetKnownFolderPath`**, not from a caller-controlled
  `USERPROFILE`: unset, all six directory and nine file denies silently vanished; repointed, they
  denied the wrong tree. `.sandbox` carries a PROTECTED DACL (a second session could enumerate
  sibling SIDs, create entries and rename another session's tree), and a journal that cannot be
  read fails closed instead of parsing as empty - which deleted the journal and left every granted
  ACE on the host forever.
- **Runner token refusals drain the declared body** before answering: closing a socket with unread
  inbound data makes Windows send a RST, and the tail of the 401 was destroyed before the client
  read it - a truncated header that looked like a protocol error.
- **The shipped ssh-gateway manifest parses.** `"max_concurrent": 4` was a JSON number in a
  `BTreeMap<String, String>`, so the plugin could never load (stop-ship, found by the verdict pass
  and not by any test). Every shipped `plugin.json` is now parsed by the real loader in a test.

### Changed

- `audit show` counts a host as contacted only for a request whose **terminal** disposition is
  allow; the admission allow used to be counted even when the dial was then denied.
- `install-local.ps1`'s self-check captures `saife setup --check-only` before printing instead of
  piping into `Select-Object -First 4`, which closed the child's stdout mid-output and made a clean
  install end in a Rust panic (`os error 232`).
- `release.ps1` treats an already-deleted release branch as the expected case instead of exiting
  non-zero after a successful publish.
- The opencode profile grants `$HOME/.local/bin` and `$APPDATA/uv` read access, so a bare `opencode`
  resolves and a uv-managed python can spawn its interpreter - both used to report as
  `0x80070002` or `permission denied (os error 5)`.

### Docs

- ADR-0007 (declared loopback reach): Accepted, with the spike measurements, the shipped
  implementation and the standing rule that Gradle builds prefer the runner (ADR-0006).
- `docs/design/2026-11-09-security-review-verdicts.md`: the independent verdicts, per point, with
  severity moves and the red test that flips each fix.
- FAQ: opencode v2 under mxc needs loopback; `0x80070002` from a missing PATH-directory grant, with
  the uv-trampoline variant.
- `plugins/ssh-gateway/README.md`: install, gateway-file format, the eight invariants, seeding the
  plugin-local `known_hosts` with `ssh-keyscan`.

### Notes

- No profile schema change: a 0.4.x profile loads unchanged. The new refusals are defaults that were
  previously *silent* (zero-mask denies, LAN dials) or dishonest (grant modes); the escape hatches
  are `--allow-lan` and, for loopback, `--allow-host-loopback`.
- The built-in credential-file denies are not configurable per profile. A workflow that must read one
  of those files inside a session is out of scope by design - put the values in the build facade or
  copy them into the project.
- `--allow-host-loopback` opens **every** host loopback service to the session and audits none of
  that traffic. It is a product decision recorded in ADR-0007, not a scoping mechanism; the
  per-port allowance the ADR originally wanted does not exist in the substrate.

## [0.4.0] - 2026-11-04

The release that adds the **build runner**, and the first one that ships an **arm64** archive.
Containment is unchanged or stricter; the one behaviour that loosens is that `--runner` may now be
used with `--block-net`, which previously refused to start at all.

### Added

- **Build runner.** Toolchains whose daemons need loopback - Gradle, a TCP test harness - cannot run
  inside a session, and loopback is closed in both directions. `saife run --runner` publishes a
  facade the session reaches at `build.sandbox.invalid`; the build runs in a digest-pinned container
  the supervisor owns, with no network, reached only through declared `(POST|GET /build)`
  operations. Slots are owned by pid **and** creation time, capped, and reaped when idle.
- `saife runner prewarm` fills a shared cache volume with every resolvable Maven-style configuration
  (compile, runtime, test-compile, test-runtime), so an offline build has what it needs; `saife
  runner status` reports slots and cache size.
- **Allow-list for what is copied into the container**: `paths` on the build request, defaulted by
  `runner.sync.paths` in a profile. A closed set - the settings closure travels or the build fails -
  and a missing entry is refused by name.
- **arm64 archives**: `saife-<version>-arm64.zip` next to the x64 one, with architecture-aware
  `build-dist.ps1`, `release.ps1`, `install-local.ps1` and `install.ps1` (an ARM64 host prefers the
  native archive and falls back to x64 with an emulation warning; an x64 host never gets arm64).
  The winget manifest carries one `Installer` block per architecture.
- `packaging/check-prereqs.ps1`: reports each build prerequisite, prints the exact install command
  for anything missing, offers to run it, and never elevates. It compares the Windows *servicing*
  level and reads the PE machine of built binaries rather than trusting a file name.
- Two opencode skills: `saife-build` (trigger the runner from inside a session) and `saife-maven`
  (Maven builds in-process, so it needs the proxy and a writable repository, not the runner).

### Changed

- A session can serve its facades **with no egress at all**: the proxy gains a blocked posture that
  denies every request at the tier check while still routing facade hosts. `--runner --block-net` is
  therefore the recommended pairing - previously it refused to start.
- `saife setup` names a tier it would have to **refuse**, instead of printing a degraded tier as if
  it were a green light.
- `learned list` shows every profile's store and says which one a revoke missed; profile grants are
  de-duplicated after expansion and share one resolver.
- `install-local.ps1` refuses a stale build of the same version; `install.ps1` diagnoses an
  application-control block (Smart App Control, AppLocker, WDAC) instead of dumping a stack trace.

### Fixed

- Gradle builds no longer fail on a missing executable bit, or on a container copy that races the
  slot's own `mkdir` (`404 /src`).
- `pack_dir` applies its skip list at every level, so a composite build no longer ships its own
  `build/` directories into the container.
- `prewarm` resolves every configuration, not just `runtimeClasspath`, so a new `testImplementation`
  is picked up by re-running it.

### Notes

- Profile schema: `runner.sync.paths` is new and additive. No key was removed or renamed, so a 0.3.x
  profile loads unchanged.
- The runner is **not** enabled by default and never runs a build with network.
- The arm64 archive is cross-built and has **not been run on ARM hardware**; the README says so, and
  an ARM64 host can install the x64 archive under emulation instead.


## [0.3.1] - 2026-10-26

Documentation, distribution and output only: no profile, no default and no exit
code changes, so a setup that worked under 0.3.0 works unchanged.

### Added

- `install.ps1`: one-command install (download, hash-verify against the release's
  `SHA256SUMS.txt`, extract, version-check, user-PATH entry, self-check). It is the
  supported install channel and needs no administrator rights.
- `saife setup --check-only` prints an `MXC tier (probe)` line: it probes a
  representative base request and reports the verdict, so a machine whose probe
  names no tier is visible before a run refuses.

### Changed

- `packaging/release.ps1` no longer pushes `main`. Releasing is two steps: prepare
  (build, probe, rewrite manifests, open a pull request) and `-Publish` (on `main`
  after the merge: tag, publish, verify). `main` only moves through pull requests now
  - see `AGENTS.md`.
- No winget package is provided. `packaging/winget/` remains for local
  `winget install --manifest` use; `install.ps1` is the supported install.
- The guardrail-2 refusal for a host whose MXC tier probe names no tier now ends
  with the way out - use `--backend appcontainer`, or run `saife setup
  --check-only` - instead of a dead end.
- The winget manifests moved to the 1.12 schema, and the manifest rewrite keeps the
  file's CRLF endings.

### Docs

- FAQ entry for the writable-grant-covers-launcher refusal: why `--allow-cwd` in the
  home directory is refused for the mxc backend, with the measured contract (message,
  exit code 2, no audit session) and the workaround.

## [0.3.0] - 2026-10-26

First public release. Early stages: the tool works end to end, but the profile
schema and the CLI still move, and a 0.x minor release can break a profile that
worked before.

- Windows 11 24H2 (build 26100) or newer, x64. No administrator rights, no service
  and no installer are needed for the default `mxc` backend.
- Start with `README.md` for install and a first run, then `docs/USER-GUIDE.md` for
  every flag, the guardrail proof line and the audit log.
- The binaries are unsigned, so Windows SmartScreen warns about an unknown
  publisher on first run. Check the download against `SHA256SUMS.txt` on the
  release page.
