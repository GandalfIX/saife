# Developer guide

How this repository is built, how the pieces fit, and what a change has to keep
true. It is the map for someone changing the code; the user-facing description
lives in `README.md`, the rules an agent must follow in `AGENTS.md`, and the
decisions in `docs/adr/`.

Task-oriented usage (running commands, grants, network, profiles, audit) is in
`docs/USER-GUIDE.md`. Read this first, then `docs/adr/0004-mxc-ga-windows-unelevated-egress.md` (the
backend you will work on by default) and the current plan under
`docs/plans/`.

---

## 1. Orientation

One Rust binary (`saife`) enforces a policy on a child process. Two backends:

| Backend | How containment works | Elevation |
|---|---|---|
| `mxc` (default in a `--features mxc-backend` build) | MXC `processcontainer`: additive filesystem policy, egress forced through this process's own loopback proxy | **none** |
| `appcontainer` (escape hatch) | AppContainer token + per-directory DACL grants + admin loopback exemption | **admin** for networked sessions |

`saife-launch` is a second binary: a supervisor-owned wrapper that builds the
container's environment and proves the child's path to the proxy before the
payload runs. It is compiled only with the feature.

The tool is bin-only: there is no library target, so every test run is
`--bin saife` / `--bins`. `cargo test --lib` fails by design.

---

## 2. Repository map

| Path | What lives there |
|---|---|
| `src/main.rs` | CLI dispatch, `run_inner`, the two session paths, exit codes |
| `src/cli.rs` | clap surface, `resolve_backend` / `route_backend` / `default_backend`, refusal constants |
| `src/net/mod.rs` | network config resolution, `ProxyEnv` (the session budget is derived from the profile's `limits`, see `src/profile.rs`) |
| `src/net/proxy.rs` | the listener: CONNECT, absolute-form forward, control-plane endpoints, decisions, counters, refusal budgets |
| `src/net/mxc.rs` | the only module that talks to `mxc-sdk`: request building (the SDK's `1.0.0` one-shot contract), launch (including the stdio mode), tier gate, proof gate, session clock |
| `src/net/prompt.rs` | interactive dialog, coordinator, slots, headless fast-fail |
| `src/net/token.rs` | `RunToken` (one per run, constant-time compare, redacted Debug) |
| `src/net/matcher.rs` | hard-deny sets, allow/deny matching (pure) |
| `src/net/learned.rs`, `intent.rs` | persisted learned policy, D-4 intent registry |
| `src/net/upstream.rs` | corporate upstream proxy chaining (D-2) |
| `src/audit/` | chain core (`mod`), session-start leaf (`session_start`), `verify`, `show`, `filter` |
| `src/runner/` | the build runner: request validation and path checks (`mod`), Engine API client and slot lifecycle (`docker`), the facade control surface (`server`), copy in/out (`sync`), the build state machine (`builds`) |
| `src/sandbox/` | AppContainer specifics: `appcontainer`, `allowlist`, `spawn`, `dacl_journal`, `job` |
| `src/profile.rs` | profile schema, load, merge, resolve; the `network` / `limits` slices, `Limits::session_budget()`, and the store-only `launch` section (merged with the CLI flags in `run_inner`) |
| `src/harnesses.rs` | curated agent harnesses: install locations, launch-readiness verdicts, the `--require` gate |
| `src/setup.rs`, `security_groups.rs`, `signing.rs` | setup checks + elevation probe, group expansion, Ed25519 signing |
| `src/bin/saife-launch.rs` | wrapper launcher: env, probe, child spawn, exit code |
| `tests/run-tests.ps1` | the integration suite (99 scenarios), `-Backend` switch |
| `tests/vm/` | disposable-VM lane (stages the repo, runs the suite in a guest) |
| `tests/Clear-HostTestArtifacts.ps1` | host cleanup gate (`HOST-CLEAN` / `HOST-DIRTY`) |
| `maintenance/` | one-off host repairs that no build, test or release runs: stale AppContainer ACEs after a crash, stale Windows Firewall rules per test binary |
| `packaging/` | dist/release assembly: `build-dist.ps1` assembles `dist/` and the archives, `release.ps1` uploads; `licenses/generate.ps1` generates `THIRD-PARTY-LICENSES.md` (cargo about) and the CycloneDX SBOMs (cargo cyclonedx) from `Cargo.lock` |
| `docs/adr/`, `docs/plans/`, `docs/tasks/*/PROGRESS.md` | decisions, plan, per-task record |

---

## 3. How a run works

### 3.1 Common front half (`run_inner`)

1. Resolve the profile, lay its `launch` section under the CLI flags
   (`--plugin` appends, `--plugin-config` replaces a key, booleans OR, a CLI
   command replaces `launch.command`), then resolve the network config
   (`net::resolve_network`). The loopback refusal is decided here on the merged
   values; a session with no command at all is exit 2.
2. Resolve the backend: `--backend` or `cli::default_backend(feature_enabled)`,
   then `route_backend` (refuses a backend the binary cannot execute — exit 2).
3. Open the audit writer and **arm** the session-start guard.
4. Branch: `mxc` session path or AppContainer session path.

### 3.2 MXC path

1. Bind the proxy listener on `127.0.0.1:0`; mint one `RunToken`.
2. Build the session request (`request_for_session`) and **probe the tier** of
   that exact request (`probe_tier`).

   The request is the SDK's **normalized model** (`mxc_common::models::
   ExecutionRequest`), not a `ContainerRequest`, because the stdio mode lives
   only on the normalized spawn path: `build_request` assembles the published
   `1.0.0` one-shot contract (`mxc_contract::published::v1_0_0::OneShotRequest`)
   and runs it through the SDK's own adapter
   (`config_parser::load_one_shot_request_from_contract`), so the parse-derived
   facts a backend reads (`ui_specified`, `network_specified`,
   `runtime_network_proxy_specified`) are set by the SDK rather than by us. The
   probe is `mxc_engine::probe_execution_request` on that same value — the
   function `v1::probe` calls after normalizing — so the tier still describes
   the request that launches.
3. Apply guardrail 2: `TierExpectation::Exactly("base-container")`. A degraded
   or unnamed tier → root(`deny`) + `SESSION_REFUSED(tier_mismatch)`, no child.
4. **Write the session-start root now** — before the child can run — with
   `tier`/`tier_source`/`tier_needs_dacl_augmentation` from the probe,
   `elevated` from the process token and `proxy_endpoint` from the bound port.
   A supervisor kill after this point leaves a readable chain that `verify`
   reports as `INCOMPLETE`.
5. Launch through `launch_session` (wrapper runs its probe, then the payload).
   The launch dispatches with `process_container_common::dispatcher::
   spawn_with_fallback` — the same three-tier dispatcher `v1::spawn` reaches
   (T1 BaseContainer, T2 AppContainer+BFS, T3 AppContainer+DACL) — because it is
   the only public seam that takes a `StdioMode`. `cli::inherit_console` chooses
   it: `Inherit` when the supervisor's stdin and stdout are both terminals and
   `--no-interactive` was not passed, `Pipes` otherwise. With `Inherit` there are
   no streams to tee, so `run_timed` skips the capture readers; the deadline
   poll, `kill_for_timeout`, warnings and exit-code mapping are identical.
6. Guardrail 1 on the epoch: `probes >= 1` **and not**
   (`unauthenticated > 0 && accepted == 0`). Otherwise refuse
   (exit 126, `proxy_probe_unmet` / `workload_cannot_authenticate`).
7. Mirror the child's exit code; report `124` for a deadline kill with the
   `TimeoutReason` (`workload_budget_exceeded`, `prompt_budget_exhausted`,
   `session_handshake_timeout`, `session_teardown_timeout`).

**Filesystem posture (P3.4).** `filesystem_policy` grants read-write the
workspace **plus every explicit operator grant** — the profile's
`filesystem.allow` and each `--allow <path>` whose mode is not `:read` — and
read-only the declared read-only grants plus the launcher's directory.
`PROFILE_SECRET_DIRS` (`.ssh`, `.aws`, `.azure`, `.gnupg`) are denies on every
launch, configured denies are added, and a deny that **covers** any grant is
`RequestError::DenyCoversGrant` (refused, never dropped). There is no longer a
"writable grant outside the workspace" refusal: that path and its message are
deleted.

**Recorded blocker.** An *ancestor* of a grant cannot be statted inside the
container (opencode `lstat`s `C:\Users\<user>` at startup and fails). PSEC —
and the contract above it — express only `readwritePaths`, `readonlyPaths`,
`deniedPaths` and `enumeratePaths` (`base_container_helpers.rs:59-63`); none
means "traverse + read attributes without list or content", so there is no
minimal fix to wire; the closest, a read-only grant of the ancestor, is
measured to be PARTIAL (children statable, the root's own `lstat` still
refused) as well as an over-grant. The measured matrix (four arms) is in
ADR-0004's 2026-10-22 P3.4 amendment and in the live leg
`an_ancestor_of_a_writable_grant_cannot_be_statted_but_a_readonly_ancestor_works`.

**Session shims.** After the tier check and before the launch, the mxc path writes
`.sandbox/<sid>/bin/taskkill.cmd` (`src/sandbox/shims.rs`), and the launcher puts that
directory first on the session PATH (`--prepend-path`). The shim exists because the tier
cannot run `taskkill` at all (a hang on an open stdin pipe, an immediate rc=1 at NUL); it
delegates to the real tool with stdin from NUL and is removed with the session tree at
teardown. It is the only per-session file an mxc run creates in the workspace: no
AppContainer profile, no DACL, no journal. A supervisor killed before teardown leaves that
one shim file; the tree is gitignored and inert, and there is no mxc orphan reaper (the
journal reaper is AppContainer-only).

### 3.3 AppContainer path

Creates the AppContainer profile, builds the per-session `.sandbox/<sid>` tree
(shims, venv), grants DACLs (journaled first), registers the loopback exemption
(admin), spawns the child with a restricted token, and removes what it granted
on teardown.

### 3.4 The proxy pipeline

Every request — CONNECT, absolute-form plain HTTP, and the control plane — goes
through `decide()`: hard deny → learned deny → allow-list → block-list →
prompt. Requests that need an interactive decision are coalesced per host (one
dialog, many followers). The listener authenticates every request with the
run token before any policy decision; a wrong or missing credential is refused
with `407` + `Proxy-Authenticate: Basic` and is **not** counted as a
consultation.

The chain also records **which process held each proxied connection**
(`socket_owner`): the exact four-tuple is matched in the kernel TCP table, the
PID is resolved to its image path and the binary is hashed. It is evidence only
— no decision reads it. The measurement runs on a connection that is not
authenticated yet, so its cost is bounded on purpose: it happens on a blocking
thread (the proxy runtime has one worker), the digest is capped at 64 MiB and
cached per `(path, size, mtime)`, and `/sandbox/*` connections skip it because
their facade leaves carry no owner field.

Forwarded (absolute-form) requests are held to one request per connection, one
head framing, a rewritten `Host`, no `Expect`, and an origin `407` is converted
to `502` (`docs/adr/0001`, D9).

### 3.5 Audit model

- One NDJSON file per session under `%LOCALAPPDATA%\saife\audit\`, plus
  `<sid>.root` (sealed root) and `<sid>.sig` (Ed25519).
- Leaves are hash-chained (`hash` over the canonical body, `parent` = previous
  hash). `saife audit verify` recomputes the chain, checks the signature, and
  reports `INCOMPLETE` when a session did not end cleanly.
- The **root is `SESSION_START`** and is written before any child can run. On a
  refused session it carries `disposition: deny`, followed by `SESSION_REFUSED`.
- Leaves are written **before** the response they describe.
- **The session id is a selector, not a credential.** It is
  `YYYYMMDD-HHMMSS-NNNNN` from the clock and the pid; it names the log, the root
  and the `.saife/<sid>` tree, and `--print-sid`, `audit show` and `audit verify`
  print it on purpose. It authorises nothing: no command may treat "knows the
  sid" as permission. The network credential is the per-run `RunToken`, which is
  never printed and never written to a leaf.

---

## 4. Build and test

```bash
cargo build --release                        # default: mxc + saife-launch
cargo build --release --no-default-features  # AppContainer only (says so at startup)
cargo test  --bin saife                    # 690 + 15 ignored  (default, 2026-10-26)
cargo test  --bin saife --no-default-features  # 560
cargo test  --bin saife-launch                 # 19 (default build only)
cargo clippy --all-targets [--no-default-features] # must be 0 warnings
```

`mxc-backend` is a **default feature**: the plain build everyone runs contains the
default backend and the wrapper binary. Opting out is explicit
(`--no-default-features`) and the resulting binary prints a notice instead of
silently behaving differently.

Gates for any change: both feature states green (default and `--no-default-features`), clippy 0 in dev and release,
`cargo build --release` 0 warnings, touched files `rustfmt`-clean, CRLF
preserved (byte counts, not `grep`: this host's `grep` hides CR).

### Local analysis tools

New machine? `pwsh -File start-develop.ps1 -Install` checks and installs both layers
(build prerequisites via `packaging/check-prereqs.ps1`, then these tools via
`packaging/check-devtools.ps1`). Every tool below is free, permissively licensed, and
installs with `cargo install` into `%USERPROFILE%\.cargo\bin` — no elevation, nothing
outside the user profile. CI does not run them: they are the contributor's pre-PR pass.

| Command | What it checks | What you should see |
|---|---|---|
| `cargo deny check` | RustSec advisories, license policy, duplicate/banned crates, dependency sources (`deny.toml` is the policy) | `advisories ok, bans ok, licenses ok, sources ok` |
| `cargo shear` | dependencies declared but never imported; the only written exception is the spike path in `Cargo.toml` `[package.metadata.cargo-shear]` | `✓ no issues found` |
| `cargo mutants --file src/<file>.rs` | whether the unit tests of one file catch changed behaviour; every surviving mutant is a test gap | `N mutants tested: M survived` — triage each survivor (drop `--file` for the whole crate; add `--list` to just see what would run) |

If `cargo deny check` fails:

- `error[vulnerability]` / `error[unsound]` → a dependency has an advisory. Point-update
  it as the advisory suggests (`cargo update -p <crate>`) and run the test gates.
- `error[duplicate]` → a new duplicate version entered the graph. Remove it if possible;
  if it comes from the exact-pinned `mxc-sdk` build chain, add a documented `skip`
  entry to `deny.toml` (that file's skip list is the exception register — every entry
  carries a reason).
- `error[rejected]` under licenses → a new license identifier; add it to `allow` only
  after reading the license.

Optional tools (installed by the same script with `-SkipOptional` dropped):
`cargo-geiger` (unsafe census, heuristic), `cargo-fuzz` + a nightly toolchain
(coverage-guided fuzzing of the parsers), Miri (UB detection — **cannot execute the
Win32 FFI paths**, pure-Rust units only).

Deliberately NOT in the set:

- `cargo-semver-checks`: it checks **library** API surfaces; this crate is bin-only
  ("only library targets contain an API surface ... skipped: sandbox"), so it refuses
  to run. The public surface here is the CLI + audit vocabulary, covered by the gates
  and the guard tests instead.
- clippy `undocumented_unsafe_blocks` / `multiple_unsafe_ops_per_block` at crate level:
  measured 2026-11-11 at ~120 undocumented blocks and ~46 multi-op blocks across
  `src/` — enabling them requires a per-block SAFETY-comment campaign with a real
  justification per Win32 call, which is its own change, not a lint flip.

### Code scanning (CodeQL)

Alerts live at <https://github.com/GandalfIX/saife/security/code-scanning>. The
analyser is GitHub's **default setup** - languages `actions`/`python`/`rust`,
query suite `default`, threat model `remote`, weekly plus push/PR triggers, and
**no workflow file**, so there is no `paths`/`paths-ignore` and no query filter.
`gh` is not on PATH here; use `C:/Program Files/GitHub CLI/gh.exe`.

Triage rule, in order:

1. **Fix it** when the code is one line worse than it should be (a leak test that
   prints the value it proves absent, an unchecked pointer). A fix closes the
   alert as `fixed` on the next scan, which is evidence; a dismissal is only an
   assertion.
2. **Classify** the rest with one question: *is this value needed to obtain access
   the caller did not already have?* No -> it is a **selector** (a session id, a
   log path) and printing it is intentional -> dismiss `won't fix`.
3. **Test-only code** (`#[cfg(test)]`, `src/tests.rs`, `tests/vm/spikes/**`) is not
   in the shipped binary -> dismiss `used in tests`.
4. **Dismiss per alert, with a comment.** Never argue for removing a rule or
   excluding a path: a dismissal does not suppress future findings from the same
   query, and that is the property that makes it safe.

One shape worth knowing: `rust/access-invalid-pointer` traces the **null literal**
(`std::ptr::null_mut()`) into the dereference, so a `is_null()` guard placed after
the assignment is not a barrier - the fixed call failed that way once. Start the FFI
out-parameter as `MaybeUninit::uninit()`, `assume_init()` only after the call
reports success, and keep the null check anyway.

```bash
GH="C:/Program Files/GitHub CLI/gh.exe"
"$GH" api "repos/GandalfIX/saife/code-scanning/alerts?state=open&per_page=100" \
  --jq '[.[] | {n: .number, rule: .rule.id, path: .most_recent_instance.location.path}]'
"$GH" api -X PATCH "repos/GandalfIX/saife/code-scanning/alerts/<n>" \
  -f state=dismissed -f dismissed_reason='used in tests' -f dismissed_comment='<why>'
```

Dismissing through the API worked with the `gh` token's `repo` scope on this
public repository (2026-10-26); a `403 Resource not accessible` means the token
needs `security_events` (`gh auth refresh -h github.com -s security_events`).
Dismissing in the UI needs no scope at all.

**Live legs** (`--ignored`) start real containers and **execute
`target/debug/saife.exe`**, not the test binary — run
`cargo build --features mxc-backend --bin saife` first, or the kill-leg's
freshness guard fails the lane (and you will be debugging a stale binary).

**VM lane** (disposable guest, where the full suite runs):

```powershell
pwsh -File tests\vm\Invoke-TestsInVM.ps1 -Image sbx-base-a -Backend mxc -Phase all
```

**The VM lane and the window station.** PowerShell Direct sessions run on a
`Service-0x0-*$` window station whose security descriptor carries **no
ALL APPLICATION PACKAGES ACE** (`S-1-15-2-1`). A sandboxed child that touches
`user32` — `venv`/`ensurepip`'s subprocess, `ctypes`, any managed runtime — dies
at load with `0xC0000142`, and scenario S-9 fails at `ensurepip`. Interactive
`WinSta0` carries those ACEs, which is why the same suite passes on a desktop.
The harness therefore grants `(A;;GA;;;S-1-15-2-1)` on the session's window
station and desktop before running the suite, non-fatally, and prints whether the
grant succeeded; it lives only in that logon session. If a VM-only failure looks
like a load-time kill (`0xC0000142`, `ERROR_DLL_INIT_FAILED`), check that line in
the harness output before suspecting the product.

A VM session always runs with the guest's token, which is elevated: the VM
proves product logic, **not** elevation. The standard-user lane that would close
that gap is parked (see §8). End every host block with
`tests\Clear-HostTestArtifacts.ps1` → `HOST-CLEAN`; it reports what needs an
elevated run instead of failing silently.

---

## 5. Recipes

**Add an integration scenario.** Write `Invoke-Scenario-S<n>` in
`tests/run-tests.ps1`, register it in the scenario map, bump `$script:MaxScenario`,
and — if it depends on AppContainer-specific mechanisms (DACLs, the per-session
tree, the loopback exemption, concurrent sessions) — add it to
`$script:AppContainerOnlyScenarios` with the reason. Assert the **decision**
(an audit leaf, `%{http_connect}`, a status code), never "exit 0 plus a
transport failure". Parse-check the file (`[Parser]::ParseFile`) before running.

**Add an audit field.** Extend the emitting function, add the key to
`audit::filter`'s `KNOWN_KEYS` (plus `BOOL_KEYS`/`ENUM_KEYS`/`ARRAY_KEYS` when it
is not a free string, so `=true`, `=null` and per-element array matching behave),
keep `verify` untouched (it is field-agnostic), and document the field where the
rest of the taxonomy lives (`docs/tasks/adr-0001/d-5.1-*.md`).

The filesystem keys (`fs_workspace`, `fs_readwrite`, `fs_readonly`, `fs_deny`,
P3.5) are built from the **same `MxcFilesystemInput` the launch uses**, attached
with `SessionStartFacts::with_filesystem` before the root is armed. Absent keys
mean "not recorded" — distinct from empty arrays, which mean "allowed nothing";
the AppContainer path is the absent case until its DACL grants are plumbed.

**Add a CLI flag.** `cli.rs` (with a doc comment stating the default and the
refusal behaviour) → `run_inner` → `README.md` if user-visible.

**Change a security gate.** Amend the ADR in place (dated status line, the
superseded rule quoted as history, the new evidence and what it still does not
prove), then implement with tests in **both** directions: the case the gate must
refuse, and the legitimate case it must not.

---

## 6. Invariants a change must not break

1. **The root exists before the child.** Exactly one `SESSION_START` per run,
   `seq 0`, `parent null`, facts complete.
2. **The audit leaf is written before the response it describes.**
3. **One credential per run.** One listener per process; a second live token is
   refused (`TokenAlreadyLive`); the token never appears in a URL that is
   logged, in an audit leaf, or in a diagnostic.
4. **Refusals are not consultations.** A `407`, a malformed request, or a
   foreign token must not advance `accepted`/`tunnels`.
5. **Refusal evidence is bounded but exact.** 8 individual leaves per arm, then
   one aggregate per window carrying the exact count.
6. **Decisions are taken on the same normalized string the action uses**
   (host case, IPv6 brackets, trailing dot).
7. **A forward request is one request.** No pipelined second request, no
   `Host` from the client, no origin `407` relayed.
8. **A gate's scope is stated.** "Listener lifetime" and "launch epoch" are
   different counters; mixing them lets one launch inherit another's evidence.

The runner (`src/runner/`, [ADR-0006](adr/0006-build-runner.md)) adds a second containment domain,
so its rules are separate and none of them is negotiable for convenience:

9. **The runner is policy, not an executor.** A build request carries `project`, `task` and
   `profile` and nothing else; the image, the mounts, the environment, the command line and every
   flag are constants of the shipped binary. `BuildRequest` has no field for them and
   `deny_unknown_fields` refuses an extra key **by name** — a test asserts it. A "convenience"
   parameter here is how the deputy becomes an escape.
10. **No slot ever gets network.** `SlotSpec::allow_network` is false on every session path, and
    the only networked runner container is `saife runner prewarm` (explicit, prints what it does,
    removes its container). Reason, measured: a container on this engine reaches **every** host
    service bound to `127.0.0.1` through the host gateway, so "network" here means the whole
    loopback, not the internet.
11. **No bind mounts.** The project is copied in and the outputs copied out (an archive over
    `PUT`/`GET` on the engine's `/archive` endpoint): a live mount is 2.65 ms per file against
    0.038 ms in a volume (53.6 s vs 0.76 s for 20 000 files). The sync's semantics are the
    feature — `docs/USER-GUIDE.md` §8a lists what is handled, what is refused and what is a known
    limitation; do not "fix" one of them silently.
12. **A task becomes a fixed argv, never a shell string.** The command is
    `./gradlew --offline --console=plain <task>`, with `<task>` from `runner::TASKS`. No `sh -c`,
    no interpolation: a shell re-opens the quoting question the allow-list exists to close.
13. **The cache volume is shared trust.** `saife-runner-cache` is one global volume at `/cache`,
    so a build in one session can influence what another session's build reads. Never mount it
    elsewhere, never split it per session without changing the documented limit, and keep its
    size reportable (`saife runner status`).
14. **A build never mutates the source.** Copy-in reads the project and skips `build/`,
    `.gradle/` and `.git/`; copy-out writes declared outputs only (`build/libs`), so a stale
    snapshot cannot overwrite the agent's edits.
15. **The facade stays a declaration list.** `runner::server::OPERATIONS` is `POST /build` and
    `GET /build`, exact paths, no wildcard. Turning the facade into a general proxy defeats
    invariant 9 from the other side.

---

## 7. Where decisions are recorded

Folder layout under `docs/` (the two guides are the only files at its root):

| Folder | Contents |
|---|---|
| `adr/` | accepted decisions (0001 network hardening, 0002 MXC integration surface, 0003 base-container enforcement, 0004 GA unelevated egress, 0006 the build runner) |
| `design/` | requirements (`design/prd/`, `design/specs/`), critical review, comparison, spikes, testing principles, plan-design docs |
| `research/` | external-source analysis, impact analysis, capability matrices, backend findings (`research/backends/process-container/`) |
| `plans/` | implementation plans, one per task or phase |
| `tasks/` | per-task records: `PROGRESS.md` row tables, review verdicts, commit references |
| `notes/` | future ideas and bug write-ups |

The row tables under `tasks/<task>/PROGRESS.md` are the status of record: per
task, the review verdicts and the commit that landed it.

When evidence moves, amend the ADR in place and keep the superseded rule
visible; never leave two documents contradicting each other and never relax a
gate silently.

---

## 8. Known open items

- **The standard-user VM lane is parked.** No mechanism available from a
  PowerShell Direct session starts a process as a second local account
  (`CreateProcessWithLogonW` → 87, Task Scheduler → 206, both reproduced against
  a re-baked image with a real profile). Two untried mechanisms are named in
  `PROGRESS.md` ("P3.1 blocker").
- **Both test templates are the same guest build (29680)** after the 2026-10-22
  re-bake, so "both images" is single-build evidence. Neither image is a GA
  servicing build; the version matrix is plan step **P5**.
- **The last refusal window is flushed on listener drop, not on the fly.** Per
  window the aggregate count is exact, but a reader of a LIVE chain can be short
  by up to `SUPPRESSED_LEAF_WINDOW - 1` (11) refusals until the run ends.
- **Audit-chain linearity rests on a single writer thread.** `append` takes
  `last_hash` and re-sets it after the write; two concurrent appenders could
  each emit `parent: null`. Fine while the proxy uses one worker; add a
  `debug_assert` before widening it.
