# SAIFE Sandbox

```text
███████╗ █████╗ ██╗███████╗███████╗
██╔════╝██╔══██╗██║██╔════╝██╔════╝
███████╗███████║██║█████╗  █████╗
╚════██║██╔══██║██║██╔══╝  ██╔══╝
███████║██║  ██║██║██║     ███████╗
╚══════╝╚═╝  ╚═╝╚═╝╚═╝     ╚══════╝
        Secure AI Frontier Environment
```

**SAIFE** (*Secure AI Frontier Environment*) is a native Windows
process-sandboxing tool that runs any program — primarily
AI coding agents (Claude Code, OpenCode, Codex, …) and their build
toolchains — with only the resources the user has explicitly granted.

Pure Win32 / NT kernel primitives, a single unprivileged Rust binary, no
container runtime, no daemon, no VM. Windows-native equivalent of
[nono](https://nono.sh/) without WSL.

## Status

**First public release, early stages.** The tool works end to end (install, run,
audit, verify) and is usable for real work, but the profile schema and the CLI
still move: a 0.x minor release can refuse a profile that worked before, and the
error message names the fix. The version history is in `CHANGELOG.md`.

Implemented pillars:

- **Filesystem isolation** (US-1, US-2) - `mxc`: an additive policy over the
  workspace plus read-only extra grants; `appcontainer`: per-directory DACL
  allow-lists. Irrevocable for the lifetime of the process tree.
- **Network filtering** (US-3) - `--block-net` is fully unprivileged; a domain
  allow/deny-list, block-list, learned denies and an interactive prompt sit in
  front of every request, and plain-HTTP as well as CONNECT goes through the
  same pipeline. Unelevated by default (see
  [Backends and privileges](#backends-and-privileges)).
- **Audit trail** (US-4) - a tamper-evident hash chain per session, signed with
  an Ed25519 key, with `saife audit show|verify` and a session-start leaf that
  records the containment tier, elevation and proxy endpoint. `verify` reports
  `INCOMPLETE` for a session that did not end cleanly rather than silently
  accepting it.

**Planned, not shipped: a build runner.** Toolchains whose daemons need loopback (Gradle,
Maven, a test harness over TCP) cannot run inside a session, and loopback is closed in both
directions by design. The answer being built is a runner: the build happens in a digest-pinned
container with no network, reached through the supervisor's facade, with one prewarmed cache
volume shared by sessions. Design, measurements and the accepted limits are in
`docs/plans/2026-10-30-gradle-build-runner.md`; nothing of it is in a released build yet.

Default backend is `mxc` in a build with `--features mxc-backend` (P3.2);
`--backend appcontainer` remains for workloads whose client stack cannot use a
proxy. Out of scope for the MVP: undo/rollback, credential injection, ghost
sessions, runtime supervisor, Sigstore provenance, GUI/TUI, multi-user mode.
See `docs/design/prd/prd-sandbox.md` for the PRD and `docs/notes/future-ideas.md` for the
deferred roadmap.

## Install

End users need Windows 11 24H2 (build 26100) or newer, on x64 or ARM64 — and nothing
else for the default backend: no administrator rights, no service, no MSI.

### Install with one command

```powershell
# download the installer, read it (about 150 lines, no obfuscation), then run it
iwr https://raw.githubusercontent.com/GandalfIX/saife/main/install.ps1 -OutFile install.ps1
notepad install.ps1
.\install.ps1
```

It resolves the latest release, checks the archive's SHA256 against the release's own
`SHA256SUMS.txt`, asks the unpacked binary what version it is, installs to
`%LOCALAPPDATA%\Programs\saife`, puts that directory on your **user** PATH and runs
`saife setup --check-only` as a self-check. No administrator rights, no registry
writes, no service. Flags: `-Version <x.y.z>`, `-Destination <path>`,
`-NoPathEntry`, `-WhatIf`.

The same installer in one line, for when you would rather not read it first:

```powershell
iwr https://raw.githubusercontent.com/GandalfIX/saife/main/install.ps1 | iex
```

Piping a remote script straight into a shell is the habit this tool exists to make
unnecessary, so the two-step form above is the recommended one. Either way the
archive is hash-verified before extraction, and a mismatch stops the install.

### Which archive

Two archives are published per release. `install.ps1` picks one from
`PROCESSOR_ARCHITECTURE`, and never asks:

| this host | archive | behaviour |
|---|---|---|
| x64 | `saife-<version>-x64.zip` | |
| ARM64 | `saife-<version>-arm64.zip` | native ARM64 binary |
| ARM64, no arm64 archive in the release | `saife-<version>-x64.zip` | **emulation**: it works, but it is the x64 build under Prism emulation, with a warning that says so |

An x64 host never installs the arm64 archive — Windows cannot run it, and the
installer says that instead of letting activation fail later.

Building the arm64 archive from an x64 host needs two things beyond the x64
build: the MSVC ARM64 toolset (a Visual Studio component) and `clang` on `PATH`,
because `ring` forces clang for `aarch64-pc-windows-msvc`. `winget install
LLVM.LLVM` is sufficient — measured with LLVM 23.1.4, from a plain shell, no
`vcvars` and no `INCLUDE` setup:

```powershell
pwsh -File packaging\build-dist.ps1 -Release -Arch arm64
```

`packaging\check-prereqs.ps1` reports clang as an *optional* item for exactly
this reason: absent, the x64 build and every run still work.

The arm64 archives are **cross-built on x64** and **have not been run on ARM
hardware**. Treat an arm64 install as a build people reported working, not as one
this project measured: if it misbehaves on an ARM64 machine, the x64 archive under
emulation is the fallback while the native path is being fixed.

### Manual download

1. Take `saife-<version>-x64.zip` (or `saife-<version>-arm64.zip` on an ARM64
   machine) and `SHA256SUMS.txt` from the
   [latest release](https://github.com/GandalfIX/saife/releases/latest).
2. Check the download against the published hash:
   ```powershell
   Get-FileHash .\saife-<version>-<arch>.zip -Algorithm SHA256   # compare with SHA256SUMS.txt
   ```
3. Extract it to a permanent directory and put that directory on your **user**
   PATH:
   ```powershell
   Expand-Archive .\saife-<version>-<arch>.zip -DestinationPath "$env:LOCALAPPDATA\Programs\saife"
   [Environment]::SetEnvironmentVariable(
     'Path', [Environment]::GetEnvironmentVariable('Path', 'User') + ";$env:LOCALAPPDATA\Programs\saife", 'User')
   ```
   Keep `saife.exe` and `saife-launch.exe` in the same directory: the supervisor
   finds its launcher beside itself.

### winget

No winget package currently. The manifests in `packaging/winget/` still describe the
release and can install it locally, which needs an elevated setting once because
winget distrusts manifest files on disk:

```powershell
winget settings --enable LocalManifestFiles          # once, in an elevated shell
git clone https://github.com/GandalfIX/saife
winget install --manifest saife\packaging\winget
```

The binaries are unsigned, so SmartScreen warns about an unknown publisher on the
first run. The hash check above is what makes that warning answerable; a code
signing certificate is a 1.0 gate (see `docs/design/versioning.md`).

### Verify the install

```powershell
saife setup --check-only                                   # host build, backends, audit, proxy
saife run --allow-cwd -- cmd /c echo ok                    # one sandboxed command
```

Then read `docs/USER-GUIDE.md` before pointing an agent at a real repository.

## Requirements

### To run saife

- **Windows 11 24H2 (build 26100.x) or a later supported servicing build**, x64 or
  ARM64, for the default `mxc` backend — the MXC process container requires it.
  Builds older than 24H2 cannot run that backend at all. The arm64 archive is the
  same code built for `aarch64-pc-windows-msvc`.
- The `appcontainer` backend runs on Windows 10 1709 (build 16299) and later.
- **Administrator rights: not needed for `mxc`.** Network sessions through the
  default backend run unelevated. They ARE needed for `--backend appcontainer`
  when the session has network (`--allow-domain`, a profile with a network
  policy): that backend registers a system-wide loopback exemption for the
  AppContainer SID, which is an admin-only API.
- Nothing else. No runtime to install, no service, no VM, no WSL.

### To build from source

Install these once, then `cargo build` is the whole build. Everything in this
table is needed for a green `cargo test`, `cargo clippy --all-targets` and
`pwsh -File packaging\build-dist.ps1`.

`packaging\build-dist.ps1 -Arch all` builds both release archives
(`saife-<version>-x64.zip`, `saife-<version>-arm64.zip`) and one `SHA256SUMS.txt`
covering them. The arm64 one is cross-built on x64 and is never started on the build
host, so its identity is checked from the PE header (machine `0xAA64`) and from the
resource version rather than by running it.

| what | why | how to get it | check |
|---|---|---|---|
| **Rust 1.88 or newer**, MSVC toolchain | the crate is edition 2024 with `rust-version = "1.88"` | <https://rustup.rs>; then `rustup default stable-x86_64-pc-windows-msvc` | `rustc --version` |
| **Visual Studio Build Tools 2022**, workload *Desktop development with C++* | MSVC `link.exe` — the linker Rust does not ship | <https://aka.ms/vs/17/release/vs_BuildTools.exe> | `cargo build` (see below) |
| **Windows SDK** (`um` + `ucrt` libs) | linking needs `kernel32.lib` and the ucrt; a missing SDK fails at **link** time, after a full compile | the Visual Studio installer, *Windows 11 SDK* component | `pwsh -File packaging\check-prereqs.ps1` |
| **clang / LLVM, on `PATH`** — *ARM64 targets only* | `ring 0.17` forces `clang` when the target is `aarch64-pc-windows-msvc`; MSVC's `cl.exe` is not accepted for its ARM64 assembly. cc-rs resolves the bare name from `PATH`, so the VS *C++ Clang compiler for Windows* component is **not** enough — its `clang.exe` sits in `VC\Tools\Llvm\...\bin` and is not added to `PATH` | `winget install LLVM.LLVM` (adds itself to `PATH`), or add that VS directory yourself | `clang --version` |
| **MSVC ARM64 toolset** — *ARM64 targets only* | a separate Visual Studio component from the x64 toolset; the ARM64 linker and libraries live in it | the Visual Studio installer | `pwsh -File packaging\check-prereqs.ps1` |
| **rustfmt + clippy** components | `rustup component add` — the gates are zero-warning, and `rustfmt.toml` pins `newline_style = "Windows"` | `rustup component add rustfmt clippy` | `cargo clippy --version` |
| **PowerShell 7** (`pwsh`) | every `packaging/**.ps1` and `tests/**.ps1` script; Windows PowerShell 5.1 cannot run them | `winget install Microsoft.PowerShell` | `pwsh --version` |
| **git** | and `core.autocrlf` matters: the sources are CRLF and the repo expects it | `winget install Git.Git` | `git --version` |
| **GitHub CLI** (`gh`) | only for the PR flow and reading CI (`gh pr checks`); not needed to build | `winget install GitHub.cli` | `gh auth status` |
| **Container engine** — Rancher Desktop or Docker Desktop | **only** for the build runner: `--runner`, `saife runner prewarm`, `saife runner status`. Everything else runs without it | `winget install Rancher.RancherDesktop` | `docker version` |

Windows PowerShell 5.1 is *not* obsolete work: the scripts a session runs inside
the sandbox are still 5.1, because that is what a stock Windows has. Keep both in
mind when editing anything under `tests/`.

**If `cargo build` stops with `link.exe not found` or
`error: linker 'link.exe' not found`**, the MSVC workload is missing or was
installed without the C++ tools. **If it stops with
`error occurred in cc-rs: failed to find tool "clang"`**, you are building the
ARM64 target: `ring` forces `clang` there and MSVC cannot substitute — install
LLVM. Neither message is a Rust problem, and both cost an afternoon if you take
them at face value. `rustup show` names the active toolchain; the fix is
the Visual Studio installer, not another `rustup` command.

Check all of it at once — the script reports each item, prints the exact command for
anything missing, and offers to run it:

```powershell
pwsh -File packaging\check-prereqs.ps1            # report only
pwsh -File packaging\check-prereqs.ps1 -Install   # ask before installing each item
pwsh -File packaging\check-prereqs.ps1 -Json      # machine-readable, exit 1 if anything is missing
```

It never elevates: a step that needs administrator rights is printed with a note, not run.
`-SkipOptional` narrows the report to what the build itself needs (no container engine, no `gh`).

Then go to [Build](#build); the contributor conventions (CRLF, no repo-wide
`cargo fmt`, the two feature states) are in `docs/DEVELOPERS.md`.

## Developer setup: one command

`start-develop.ps1` runs both prerequisite layers, reports what is present, and offers
to install anything missing (never elevated, nothing to undo):

```powershell
pwsh -File start-develop.ps1            # report: build prerequisites + analysis tools
pwsh -File start-develop.ps1 -Install   # ask before installing each missing item
pwsh -File start-develop.ps1 -Json      # one merged machine-readable payload
```

Layer 1 is `packaging/check-prereqs.ps1` (Rust, MSVC, Windows SDK, pwsh, git — see
above). Layer 2 is `packaging/check-devtools.ps1`: `cargo-deny` (the supply-chain
gate, config in `deny.toml`), `cargo-mutants` (mutation testing of the
security-critical units) and `cargo-shear` (unused dependencies). All three install
with `cargo install` into `%USERPROFILE%\.cargo\bin`, are free, and are permissively
licensed. The commands they run are in `docs/DEVELOPERS.md`, §4.

## Backends and privileges

`--backend mxc` (the default) runs the
workload in an MXC process container: filesystem policy is additive over the
workspace, egress is forced through this process's own proxy listener, and no
DACLs, no loopback exemption, no admin rights are involved.

`--backend appcontainer` is the original AppContainer supervisor and remains the
**escape hatch for workloads whose network stack cannot use a proxy** — WinINet /
system-proxy applications and PowerShell 5.1 / .NET Framework programs reach the
proxy but never authenticate, so they have no egress under `mxc`. Use the flag
for those.

Every successful proxied session prints its proof to stderr:

```text
[saife] mxc: guardrail 1 proof probes=1 accepted=0 tunnels=0 unauthenticated=0
```

`probes` is this run's own pre-flight probe (the child's path to the proxy
works), `accepted`/`tunnels` are the traffic it actually made, and
`unauthenticated` counts attempts that reached the proxy without the run's
credential. If nothing in the session ever authenticated while something tried,
the session is **refused** with `workload_cannot_authenticate` and the remedy is
`--backend appcontainer`.

Session deadlines are `limits.promptTimeoutSecs + limits.workloadTimeoutSecs +
slack` (defaults 60 s + 30 min + 2 min). Both terms live in the profile's
top-level `limits` section (`network` no longer accepts them). Raise
`limits.workloadTimeoutSecs` for long builds or downloads; there is no unlimited
mode.

## Build

```powershell
cargo build --release
.\target\release\saife.exe setup --check-only
```

The default build includes the `mxc-backend` feature, so `saife run` starts the
unelevated MXC backend (and builds `saife-launch.exe` beside it). To build an
AppContainer-only binary — bootstrap without the SDK, or a host older than
Windows 11 24H2 — opt out explicitly:

```powershell
cargo build --release --no-default-features   # prints a notice at startup
```

Gates: `cargo test --bin saife` is 611 tests in the default build and 490 with
`--no-default-features`; `cargo clippy --all-targets` must be warning-free in
both.

`setup --check-only` reports the host build number, AppContainer
availability, Job Object availability, and the network proxy status. It
exits non-zero if the host is below the minimum build or any required
capability is missing.

## Usage

### Start and resume a harness

```powershell
saife start                       # launch opencode from its installed profile
saife start opencode              # same, named
saife start -- --prompt "hello"   # append words to launch.command
saife continue                    # resume the newest opencode session here
saife continue -s ses_...         # resume a named session
saife resume                      # pick from recent sessions here
```

A harness id resolves only to a profile in
`%USERPROFILE%\.saife\profiles\<name>.json` with a `launch` section. It never
resolves to a workspace file. The `run` flags work on these commands and
override the profile values; words after `--` append to `launch.command`.
Session resume uses the harness's own session list and matches the current
working directory exactly. OpenCode is the harness with resume support.

### Run a command in the sandbox

```powershell
saife run --allow-cwd -- cmd /c echo hello
```

`--allow-cwd` grants read+write+execute on the current working directory.
The sandboxed process can read and write your project tree but cannot
read `~/.ssh`, `~/.aws`, sibling project directories, or anything else
not explicitly listed.

### Grant additional paths

```powershell
# Read+write+execute (default):
saife run --allow-cwd --allow $HOME\.claude -- claude

# Read-only:
saife run --allow-cwd --read-only $HOME\.gitconfig -- cmd /c type %USERPROFILE%\.gitconfig

# Read-only with explicit mode:
saife run --allow-cwd --allow $HOME\.npm:read -- npm install
```

`--allow <path>` (repeatable) grants access on an additional path. Format:
`<path>[:<mode>]` where mode is `read|write|readwrite|execute` (default
`readwrite` = read+write+execute). `--read-only <path>` (repeatable) is a
shorthand for `--allow <path>:read`.

The leading `C:` drive-letter colon is NOT treated as a mode separator.

### Block all network access

```powershell
saife run --allow-cwd --block-net -- cmd /c echo no-network
```

`--block-net` removes the AppContainer network capability entirely. Every
`connect()` from the sandboxed process (raw socket or proxied) is
kernel-denied with `WSAEACCES` / `ERROR_ACCESS_DENIED`. No proxy is
started, no loopback exemption is registered. This works fully
unprivileged.

A prompt-injected dependency that tries to POST your source code to an
attacker's server: the connection is refused at the kernel, no packet
leaves the machine.

### Profiles

```powershell
saife run --profile claude-code --allow-cwd -- claude
```

`--profile <name>` resolves to `%USERPROFILE%\.saife\profiles\<name>.json`
(or a path ending in `.json`). The profile JSON can specify `filesystem`
and `network` slices. CLI flags merge on top of the profile (arrays
concatenate, CLI overrides for scalars).

Example profile (`%USERPROFILE%\.saife\profiles\claude-code.json`):

```json
{
  "meta": { "name": "claude-code", "version": "1.0.0", "schema_version": 1 },
  "filesystem": {
    "allow": ["$CWD", "$HOME/.claude"],
    "read_only": ["$HOME/.gitconfig"],
    "deny": ["$HOME/.ssh", "$HOME/.aws"]
  },
  "network": {
    "block_net": false,
    "allow_domain": ["api.anthropic.com", "*.anthropic.com"],
    "profile": "minimal"
  }
}
```

`meta.schema_version` is required; a profile without it is refused, which is the
one field the example above used to omit.

Variables expanded in paths: `$HOME`, `$CWD`, `$USERPROFILE`, `$TEMP`,
`$LOCALAPPDATA`, `$APPDATA`, `$JAVA_HOME`, `$SID` (the session id). Forward
slashes are normalized to backslashes. The set is closed: an unknown token is
refused, and so is a known token whose variable is unset, because an empty
expansion would grant a different path than the profile names. Working examples
you can copy rather than retype are in
`profiles/` (`node`, `jvm`, `opencode`); `packaging/README.txt` lists what the
download contains.

#### Repeat one launch: the `launch` section

A profile can also carry what a repeated launch would otherwise retype — the
plugin, its policy file, the loopback opt-in — and the workload command itself:

```json
{
  "meta": { "name": "blender-opencode", "version": "1.0.0", "schema_version": 1 },
  "extends": ["opencode"],
  "launch": {
    "command": ["opencode", "--standalone"],
    "plugins": ["mcp"],
    "plugin_config": { "mcp": { "policy_file": "$USERPROFILE/.saife/mcp/default.json" } },
    "allow_host_loopback": true
  }
}
```

```powershell
saife run --profile blender-opencode
```

`launch` carries `command`, `plugins`, `plugin_config`, `allow_host_loopback`,
`allow_lan`, `runner`, `no_capabilities`, `no_interactive` and `audit_strict`.
CLI flags still layer on top (plugins append, a `--plugin-config` for the same
key replaces the profile's value, booleans OR, a command after `--` replaces
`launch.command`). The section is honoured **only inside**
`%USERPROFILE%\.saife\profiles\`: a profile at any other path that carries one
is refused, so cloning a repository cannot add host-side plugins or reach. An
empty command line with no `launch.command` is exit 2. `saife profile show
<name> --expanded` prints the resolved section; the full rules are in
`docs/USER-GUIDE.md` §5.0a.

`network.block_net: true` is equivalent to `--block-net`.
`network.allow_domain` concatenates with `--allow-domain` CLI flags.
`network.profile` is one of `none` (alias for `--block-net`), `minimal`
(LLM APIs only), `developer` (adds npm/PyPI/crates.io/GitHub). The
`--network-profile` CLI flag overrides `network.profile` in the JSON.

### Per-session install directories (Option E)

Every `saife run` invocation gets a unique session id of the form
`YYYYMMDD-HHMMSS-NNNNN` and a per-session install tree under
`.\.sandbox\<sid>\bin\` (and `venv\`). The sandboxed process can install
arbitrary binaries into these dirs at runtime and execute them — no
profile edit, no restart, no admin. Two concurrent sessions in the same
`$CWD` get distinct trees; neither can read or poison the other.

`--print-sid` prints the session id and exits before spawning the child
(useful for setup-only invocations). `--sid <id>` reuses an existing
session's install tree (its RuleSet + per-session dirs).

### Setup check and skill installation

```powershell
saife setup --check-only
saife setup --install-skills              # install built-in skills for opencode
saife setup --install-skills opencode     # one harness only
saife setup --install-skills --force      # replace existing skill folders
```

Reports the Windows build number, AppContainer + Job Object availability,
and the network proxy status. Exits non-zero if the host is unsupported.

`--install-skills` is opt-in. It copies all built-in skills that are relevant
to the selected harness (`saife-build`, `saife-caps`, `saife-maven`) into
`%USERPROFILE%\.config\opencode\skills`. Existing skill folders are skipped
and reported; `--force` replaces them. The skill files are embedded in
`saife.exe`, so no source tree is needed on the target machine.

## Network filtering status

**`--block-net` works fully unprivileged.** It removes the AppContainer
network capability (or, under `mxc`, no egress at all: no proxy without a
facade, and a session that asked for one - `--runner`, `--plugin` - gets a
listener that denies every origin with `network_blocked`) - every
`connect()` is kernel-denied. Backs AC-3.1, AC-3.2, AC-3.13 from the spec.

**`--allow-domain` / `--network-profile` work, and under the default `mxc`
backend they work UNELEVATED.** The supervisor opens its own loopback listener,
the child is given `HTTP_PROXY`/`HTTPS_PROXY` pointing at it with the run's
token, and every request is decided by the D-1 pipeline (hard deny, learned
deny, allow-list, block-list, prompt). D-9 also admits plain-HTTP absolute-form
requests through the same pipeline, and guardrail 1 refuses a session whose
child never reached the listener.

**`--backend appcontainer` still needs administrator rights for networked
sessions.** That backend relies on the loopback exemption registration
(`NetworkIsolationSetAppContainerConfig`), an admin-only, system-wide API; an
unprivileged child cannot reach the listener and fails with
`WSAEACCES (10013)`, which the supervisor reports as a warning plus a
degraded, network-less session. This is the measured reason the `mxc` migration
exists - see ADR-0004.

Prompting: when the policy reaches the prompt stage and no dialog can be shown
(headless/CI), the configured `on_unavailable` policy applies immediately after
two consecutive unanswered consultations instead of paying the full budget per
host, and the refusal reason says which happened
(`prompt_budget_exhausted`, `no_dialog_backend`, `prompt_suppressed_after_budget`).

## How it works

1. `saife.exe` creates an AppContainer profile with a per-session SID.
2. It writes explicit DACL Allow ACEs on the allow-listed directories
   (the AppContainer SID is a restricting identity, so anything without
   an ACE is denied).
3. It spawns the child under the AppContainer SID + a Job Object
   (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, no `BREAKAWAY_OK`).
4. The child and all its descendants inherit the restrictions. The whole
   tree dies when `saife.exe` exits (or is killed via Ctrl-C).
5. For `--block-net`, no network capability is granted — every
   `connect()` is kernel-denied. For `--allow-domain` (once the
   loopback fix lands), a localhost reverse proxy is started on a random
   `127.0.0.1` port, the child is configured (via `HTTP_PROXY` /
   `HTTPS_PROXY` / `X-Sandbox-Token` env vars) to route through it, and
   the proxy enforces the domain allow-list + always-denied list (cloud
   metadata endpoints, link-local CIDRs) and emits `CONNECT` audit
   events.
6. Every ACE grant is journaled before it is applied; on exit the
   journal is replayed to restore the host. If `saife.exe` is killed,
   the next run reaps and restores orphaned journals (quarantining
   unparseable ones as `.corrupt`).

## Testing

```powershell
# Rust unit tests (domain matcher, profiles, token, audit, profile merge):
cargo test --release

# Integration suite (99 scenarios; add -Backend mxc for the default backend):
pwsh -ExecutionPolicy Bypass -File tests\run-tests.ps1
```

The integration suite drives the real `saife.exe` binary through
filesystem-isolation, Job-Object, breakaway, per-session, profile-loading,
and network scenarios. Python/curl-dependent scenarios skip cleanly when
those binaries aren't on `PATH`.

**Tier 2/3 tests are moving into a disposable VM.** The integration suite
mutates ACLs and AppContainer state on the machine it runs on; the approved
default is to run it hermetically inside a disposable Hyper-V VM with
`pwsh tests\vm\Invoke-TestsInVM.ps1 -Phase all` (one-time host/image prep:
`tests\vm\Initialize-VMHost.ps1`, `tests\vm\BUILD-BASE-IMAGE.md`). Direct
host runs of `tests\run-tests.ps1` are for smoke only. See
`docs/plans/2026-10-04-vm-test-infrastructure.md` and the binding
rule in `docs/design/testing-principles.md`.

## Documentation

- **`docs/USER-GUIDE.md` — start here to USE it**: running commands and toolchains,
  filesystem grants, network allow/deny and the prompt, profiles, reading the proof
  line and the audit log, plus a troubleshooting table. Every example was executed.
- **`docs/DEVELOPERS.md` — start here to change the code**: repository map, how a
  run works on both backends, the audit model, build/test gates, recipes and the
  invariants a change must keep. `AGENTS.md` holds the house rules for agents.
- `docs/adr/` — accepted decisions (0001 network hardening, 0002 MXC integration
  surface, 0003 base-container enforcement, 0004 GA unelevated egress, 0006 the build
  runner).
- `docs/design/prd/prd-sandbox.md` — full product requirements.
- `docs/design/specs/us-3-network-exfiltration-blocked/spec.md` — US-3 spec
  (including the loopback-exemption deferral finding).
- `docs/plans/2026-07-25-us-3-network-exfiltration-blocked.md`
  — US-3 implementation plan.
- `docs/design/critical-review.md` — critical review of the chosen mechanism.
- `docs/notes/future-ideas.md` — deferred roadmap (F-1..F-25; F-25 is superseded for egress by ADR-0004).
- `docs/design/testing-principles.md` — testing philosophy for the project.
- `docs/plans/2026-10-04-vm-test-infrastructure.md` — VM-01:
  disposable-VM test harness (binding default for Tier 2/3 tests).
- `docs/research/impact-analysis-windows-cli-sandbox-wbd.md` — impact analysis of the
  external work breakdown in `input/WINDOWS_CLI_SAIFE_WORK_BREAKDOWN.md`
  (MXC BaseContainer/PSEC track, two-track recommendation, VM amendment).
