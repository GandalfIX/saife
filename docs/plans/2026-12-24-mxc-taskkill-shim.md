# An mxc session shim for `taskkill` — fail fast instead of hanging

**Status:** implemented; section 6 names the lines the first implementation changed.

**Goal:** a workload inside an mxc session that calls `taskkill` gets an immediate
failure instead of a hang, without the operator dropping a batch file into the
repository.

The measurements and the upstream bug (opencode issue #73753, PR #73814) are in
`docs/notes/2026-12-24-opencode-taskkill-hang.md` on branch
`docs/opencode-taskkill-hang` (unmerged, commit 0463ebe). The FAQ entry that
branch adds is the text section 2, slice 6 rewrites.

## 0. What is measured, and what it implies

Reproduced 2026-12-24 (Windows 11 build 26300, saife 0.7.1, default `mxc` backend,
`--block-net`, unelevated shell) with a Node probe started inside the session:
`child_process.exec('cmd /d /s /c "taskkill ..."')`, so the tool's stdin is an
open pipe.

| call inside the session | result |
|---|---|
| `taskkill /pid 999999 /T /F` | still running after 8 s |
| `taskkill /pid 999999 /F` (no `/T`) | still running after 8 s |
| `taskkill /FI "PID eq 999999"` | still running after 8 s |
| any of the above with `<NUL` on stdin | exits in about 60 ms, rc=1, `ERROR: The user name or password is incorrect.` (German locale: `FEHLER: Der Benutzername oder das Kennwort ist falsch.`) |
| `taskkill /pid <pid> /F` on a child the same session spawned | rc=1 in about 60 ms, child still alive; `child.kill()` (`TerminateProcess`) ends it |
| the same call with a `taskkill.cmd` shim first on PATH or in the cwd | rc=1 in about 60 ms; the child stays alive until the caller's own `TerminateProcess` fallback |

Two conclusions the upstream note does not state:

1. **`taskkill` is unusable in the mxc tier as a whole, not only `/T`.** Every
   real invocation ends in the credential prompt (open stdin pipe: hangs) or its
   non-interactive failure (stdin at NUL: rc=1). It cannot terminate even a
   child that the same session started. A shim that turns the call into a fast
   rc=1 therefore removes no working capability.
2. **The gap belongs to the tier, not to opencode.** OpenCode is the first
   caller that pipes stdin and waits for the result. Any workload that runs
   `taskkill` from a pipe hangs the same way.

A shim in the session is therefore a general fix for a tier gap, not an
opencode-only workaround. The upstream fix (PR #73814) makes opencode stop
depending on `taskkill`; it does not change what `taskkill` does inside the
container.

## 1. Decisions

- **D-1 — the shim lives in the per-session tree, and PATH finds it.** The mxc
  backend writes `<cwd>\.sandbox\<sid>\bin\taskkill.cmd` and the session PATH
  starts with that directory. `.sandbox/` is already in `.gitignore` (shared
  with the AppContainer path), so the file never shows as untracked in the
  workspace. The AppContainer path already prepends the same
  `.sandbox\<sid>\bin` to PATH (`src/sandbox/appcontainer.rs::build_env_block`;
  the directory is empty there today); mxc was the backend without it.
- **D-2 — default on, for every mxc session that launches a command.** No
  profile key, no CLI flag, no harness detection. The tier has no working
  `taskkill` to preserve (section 0), so no session can lose a capability; and
  the failure the shim removes is a hang, the worst failure mode for an agent
  session.
- **D-3 — the shim delegates to the real binary and keeps its exit code.**

  ```bat
  @echo off
  "%SystemRoot%\System32\taskkill.exe" %* <NUL
  ```

  On a non-zero exit the shim adds one `[saife]` line on stderr that names the
  reason: the container cannot enumerate processes, so the call failed fast
  instead of asking for a password. Nothing goes to stdout. The line exists
  because the real tool's own message ("user name or password is incorrect")
  misleads a reader.
- **D-4 — the directory reaches PATH through the launcher.**
  `saife-launch` gains `--prepend-path <dir>`. The wrapper reads its own
  container PATH at spawn time and sets `<dir>;<PATH>` before `CreateProcessW`.
  It already owns the variables the container block cannot carry (`NO_PROXY`,
  `SAIFE_PROXY_PORT`). Rejected alternatives:
  - the supervisor composing `<dir>;<host PATH>` itself — the supervisor's PATH
    is not the container's profile PATH (`inherit_default_env` builds the
    container block from the user profile);
  - carrying PATH in `request.environment` — `profile::is_managed_env_key` keeps
    PATH out of profile control for a reason, and the launcher is the one place
    that already writes spawn-time variables.
- **D-5 — teardown on every exit path.** A drop guard created together with the
  shim calls `remove_session_sandbox_dir(cwd, sid)` (exists in `src/main.rs`).
  `.sandbox` itself stays: it is the shared parent and another session may be
  using it.
- **D-6 — mxc only.** The AppContainer backend was measured without the hang
  (`taskkill` fails fast there), and its PATH shim directory stays empty.
- **D-7 — the workspace grant covers the shim; no new policy entry.** The mxc
  request already grants the workspace read-write (`filesystem_policy` sets
  `readwrite_paths[0] = cwd`), so the shim is readable and executable inside the
  container with or without `--allow-cwd`, and no path is added to the request.
  The "mxc creates no per-session install dirs" statement in `docs/DEVELOPERS.md`
  is amended: no profile, no DACL, no journal, no loopback exemption — one shim
  directory inside the workspace grant.

## 2. Slices, each with the test that pins it

| # | slice | test |
|---|---|---|
| 1 | shim module: one table of `(file name, bytes)` shims and `write_mxc_session_shims(cwd, sid)`; bytes CRLF, `%SystemRoot%` rather than a drive letter | unit: creates `<cwd>\.sandbox\<sid>\bin\taskkill.cmd` with the exact bytes; a second call is idempotent; the sid shape is the existing invariant |
| 2 | `saife-launch --prepend-path <dir>`: `LaunchPlan::prepend_path`, parse (once only; relative path and NUL refused), pure `prepend_path_entry(current: Option<&str>, dir: &str) -> String`, applied in `main` before `spawn_and_wait` | unit: parse accept/refuse; `prepend_path_entry(Some("C:\\Windows"), "C:\\x") == "C:\\x;C:\\Windows"`; `None` → `"C:\\x"`; one live call of the built `saife-launch.exe` printing `%PATH%` starts with the directory |
| 3 | `net::mxc::launcher_command` takes the shim directory and quotes it before `--` | unit: exact string with a directory that contains a space; the existing `--proxy-port` cases stay byte-identical when the shim directory is absent |
| 4 | mxc session: create the shim after every pre-flight refusal (clipboard, filesystem policy, tier probe) and before `build_request`; a drop guard removes `.sandbox/<sid>` on success and on every error return | unit: the guard helper removes the tree and tolerates `NotFound`; an integration scenario asserts the tree is absent after a refused session and after a normal one |
| 5 | integration (mxc lane, `tests/run-tests.ps1 -Backend mxc`): a scenario starts `cmd /d /s /c "taskkill /pid 999999 /T /F"` with a redirected stdin that stays open and waits at most 5 s; asserts rc=1; asserts `echo %PATH%` starts with `<cwd>\.sandbox\<sid>\bin`; asserts `.sandbox/<sid>` is gone after the session | the scenario itself; rollback: temp workspace only, no host state |
| 6 | docs: rewrite the FAQ entry that `docs/opencode-taskkill-hang` adds (the operator no longer drops `taskkill.cmd` into the repository), add a USER-GUIDE troubleshooting row, amend `docs/DEVELOPERS.md` section 3.2 and the mxc sentence in `AGENTS.md`, add the CHANGELOG entry | the existing documentation sweep plus the plan-to-diff read |
| 7 | live proof: one truncated opencode `grep` inside an mxc session returns instead of hanging; control: the same call with the shim directory removed from PATH hangs (measured, section 0) | recorded in the PR body |

**The one trap:** `cmd` searches the current directory *before* PATH, so a
`taskkill.cmd` an operator already put in the workspace still wins. That is the
branch's manual workaround, unchanged and harmless.

## 3. Risks and accepted limits

- **Direct callers bypass the shim.** A tool that runs
  `C:\Windows\System32\taskkill.exe` by absolute path, or spawns `taskkill`
  without a shell, is not intercepted: `CreateProcessW` ignores `.cmd` and finds
  the System32 binary. Saife cannot reach that without hooking process creation;
  out of scope.
- **The shim sits in a writable directory.** The workload can delete or replace
  its own copy. The shim is a convenience, not a boundary; the security posture
  is the same either way.
- **PATHEXT.** A workload that rewrites `PATHEXT` without `.CMD` does not
  resolve the shim. The container's default PATHEXT includes `.CMD`; saife sets
  nothing there.
- **No expiry.** After opencode PR #73814 ships, the shim is inert for opencode
  and still protects other `taskkill` callers. Revisit only if the tier ever
  lets `taskkill` work; then the shim is removed with a measurement that says
  so.
- **The user-facing win** is opencode's own fallback: `taskkill` fails fast,
  opencode calls `proc.kill()`, which works in the tier. The `/T` tree kill is
  lost — it already did not work; only the direct child dies.

## 4. Non-goals

- No reimplementation of `taskkill` (no process-tree walk; `TerminateProcess` on
  the direct child is what callers already fall back to).
- No general compat-shim framework, no profile key, no `--no-shim` flag.
- No change to the AppContainer path, to audit fields, or to the capability
  oracle's policy view.
- No WMI/COM change in the container request (the request surface has no such
  field; the tier stays as it is).

## 5. Open points

- Whether the `[saife]` stderr line is written at all: opencode ignores stderr,
  a human debugging a failed kill benefits from it. Decide in the first
  implementation; keep stdout empty either way.
- Whether the shim file is also written for `--backend appcontainer` (today:
  no). The AppContainer path already prepends `.sandbox/<sid>/bin`, so the file
  would cost nothing and make both backends identical inside the session; decide
  by whether the AppContainer backend is ever measured to hang on `taskkill`
  from an open pipe.

## 6. What the first implementation changed

- The shim is written after the session-start audit leaf and before the launch,
  not before `request_for_session`. `prepend_path` is an argument to the wrapper
  command, not a path in the policy, so the request does not need the directory
  to exist; every pre-flight refusal has still returned before it.
- A workspace that refuses the shim file keeps its session: the write failure is
  a warning that names the path, because the shim is a compatibility aid and not
  containment.
- The `[saife]` stderr line is written, with the redirection first (`>&2 echo`):
  a trailing `1>&2` leaves the space before it inside the message.
- The FAQ entry is written directly on this branch; the entry on
  `docs/opencode-taskkill-hang` is not reworded there and that branch stays
  unmerged. There is no `AGENTS.md` sentence about per-session directories to
  amend; the `docs/DEVELOPERS.md` paragraph and the `src/backend/mxc.rs`
  docstring carry it instead.
- Scenario S-100 in `tests/run-tests.ps1` pins the behaviour. It reads the
  stderr across the two lines (`stderr | next line`), because the tool's
  localized message and the `[saife]` line arrive as separate output lines.
- The scenario count in `README.md` and `docs/DEVELOPERS.md` moves from 93
  (stale) to 99, the number of scenario functions registered now.
- A self-review measured that a direct non-shell spawn still hangs, and asked to
  name that limit and the hard-kill orphan in the user docs. `docs/FAQ.md`,
  `docs/DEVELOPERS.md` and the `src/backend/mxc.rs` comment now say so.
