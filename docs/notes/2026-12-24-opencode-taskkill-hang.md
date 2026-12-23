# OpenCode grep/glob hangs in MXC: `taskkill` waits for a password on stdin

**Status:** known upstream bug (OpenCode issue #73753; proposed fix PR #73814, open
and unmerged as of 2026-12-24). Local workaround below; no repository code change
avoids it.

## Symptom

An OpenCode 2.4.3 session run under saife's default `mxc` backend stalls after the
first LLM response. The model call succeeds (`CONNECT api.trustedtokens.eu:443` is
allowed in the audit), but the first broad `grep` tool call stays `status: running`
indefinitely; `read` and `shell` calls in the same turn complete normally. The
session only advances when the user sends another message or aborts, which records
`Tool execution interrupted: grep`.

Measured (2026-12-23, Windows 11 Pro build 26300, elevated PowerShell, default
`mxc` backend, `tier: base-container`):

- `grep` matching 13 lines (4.8 KB of ripgrep JSON) completed in under a second.
- `grep` with the pattern `resolve.*exe|which|PATH|PATHEXT|SearchPath` over `src`
  (202 KB of ripgrep JSON, `limit: 100`) stayed `running` until interrupted.
- `grep` with the pattern
  `launcher_command|build_request|resolve_workload|resolve_command|absolute path|SearchPath|PATHEXT|by_name|find_exe|which`
  over `src` (187 KB, `limit: 150`) stayed `running` for over six minutes until the
  user restarted OpenCode outside the sandbox.

## Root cause

OpenCode's Windows spawner kills a child process tree with:

```text
cmd /d /s /c "taskkill /pid <pid> /T /F"
```

(`packages/util/src/cross-spawn-spawner.ts`, `killGroup`). It runs through
`child_process.exec`, so `taskkill` inherits a stdin pipe that is never closed and
has no timeout.

On the default MXC BaseContainer tier (PSEC), MXC denies WMI COM activation
(`WbemLevel1Login`). `taskkill /T` uses WMI to enumerate the process tree; when WMI
fails it falls back to an interactive credential prompt:

```text
Type the password for <COMPUTER>\<USER>:
```

`taskkill` then calls `ReadFile` on its inherited stdin pipe and blocks forever.
OpenCode waits for the kill to finish, so the tool call never returns; the 30-second
grep timeout also ends in the same cleanup and does not unblock it.

Measured inside a saife session (same profile/backend):

- `taskkill /?` works (it does not touch WMI/process enumeration).
- Any real invocation hangs: `taskkill /FI "PID eq 999999"` and
  `taskkill /PID <pid> /T /F` both stayed alive well past 6 seconds.
- Adding `< NUL` fixes the hang: `taskkill /FI "PID eq 999999" < NUL` returns
  immediately with rc=1.
- The same hang occurs with `--block-net` and with `--allow-host-loopback`; it is
  not a network-policy issue.
- `--backend appcontainer` does not hang (returns failure fast).
- Node `child.kill()` and PowerShell `Stop-Process` terminate the same child
  successfully inside the sandbox.

The hang is not specific to the slow VM: the same `taskkill` test hangs on another
machine too, where the audit lacks the `tier` field (older saife build) and the shell
is unelevated. The other machine simply does not hit OpenCode's kill path unless a
search truncates or times out.

## Trigger

OpenCode 2.4.3 gives `grep`/`glob` a default `limit` of 100 and does not pass a
match limit to ripgrep. It stops consuming ripgrep stdout after `limit + 1` matches
and, if the search was truncated (or the 30 s timeout fires), enters cleanup that
kills the still-running `rg.exe` child via the `taskkill` path above.

A search whose match set fits within the limit (and finishes naturally) never calls
`taskkill`, which is why narrow searches and `read`/`shell` work while this
session's broad regex searches reliably hang.

## Local workaround

Put a `taskkill.cmd` in the directory OpenCode is launched from (its working
directory; `--allow-cwd` already grants it):

```bat
@echo off
"C:\Windows\System32\taskkill.exe" %* <NUL
```

`cmd /c taskkill` searches the current directory before System32, so the shim is
found first. It redirects stdin from NUL; the real `taskkill` fails fast with rc=1
instead of waiting for a password, and OpenCode falls back to its direct
`proc.kill()` (`TerminateProcess`), which works inside saife and kills `rg.exe`.
Do not commit the shim. The `/T` tree kill still does not work in the container;
only the direct child is terminated by the fallback.

Alternatives that avoid reaching the kill path:

- Add an instruction to `AGENTS.md` (project or `~/.config/opencode/AGENTS.md`)
  telling the model to pass a large explicit `limit` (e.g. `100000`) to `grep`/
  `glob`, keep paths/patterns narrow, and use `shell` with `rg` for broad searches.
  There is no config key for the default `limit` in 2.4.3; this is advisory and does
  not prevent a timeout or abort from hanging.
- If a session is already stuck, killing the hung `taskkill.exe` from the host
  (outside the sandbox) lets the tool call return.

## Upstream fix

<https://github.com/anomalyco/opencode/issues/73753> —
<https://github.com/anomalyco/opencode/pull/73814> ("fix(util): stop taskkill from
waiting on stdin on Windows"). The fix makes the cleanup `taskkill` non-interactive
(stdin ignored) and bounded, then falls back to killing the direct child. Until it
is merged and released, updating OpenCode to 2.6.7 alone does not include it.
