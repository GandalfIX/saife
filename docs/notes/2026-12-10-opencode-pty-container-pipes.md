# OpenCode's PTY helper and container pipe namespaces

**Status:** known upstream incompatibility, mitigated in `profiles/opencode.json`
(2026-12-10).

## Symptom

Every shell tool call in OpenCode costs an extra **10–30 s** inside a saife
session. The command itself is not slow; the delay happens before it starts.
Outside the sandbox the same calls are immediate.

## Evidence

`~/.local/share/opencode/log/opencode.log` shows one cycle per shell tool call:

```
18:11:48 Starting opencode-pty in a fresh runtime directory  cause=connect ECONNREFUSED \\.\pipe\opencode-pty-5da1…
18:11:53 process daemon unavailable; spawning shell command instead
18:12:00 Starting … (+10 s)
18:12:10 Starting … (+10 s)
18:12:15 process daemon unavailable (+5 s)
```

Measured cycles: 10 s, 15 s, 20 s and 25 s. The SESSION_START audit leaf of the
session names the mode (`--backend mxc`, `tier: base-container`,
`command: opencode.exe --standalone`), so this is the default backend, not the
AppContainer escape hatch.

The helper itself is healthy. Inside a fresh `saife run --backend mxc` session:

- `opencode-pty daemon` publishes `service.json` in 42–215 ms and stays alive;
- repeated `CreateFileW` opens of its `\\.\pipe\opencode-pty-<id>` succeed;
- the pipe is listed as
  `Sessions\1\AppContainerNamedObjects\S-1-15-2-…\opencode-pty-<id>`;
- `WaitNamedPipeW("\\.\pipe\opencode-pty-<id>")` returns **FALSE, err=2
  (FILE_NOT_FOUND)**;
- `WaitNamedPipeW` on the **qualified** path
  (`\\.\pipe\Sessions\1\AppContainerNamedObjects\<sid>\opencode-pty-<id>`)
  returns **TRUE, err=0**.

So the container's pipe namespace is visible to `CreateFile`, but not to
`WaitNamedPipe`/`FSCTL_PIPE_WAIT`. Bun (OpenCode's runtime) calls the wait
request when a pipe instance is busy, using the unqualified name — its
`qualify_local_name` only handles names that start with `LOCAL\`, and
`is_app_container()` is false because PSEC's container SID is not the token's
`TokenIsAppContainer`. The wait therefore fails, the client reports a failed
connect, and OpenCode rotates to a new runtime directory and a new helper.

The daemon's storage is not the problem: its private, protected DACL (only the
current user SID) is readable and its pipe is openable in `mxc`; only the
AppContainer backend additionally fails on that DACL, because an AppContainer
token's restricted SID list then has to match.

## Mitigation in this repository

`profiles/opencode.json` sets

```json
"env": { "OPENCODE_PTY_BIN": "C:\\nonexistent\\opencode-pty.exe" }
```

`OPENCODE_PTY_BIN` is resolved before the embedded helper is extracted. A path
that cannot be spawned produces a *spawn* error, and OpenCode does not retry
spawn errors (only connect errors), so it falls back to the direct shell spawn
immediately. The cost is OpenCode's persistent terminals, which the container
already cannot provide.

The `env` profile field is the mechanism: it is merged across `extends` (child
wins per name), applied by both backends, and the session-managed names (`PATH`,
`PYTHONPATH`, `SAIFE_SESSION_SID`, the four proxy variables) stay authoritative.

## Upstream fix

One of:

- Bun: qualify the pipe-wait request with `GetAppContainerNamedObjectPath` for
  every pipe, not only `LOCAL\`-prefixed names; or retry `CreateFile` instead of
  the `FSCTL_PIPE_WAIT` queue on a busy instance.
- opencode-pty: create enough pipe instances that a reconnect never sees
  `PIPE_BUSY`, or name the pipe `\\.\pipe\LOCAL\opencode-pty-<id>` (Bun
  qualifies that form), and make the client retry a failed connect.
