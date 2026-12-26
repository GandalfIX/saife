# Harness start and session resume

## Goal

Give SAIFE an integrated harness entry point:

```powershell
saife start                 # launch the default harness (opencode)
saife start opencode        # launch a named harness
saife continue              # resume the newest opencode session in this workdir
saife continue -s <id>      # resume a named session
saife resume                # pick from recent opencode sessions in this workdir
```

The operator installs the harness profile in `%USERPROFILE%\.saife\profiles\`.
A profile with `launch.command` supplies the workload command and per-run options.

## Decisions

- Command names: `saife start [harness]`, `saife continue [harness]`, `saife resume [harness]`.
- Harnesses in this slice: OpenCode only. Default harness: `opencode`.
- Skills provisioning (`omac setup` parity): deferred.
- `start` accepts the `run` flags; they override the profile values.
  Text after `--` appends to `launch.command` instead of replacing it.
- `launch.command` in the shipped `profiles/opencode.json` and in the operator's
  store copy: `["opencode", "--standalone"]`. The store copy also carries
  `allow_host_loopback: true` in its `launch` section, as the operator requested.
- `saife run` keeps its current behaviour, including command replacement when a
  workload command is given.

## Trust rule

A harness name resolves through `HARNESSES` in `src/harnesses.rs` to a profile
name, then to `%USERPROFILE%\.saife\profiles\<name>.json`. A path or a workspace
profile can never be reached through a harness name. The `launch` section stays
restricted to the operator store.

## Session discovery

OpenCode v2 stores sessions in `~/.local/share/opencode/opencode.db`.
SAIFE does not add a SQLite dependency. It calls the harness's own listing
command on the host:

```text
opencode session list --format json -n 100
```

The output is a JSON array with `id`, `title`, `updated`, `created`, `projectId`,
and `directory`. SAIFE filters to sessions whose `directory` matches the current
working directory exactly (using `paths::path_key`), then sorts newest first by
`updated`. Resume passes `--session <id>` to the workload command, appended to
`launch.command`.

The host-side listing has a 15-second timeout and kills a hung harness child.
Harness commands do not accept `--profile`; they select the profile from the
curated registry.

The listing runs outside the sandbox and only reads harness session metadata.
The harness executable comes from the first existing `exe_candidates` entry in
`src/harnesses.rs`.

## Refusals

Each refusal prints one line with the remedy and exits 2:

- Unknown harness name: names the known harness ids.
- Missing or unloadable profile: names the store path and the shipped sample.
- Profile without `launch.command`: names the store file and the `saife run`
  equivalent.
- No session for `continue` / `resume` in this workdir: points to `saife start`.
- Empty `-s` id or non-numeric picker input: explains the expected input.

After a `saife start` session exits with code 0, SAIFE prints the two resume
hints (`saife continue` and `saife resume`).

## Slices

1. CLI: factor `run` flags into `RunOptions`; add `Start`, `Continue`, `Resume`.
2. Harness registry: add `find` and exe resolution for host-side session listing.
3. Session module: pure JSON parsing, cwd filter, sort, picker format and input.
4. Launch path: resolve harness, load store profile, require `launch.command`,
   append command words, invoke the existing `run_cmd`.
5. Profile samples and docs.

## Verification

- `cargo test --bin saife` and `cargo test --bin saife --no-default-features`.
- `cargo clippy --all-targets` and `cargo clippy --all-targets --no-default-features`.
- Host check of `opencode session list --format json` (already verified on this host).
