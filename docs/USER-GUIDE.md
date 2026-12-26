# User guide

How to run things under `saife`, and what to do when it says no.

For building the binary see `README.md`; for changing the code see
`docs/DEVELOPERS.md`. Every example below was run on this repository's release
build (Windows 11, unelevated, default `mxc` backend) and is pasted from a real
session.

---

> **In a hurry?** [`RECIPES.md`](RECIPES.md) is task-first: *if you want to
> achieve X, run Y*. This guide explains the model behind those commands.

## 1. The model in one minute

A run gets **only what you grant it**:

- **Filesystem**: nothing is readable or writable unless it is inside a grant.
  `--allow-cwd` grants the current directory read+write+execute; `--allow`,
  `--read-only` add more.
- **Network**: nothing leaves unless you allow it. With no network flag there is
  no proxy at all; `--allow-domain` and profiles open specific hosts;
  `--block-net` refuses everything.
- **Everything is audited**: each run writes a hash-chained, signed log you can
  inspect afterwards (`saife audit show|verify`).
- **A profile carries the policy — and the launch**: grants, network, limits, and
  optionally a `launch` section with the plugin, the options and the command.
  A repeated run is then one name, `saife run --profile <name>` (§5.0a).

The program you run is unchanged; it just cannot reach anything you did not
grant.

```powershell
saife run --allow-cwd -- cmd /c echo hello
```

```text
hello
[saife] mxc: guardrail 1 proof probes=0 accepted=0 tunnels=0 unauthenticated=0
```

The `[saife] mxc: guardrail 1 proof ...` line is the supervisor telling you
what it proved about this run — see §6.

---

## 2. Running simple tools

### 2.1 A command that needs only its working directory

```powershell
cd C:\work\myproject
saife run --allow-cwd -- cmd /c build.bat
```

### 2.2 Build tools (cargo, npm, …)

The toolchain lives **outside** the workspace, and every path outside the
workspace is denied by default. Grant it read-only:

```powershell
saife run --allow-cwd `
  --read-only C:\Users\<you>\.cargo `
  --read-only C:\Users\<you>\.rustup `
  -- cmd /c C:\Users\<you>\.cargo\bin\cargo.exe build
```

Verified here:

```text
cargo 1.98.1 (797e8a9bc 2026-08-05)
[saife] mxc: guardrail 1 proof probes=0 accepted=0 tunnels=0 unauthenticated=0
```

> **If you see `failed to start 'cargo': ... file not found (0x80070002)`**, the
> grant is missing — not the install. A denied path reaches the child as
> "file not found". Add `--read-only <toolchain dir>` and try again.

### 2.3 Interpreters and scripts

Same rule: grant the interpreter's directory and call it by absolute path.

```powershell
saife run --allow-cwd --read-only C:\Python312 -- C:\Python312\python.exe .\script.py
```

### 2.4 PowerShell one-liners

`powershell` (5.1) runs inside the container. Expect one harmless startup line
on the `mxc` backend (`InitializeDefaultDrives ... FileSystem provider`); it comes
from the container's restricted filesystem view, not from your command.

```powershell
saife run --allow-cwd -- powershell -NoProfile -Command "Get-ChildItem | Measure-Object"
```

### 2.5 An AI coding agent

Give the agent its project and the hosts it may talk to:

```powershell
saife run --allow-cwd `
  --allow-domain api.anthropic.com `
  --allow-domain github.com `
  --allow-domain '*.githubusercontent.com' `
  -- claude
```

An agent that only needs local work gets no network at all:

```powershell
saife run --allow-cwd --block-net -- opencode
```

A launch you repeat belongs in a profile rather than in your shell history: the
profile's `launch` section carries the plugin, the options and the command, so
`saife run --profile <name>` is the whole run. See §5.0a.

Two hard limits worth knowing before you put an agent behind this:

- **One run per supervisor process.** A second concurrent `saife run` on the
  same listener is refused; start a second supervisor instead.
- **GUI / system-proxy applications** (WinINet, PowerShell 5.1, .NET Framework)
  cannot use the proxy: they reach it and never authenticate, so the session is
  refused with `workload_cannot_authenticate`. Run those with
  `--backend appcontainer` (which needs admin for network).

---

## 3. Filesystem grants

| Flag | Meaning |
|---|---|
| `--allow-cwd` | read+write+execute on the current directory |
| `--allow <path>` | read+write+execute on a path (repeatable) |
| `--allow <path>:read` | read+execute only |
| `--allow <path>:readwrite` | read+write+execute (the same as a bare `--allow`) |
| `--read-only <path>` | read-only on a path (repeatable) |

There is no `:write` or `:execute` mode. Both are refused with an error: a
grant is a single access mask per path on Windows, and a write-only or
execute-only mask cannot be expressed safely (write-only still needs read to
open what it wrote; a loader needs read to map an image). The two modes used
to be accepted and silently widened to full access, which granted read on a
path the operator meant to keep unread — the refusal is the honest answer.
Use `:readwrite` for a writable grant and `:read` for a read-only one.

Read-only grants are enforced by the container's policy, not by hope:

```powershell
saife run --allow-cwd --read-only C:\data -- powershell -NoProfile -Command "Get-Content C:\data\notes.txt"
# secret-data

saife run --allow-cwd --read-only C:\data -- powershell -NoProfile -Command "Set-Content C:\data\new.txt x"
# UnauthorizedAccessException: Access to the path 'C:\data\new.txt' is denied.
```

A **writable** grant outside the workspace is honoured on both backends
(P3.4). That is what makes a tool which keeps state in your profile usable —
opencode, for instance, writes `~/.local/share/opencode`, `~/.cache/opencode`,
`~/.config/opencode` and `~/.local/state/opencode`:

```powershell
saife run --profile opencode --allow $HOME\.local\share\opencode `
            --allow $HOME\.cache\opencode --allow $HOME\.config\opencode `
            --allow $HOME\.local\state\opencode -- opencode
```

The grants are a closed set — the workspace plus what you name — and they do
**not** weaken the two protections on top of them:

* the profile's credential directories (`~/.ssh`, `~/.aws`, `~/.azure`,
  `~/.gnupg`) stay denied even when their parent is granted writable, so a
  workload cannot read your keys through a generous grant; and
* a `deny` that **covers** a grant (the same path, or a parent of it) refuses
  the session with `denied path ... contains the granted path ...` rather than
  being dropped silently. Narrow the deny to a subdirectory, or move the grant,
  and the session starts.

### 3.1 Interactive tools (TUIs)

A session whose **stdin and stdout are both terminals** hands the workload this
console, so an interactive tool renders and reads keys exactly as it would
outside the sandbox:

```powershell
# opencode, verified 2026-10-22: TUI renders, keys work, egress authenticated
saife run --profile opencode --allow-cwd -- opencode
```

**The clipboard is a grant, not a given.** By default the workload cannot touch
it. A TUI can still *say* it copied — opencode v2 does, because its copy action
counts "the sequence was emitted" as success — while the write actually fails
with `ERROR_ACCESS_DENIED`; the text never reaches your clipboard. Run with
`--clipboard write` (the shipped `opencode` profile already carries
`ui.clipboard: "write"`) to let it copy out. The terminal's own
selection/`Ctrl+Shift+C` always works, because the terminal is outside the
session. Reading the clipboard *inside* a `mxc` session is not available at all:
`--clipboard read`/`all` are refused at session start, naming the measurement,
rather than accepted as a grant that does nothing.

Start it **at the project's git root** — the directory `git rev-parse
--show-toplevel` prints. opencode resolves its project from the repository, and
from a subdirectory it reads the parent's `.git` and `.opencode`, which the
container denies: the failure is `Error: Unexpected server error. Check server
logs for details.` (exit 1) with nothing in opencode's own log, because it dies
in the client before its server starts. Running it at the root of the same
repository works, and so does staying in the subdirectory if the repository root
is granted read-only — measured all three ways with the same binary and profile:

```powershell
# from a subdirectory: let it see the repository root, read-only
saife run --profile opencode --allow-cwd --allow <repo-root>:read -- opencode
```

The shipped profile allow-lists only the **provider** (`*.trustedtokens.eu`).
opencode also fetches a model catalogue at start-up (`models.opencode.ai`,
`models.dev`), and that host is deliberately **not** allow-listed: it prompts.
Answer the prompt and the session continues; deny it, or let it time out, and
opencode dies before it ever calls the model, with
`Failed to fetch models.dev … 403` — a crash that reads like the sandbox
refusing the provider when the provider was never contacted. For a headless or
unattended run, allow the catalogue explicitly:

```powershell
saife run --profile opencode --allow-cwd --allow-domain models.opencode.ai `
  --allow-domain models.dev -- opencode
```

Two filesystem grants make that work, and the shipped `profiles/opencode.json`
carries both:

* the four state directories it writes (`~/.local/share/opencode`,
  `~/.cache/opencode`, `~/.config/opencode`, `~/.local/state/opencode`) — they
  are outside the workspace, which the MXC backend accepts;
* `%LOCALAPPDATA%\Microsoft\WinGet` **read-only**, purely so the executable can
  be *found*: an installed program lives in a directory the container cannot
  see, so its bare name does not resolve on the inherited `PATH`. Grant the
  install tree and the name works.

Two consequences worth knowing:

* The child's output goes straight to your terminal, so the supervisor has no
  copy of it: a refused session still shows you what your command printed, but
  there is no captured `stdout` to inspect afterwards.
* `--no-interactive` forces the captured mode. Use it in scripts, schedulers and
  CI, where stdin/stdout are redirected anyway — the flag exists so a pipeline
  that reads the session's output never has it disappear onto a console.

When either stream is redirected, the captured mode is chosen automatically and
nothing changes for existing callers.

**OpenCode's PTY helper costs minutes inside the container.** OpenCode spawns a
persistent-PTY helper (`opencode-pty`) and talks to it over a named pipe. In the
container the helper's pipe is created in the session's object namespace
(`\Sessions\<n>\AppContainerNamedObjects\<sid>\opencode-pty-<id>`), while the
client's `WaitNamedPipe` resolves the plain `\\.\pipe\opencode-pty-<id>` and
reports a busy instance as a failed connect. OpenCode then retries with two
five-second readiness windows before falling back to running the shell directly:
**10–30 s for every shell tool call** (measured: 10, 15, 20 and 25 s cycles in
`~/.local/share/opencode/log/opencode.log`). The shipped `profiles/opencode.json`
therefore sets

```json
{
  "meta": { "name": "opencode", "version": "1.0.0", "schema_version": 1 },
  "env": { "OPENCODE_PTY_BIN": "C:\\nonexistent\\opencode-pty.exe" }
}
```

which makes the helper spawn fail immediately — a *spawn* error is not retried —
so the fallback costs nothing. Persistent terminals stay unavailable; they
already are in the container. Remove the entry when the helper understands
container pipe namespaces (`docs/notes/2026-12-10-opencode-pty-container-pipes.md`).

> **Known limitation (mxc-sdk 1.0.1): a stat of an ANCESTOR of a granted path is
> refused.** Writing *inside* a grant works (path resolution through the
> ancestors is implicit); reading their attributes is not, and
> `--allow $HOME:read` only partly closes it (measured).
>
> In practice this does **not** stop opencode 1.19.1: with its four state
> directories granted it starts, renders and runs, even though the same session
> refuses `if exist %USERPROFILE%`. Measured 2026-10-22 on the default backend,
> unelevated — if a tool does fail on that call, this is the limitation to blame,
> not the grant configuration.
>
> There is no clean fix to configure: the SDK's policy has four path classes
> (read-write, read-only, deny, enumerate-without-read) and none means "traverse
> and read attributes, without listing or reading". `--allow $HOME:read` is the
> closest, and it is **partial** — measured, it makes the home directory's
> entries statable and the directory listable, but the directory's own `lstat`
> is still refused, so a tool that insists on that exact call still fails. It
> also makes the rest of your profile readable (the credential directories stay
> denied: `~/.ssh` names become visible, their contents do not). Granting
> ancestors automatically is therefore not done — it would be a silent
> over-grant — and this is recorded as an SDK-level blocker in ADR-0004.

---

## 4. Network

### 4.1 Nothing at all

```powershell
saife run --allow-cwd --block-net -- cmd /c echo offline
```

No proxy is started and every `connect()` is kernel-denied. (A `--block-net`
run that asks for a host-side facade — `--runner`, `--plugin` — does get that
listener, exactly so the capability works without an egress grant; it denies
every origin with `403 network_blocked`, see §6.)

### 4.2 Allowing hosts

```powershell
saife run --allow-cwd --allow-domain api.anthropic.com --no-prompt -- `
  cmd /c C:\Windows\System32\curl.exe -sS --ssl-no-revoke -o NUL -w "http_code=%{http_code}" https://api.anthropic.com/
```

```text
http_code=404
[saife] mxc: guardrail 1 proof probes=1 accepted=1 tunnels=1 unauthenticated=0
```

`404` is the origin answering — the sandbox admitted the tunnel (`tunnels=1`).
That distinction matters: **the sandbox's decision is the proxy result, not the
origin's status.**

### 4.3 Denying wins

```powershell
saife run --allow-cwd --allow-domain '*.anthropic.com' --deny-domain api.anthropic.com --no-prompt -- `
  cmd /c C:\Windows\System32\curl.exe -sS -o NUL https://api.anthropic.com/
```

```text
curl: (7) CONNECT tunnel failed, response 403
```

The deny-list is checked before the allow-list, so a wildcard allow cannot
override an explicit deny.

### 4.4 Profiles

`--network-profile none|minimal|developer` picks a built-in set of hosts
(`none` = block, `minimal` = the Anthropic API, `developer` = common dev hosts).

### 4.4a Credential denies: what is always denied, and what an operator can do

Nine trees and eight files are denied for **every** launch, on both backends, whatever a
profile grants. Class `secret` - never exposable, because no workload has a legitimate reason to
read them: `~/.ssh`, `~/.aws`, `~/.azure`, `~/.gnupg`, `~/.config/gcloud` (and the Windows
spelling `%APPDATA%\gcloud`), `~/.saife`, `%LOCALAPPDATA%\saife`. Class
`tool-credential` - denied because an accident must not hand the workload a token, exposable per
session by name because the tool cannot run without it: `~/.gradle/gradle.properties`,
`~/.m2/settings.xml`, `~/.cargo/credentials.toml`, `~/.git-credentials`,
`~/.docker/config.json`, `~/.kube/config`, `~/.pypirc`, `%APPDATA%\NuGet\NuGet.Config`, and the
`~/.config/gh` **directory** - a directory, deliberately: the deny must reach `hosts.yml` inside
it, and it must stay the `gh` subtree, because `~/.config` is where every other tool also writes.
`saife credentials` prints the set with the class and the path.

The list is **code**, not configuration: a floor that lives in a file the workload can reach is
not a floor. Two things extend it - and neither can weaken it:

**A machine policy (additive).** An administrator drops `*.json` into
`%PROGRAMDATA%\saife\deny.d\`:

```json
{
  "schema_version": 1,
  "deny": {
    "dirs": ["$HOME/.config/gcloud", "C:/ProgramData/Corp/vault-tokens"],
    "files": ["$HOME/.netrc", "$HOME/.pgpass"]
  },
  "note": "corp baseline: cloud CLI state and netrc"
}
```

Files load in sorted order, each entry must resolve to an absolute path (no `..`, no `$CWD`/`$SID`),
and a file that cannot be parsed, names an unknown key, adds nothing, or speaks another
`schema_version` **refuses the session by name** - a policy that cannot be trusted to parse cannot
be trusted to deny. A missing directory is a fresh install, not an error. There is no `allow` key
by construction: a policy cannot remove a builtin deny, and `deny_unknown_fields` refuses the
attempt instead of ignoring it. The policy directory itself is denied to the workload.

**A per-session exposure (deliberate).** When a tool cannot run without reading its own credential
- `gh` and `~/.config/gh` are the usual case - name the entry:

```powershell
saife run --profile opencode --allow-cwd --expose-credential gh -- gh api user
```

The flag drops **exactly that entry** for **one session**. It prints the label and path on stderr,
and writes `exposed_credentials` (label, path, class - never the value) into the session's root
audit leaf, so "this session could read it" is provable later. `--expose-credential ssh` is
refused: a `secret`-class tree has no legitimate workload reader, and a typo is refused with the
list of known labels rather than silently doing nothing. The default stays deny.

This is the honest half of the problem, not the whole one: the workload can read the file while
the session runs. Serving the credential **without** exposing it - the proxy injects the header,
the file never becomes readable - is F-2 (ADR-0001), which needs selective TLS termination and is
not implemented.

### 4.5 The prompt

For a host that is neither allowed nor denied, the interactive prompt asks:

| Button | Effect |
|---|---|
| Allow once | this request only |
| Allow for this session (this host) | no more prompts for this host until the session ends; nothing is written to disk |
| Allow for this session (*.suffix) | no more prompts for the suffix and its subdomains until the session ends; nothing is written to disk |
| Allow permanently (this host) | written to the learned file |
| Allow permanently (*.suffix) | the whole domain suffix, written to the learned file |
| Deny once | this request only |
| Deny for this session (this host) | refused for the rest of the session without asking again |
| Deny for this session (*.suffix) | the suffix and its subdomains refused for the rest of the session without asking again |
| Deny permanently (this host) | written to the learned file |
| Deny permanently (*.suffix) | written to the learned file |
| Explain more | the agent's declared intent is shown (D-4), then the prompt returns |

The four **session** answers are the middle ground: a host — or a whole suffix —
stops prompting for the rest of the run, and nothing is written down — `saife
learned list` never shows them, and a new launch asks again. They come in the
same two scopes as the permanent pair: a session answer for `api.example.com`
says nothing about `cdn.example.com`, while a session answer for `*.example.com`
covers both. Resolution is the same as the permanent store's: a denial wins over
an allowance, within one disposition an exact host wins over a suffix, and the
most specific (longest) covering suffix answers. The audit names which rule
answered — `scope=session` or `scope=session_suffix` — and a suffix decision also
records the wildcard in its `suffix` field.

An IP address gets none of the `*.suffix` buttons: there is no suffix above an
address, so only the once, this-host and `Explain more` choices appear.

The suffix is the host's last two labels, not the registrable domain: on
`example.co.uk` the buttons offer `*.co.uk`, just as `foo.github.io` offers
`*.github.io`. On a shared registry domain that one click covers every site under
it, so use the this-host choices when the hint names a registry. This build has no
public-suffix list ([G-43]).

Only the permanent buttons change the learned store, which can be inspected with
`saife learned list` and pruned with `saife learned revoke <host>`.

`--no-prompt` disables the dialog entirely: unlisted hosts are denied (or
allowed, per the profile's `onUnavailable`). In a headless context — CI, a
service, a container — there is no dialog to answer, so after two consecutive
unanswered consultations the configured `onUnavailable` policy applies
immediately instead of waiting out the prompt budget per host.

---

## 5. Profiles

A profile is a JSON file in `%USERPROFILE%\.saife\profiles\<name>.json`:

```json
{
  "meta": { "name": "demo", "version": "1.0", "description": "Docs example", "schema_version": 1 },
  "filesystem": {
    "read_only": ["C:/Users/you/.cargo", "C:/Users/you/.rustup"]
  },
  "network": {
    "allow_domain": ["api.anthropic.com"],
    "promptEnabled": false
  },
  "limits": {
    "promptTimeoutSecs": 60,
    "workloadTimeoutSecs": 3600
  },
  "ui": {
    "clipboard": "write"
  }
}
```

`meta.schema_version` is **required**. Fields are snake_case, except the network
options `denyDomain`, `promptEnabled` and `onUnavailable`, and the two
session-deadline terms `promptTimeoutSecs` / `workloadTimeoutSecs`, which live in
their own top-level `limits` section. That section is new: the same two keys
under `network` are now **refused** (the error names `limits`), so a profile
written before it has to move them.

`ui.clipboard` is what the workload may do with the Windows clipboard: `none`
(the default, and what a profile written before the section gets) denies both
directions, `write` lets it replace the clipboard — the half an interactive tool
needs for its own copy action — and `read`/`all` would add reading. Only `none`
and `write` are enforced: the `mxc` backend refuses a read grant at session start
with the measurement, because the container's token cannot open clipboard data at
all (`GetClipboardData` → `ERROR_INVALID_HANDLE 6`, even with the job-object
restriction lifted), so the grant would be a promise it cannot keep.
`--clipboard <none|read|write|all>` overrides the file for one run.

Paths may use `$CWD`, `$HOME`, `$USERPROFILE`, `$TEMP`, `$LOCALAPPDATA`,
`$APPDATA`, `$JAVA_HOME` and `$SID` — a closed set, listed by the error if you use
another one. `%VAR%` is **not** expanded and is refused like any other unknown
token: a profile that keeps `$NOPE/tools` as a literal directory name grants
nothing, and one that expands to an empty string grants the working directory. A
token whose variable is not set in the environment is refused too, naming both,
because an empty expansion is a different path than the profile says. `$JAVA_HOME`
is the reason the set exists: shipped profiles name the toolchain, not one
machine's JDK version (`jvm.json` grants `$JAVA_HOME` read-only, so the same file
keeps working after a JDK upgrade). Inspect the result with
`saife profile show <name> --expanded`.

```powershell
saife profile list
saife profile show demo                # the file as written
saife profile show demo --expanded     # extends flattened, variables expanded
saife run --profile demo --allow-cwd -- cmd /c C:\Users\you\.cargo\bin\cargo.exe --version
```

### 5.0 Composing profiles

`--profile` takes exactly **one** name (or a file path). Composition is done with
`extends`, not with repeated flags:

```json
{
  "meta": { "name": "opencode", "version": "1.0.0", "schema_version": 1 },
  "extends": ["node", "jvm"],
  "filesystem": { "allow": ["$USERPROFILE/.gradle"] },
  "network": { "allow_domain": ["repo.maven.apache.org"] }
}
```

`extends` takes one parent (`"extends": "node"`) or several
(`"extends": ["node", "jvm"]`). A child inherits its parents' grants: lists
(`filesystem.allow`/`read_only`/`deny`, `network.allow_domain`/`deny_domain`) are
concatenated and deduplicated, and anything the child sets itself wins.

Settings that only make sense once — the timeouts, `block_net`, the network
profile, the prompt and upstream settings — must **agree** across the parents. If
two parents set the same one differently and the child does not decide, the
profile is refused and the message names the key and both parents:

    [saife] profile show: `network.block_net` conflicts between parents `a` and `b`:
    true vs false — set it in the child to choose, or make the parents agree

That refusal is deliberate: silently letting the last parent win would mean a
session running on a policy the file does not visibly state. The order of the
array does not matter, a parent reachable through two paths is merged once, and a
cycle is still refused. CLI flags (`--allow`, `--read-only`,
`--allow-domain`, `--deny-domain`) append on top of whatever the profile says, so
a one-off extra grant does not need a profile at all.

Verified: a child that extends `node` and adds `$USERPROFILE/.gradle` produced a
session whose audited `fs_readwrite` contained the workspace, `npm-cache`,
`AppData\Roaming\npm` **and** `.gradle`.

Session deadline is `limits.promptTimeoutSecs + limits.workloadTimeoutSecs +
slack` (defaults 60 s + 30 min + 2 min). Both terms live in the top-level
`limits` section — the deadline bounds the session, not the network policy, so a
`--block-net` session uses the same terms. If a build or download legitimately
runs longer, raise `limits.workloadTimeoutSecs` up to the cap of seven days
(604800 s; `promptTimeoutSecs` accepts `0` = instant deny up to the same cap) —
there is no unlimited mode. The cap is a guard against a typo, not a platform
limit: an out-of-range value warns and falls back to the default. A session that
stops doing anything still holds its deadline, so a seven-day term is a backstop
for a run you meant to leave going, not a substitute for supervising it.

### 5.0a The launch section — one name, one command line

Everything that describes HOW one tool is launched — the plugin, its policy file,
the loopback opt-in, the workload command — can live in the profile's `launch`
section, next to the policy it belongs with. A repeated launch is then one short
command line:

```json
{
  "meta": { "name": "blender-opencode", "version": "1.0.0", "schema_version": 1 },
  "extends": ["opencode"],
  "launch": {
    "command": ["opencode", "--standalone"],
    "plugins": ["mcp"],
    "plugin_config": {
      "mcp": { "policy_file": "$USERPROFILE/.saife/mcp/default.json" }
    },
    "allow_host_loopback": true
  }
}
```

```powershell
saife run --profile blender-opencode
```

The child inherits the whole `opencode` policy through `extends`; the `launch`
section adds only the launch. The command is the program and its arguments word
by word: no shell and no quoting rules, the same `CreateProcessW` path the words
after `--` take. When the tool renames a flag, the edit is one line in your own
file — nothing about one vendor's flags is compiled into the binary.

The section carries these keys, each the profile form of one `saife run` flag:
`command` (the words after `--`), `plugins` (`--plugin`), `plugin_config`
(`--plugin-config`, written `{ "plugin": { "key": "value" } }`, values taking the
same `$VAR` set as paths except `$CWD` and `$SID`), `allow_host_loopback`,
`allow_lan`, `runner`, `no_capabilities`, `no_interactive` and `audit_strict`.
`--expose-credential`, `--plugin-dir` and `--backend` stay on the command line:
an exposure is a loud per-session decision, and the other two describe host code
and host state.

`plugin_config` values are read host-side, so `$CWD` and `$SID` are refused
there: `$CWD` is the session workspace, which the workload can write — a checkout
could replace its own plugin policy — and `$SID` has no value when a profile
loads. Use `$USERPROFILE`, `$LOCALAPPDATA`, ... or an absolute path.

The command line still wins. `--plugin` appends to the profile's list,
`--plugin-config` for the same plugin and key replaces the profile's value, a
boolean flag ORs with the profile (a flag can add an opt-in; no flag removes
one), and a command after `--` REPLACES `launch.command` whole. An empty command
line with neither a `--` command nor `launch.command` is a usage error, not the
silent exit 0 an empty command list used to give.

**The `launch` section is honoured only inside `%USERPROFILE%\.saife\profiles\`.**
A profile at any other path (a tracked sample, a cloned repository) that carries
one is refused, naming the store. The section can name host-side plugin code and
wider reach, and cloning a repository must not gain either from running
`saife run` in it — the same rule as `--plugin-dir` and the refusal of relative
profile paths. A policy-only profile outside the store loads exactly as before.

Across `extends`: the child's `command` replaces its parent's; `plugins`
concatenate; `plugin_config` merges per key with the child winning; a boolean
left unset by the child follows its parent, and parents that disagree on one
need the child to choose.

`saife profile show <name> --expanded` prints the resolved launch section, and the
session's audit root records `launch_profile: <name>` when the profile supplied
any launch option — so a stored launch and a typed command line are
distinguishable in the log.

### 5.0b Harness commands: `start`, `continue`, `resume`

Put `launch.command` in `%USERPROFILE%\.saife\profiles\<name>.json` and launch
the harness with one short command:

```powershell
saife start                       # default harness: opencode
saife start opencode              # named harness
saife start -- --prompt "hello"   # append to launch.command
```

The harness id comes from the curated registry in `src/harnesses.rs`. It
resolves to the matching profile name in the operator store, never to a path or
a workspace profile. Missing profile, missing `launch.command`, unknown harness
id all refuse before a session starts. `--profile` is not accepted on harness
commands; they select their profile from the curated registry instead.

Unlike `saife run`, words after `--` on `start`, `continue` and `resume` APPEND
to `launch.command`. Every `run` flag is accepted and overrides the profile
value. After `start` exits with code 0, SAIFE prints the `saife continue` and
`saife resume` hint lines.

For OpenCode sessions in the current working directory:

```powershell
saife continue                    # newest session for this workdir
saife continue -s ses_...         # named session id
saife resume                      # numbered picker (Enter cancels)
```

Session discovery calls `opencode session list --format json` on the host and
matches the `directory` field to the current working directory exactly. SAIFE
does not read OpenCode's SQLite database or add a SQLite dependency. Resume
appends `--session <id>` to `launch.command`. Session discovery and resume
support OpenCode only.

### 5.0c Installing built-in skills

The binary embeds three OpenCode skills from `contrib/opencode-skill/`:
`saife-build`, `saife-caps`, and `saife-maven`. Install all of them with:

```powershell
saife setup --install-skills              # all harnesses with built-in skills
saife setup --install-skills opencode     # one harness
saife setup --install-skills --force      # replace existing skill folders
```

The target for OpenCode is `%USERPROFILE%\.config\opencode\skills`. Without
`--force`, an existing skill folder is skipped and reported. With `--force`,
the whole skill folder is replaced by the embedded file set. Plain `saife
setup` does not copy skills. The host compatibility check runs before any file
is written.

### 5.1 Ready-made profiles

`profiles/` in the repository ships working samples with the reasoning for every
path and host, and the verified status of each:

| profile | covers | verified |
|---|---|---|
| `node.json` | Node.js, npm (cache, global prefix, nvm trees) | `npm install` + `require` inside the sandbox |
| `jvm.json` | JDK, Gradle, Maven (`~/.gradle`, `~/.m2`) | `javac`/`java` yes; **Gradle no** — its daemon needs loopback |
| `opencode.json` | the opencode TUI and its state directories | TUI renders, keys work, model round-trip |
| `blender-opencode.json` | `opencode.json` plus a `launch` section: the mcp plugin, its policy file, loopback | sample; the mcp plugin and the policy file must be installed first |

Copy one to `%USERPROFILE%\.saife\profiles\` and use `--profile <name>`. Two
Windows facts they document: batch shims (`npm`, `gradle`, `mvn`, `npx`) need
`cmd /c "npm ..."`, because the launcher does not apply `PATHEXT`; and Gradle's
daemon cannot connect over loopback under this backend, so Gradle builds belong
on `--backend appcontainer` (or wait for a policy decision on loopback egress).

---

## 6. Plugins (sidecars)

A **plugin** is a small HTTP service that runs on the host — outside the
container — and is reachable from inside the session only as
`http://<mount>.sandbox.invalid/` through the proxy. The workload holds no
credential for it: the facade hop carries a per-session token that never enters
the container.

A plugin is a directory with a manifest:

```
%USERPROFILE%\.saife\plugins\<name>\plugin.json
```

`--plugin <name>` loads one (repeatable). `--plugin-dir <PATH>` adds another
root, searched **before** the global one, in the order given (repeatable). The
first root that holds the name wins; a later copy is shadowed, never merged.

`--plugin` and `--plugin-config` can also live in the profile's `launch` section
(§5.0a), so a repeated launch that needs a sidecar does not retype the plugin and
its policy file: the profile names both, and a `--plugin-config` on the command
line still overrides a key of the same name.

**Nothing inside a workspace is discovered automatically.** A cloned repository
must not gain host-side code execution from the act of running `saife run` in
it, so repo-local plugins are usable only when you name the directory:

```powershell
saife run --plugin-dir .\.saife\plugins --plugin tngtech -- <workload>
```

Plugins are wired on `--backend mxc` (the default) only. They need the session
proxy, and a session that asked for a facade always gets one: `--block-net
--plugin tngtech` starts the listener with egress denied outright, so the mount
is reachable and every non-facade host is `403 network_blocked`. There is no
grant to add — `--allow-domain` is not what buys the socket.

### The sample: `tngtech`

`plugins/tngtech/` in this repository is a stdlib-only Python sidecar that serves
`https://www.tngtech.com/` at `GET /`; `GET /status` is its health probe. It is
the minimal transport proof: one fetch, one path, no secret.

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.saife\plugins" | Out-Null
Copy-Item -Recurse -Force plugins\tngtech "$env:USERPROFILE\.saife\plugins\"
cargo build --bin saife --bin saife-launch
target\debug\saife.exe run --no-prompt --plugin tngtech -- cmd /c "curl.exe -s -o NUL -w facade=%{http_code} http://tngtech.sandbox.invalid/ & curl.exe -s -o NUL -w direct=%{http_connect} https://www.tngtech.com/"
```

Expected, in one session: `facade=200` (the homepage came through the facade) and
`direct=403` (the container's own egress is still denied — no `--allow-domain`
was granted). The session's proof line agrees: `tunnels=0`.

`--no-prompt` is there to keep the deny half deterministic. An unattended run has
no dialog to answer, and a prompt that IS answered with "allow and remember this
host" writes a learned entry that legitimately admits it — check
`saife learned list`, and `saife learned clear` resets it.

Requirements: working internet, a `python` on `PATH` (resolved as
`python.exe`; `.cmd`/`.bat` entry points are refused), and the plugin installed
under `%USERPROFILE%` — the sidecar runs on the host, not in the container.

A plugin that cannot be loaded, spawned or made healthy **refuses the session**
with exit code **5** and one line naming the plugin and the reason, e.g.
`sidecar_unhealthy{tngtech}: …` or
`plugin_not_found: tngtech (searched: --plugin-dir C:\x\plugins, %USERPROFILE%\.saife\plugins)`.
There is no "run without it" fallback. Sidecars are killed on every exit path,
before the proxy that routes to them goes away.

What the facade carries: every `(method, path)` the manifest declares. A path may
end in `*`, which declares a prefix (`/rest/api/3/*`); an exact path carries no
query, a prefix declaration carries the workload's query string. An undeclared
mount is `404 facade_unknown_mount`, an undeclared method or path is
`403 facade_operation_not_declared`, and `CONNECT <mount>.sandbox.invalid:443` is
`403 facade_requires_http` so TLS cannot be tunnelled past the check. Every facade request writes one audit leaf:

```powershell
saife audit show <sid> --filter 'op=FACADE'
```

A request body up to 1 MiB is relayed. The client's own fields are not, apart
from a small allow-list — `content-type`, `accept`, `accept-language`, `if-match`,
`if-none-match`, `range`, `x-atlassian-token`, `user-agent` — so a workload
cannot hand a credential, a cookie or a framing field to the deputy.

### Secrets

A manifest declares the secret **names** its sidecar needs. The values live in
Windows Credential Manager under `saife/<plugin>/<NAME>` and never enter the
session.

```powershell
echo <value> | saife secret set http-gateway JIRA_API_TOKEN  # stdin, never argv
saife secret list                                    # plugin, name, fingerprint
saife secret delete http-gateway JIRA_API_TOKEN
```

A required name with no stored value refuses the session before any process
starts (`secret_missing{<plugin>/<NAME>}`); an optional one is skipped. The value
reaches the sidecar as `SIDECAR_SECRET_<NAME>`. When any secret is present, the
sidecar's stdout and stderr are piped through a redactor before they reach the
session log, so a sidecar that prints its environment cannot put the value in a
file the workload can read.

The value type is built so the accident cannot happen: no `Serialize`, `Debug`
and `Display` print `<redacted>`, and the bytes are zeroed on drop.

### The gateway: `http-gateway`

`plugins/http-gateway/` is a credentialed forwarder. A route table names an
origin, an auth shape and a secret name; the workload calls
`http://web.sandbox.invalid/<route>/<path>` and the sidecar makes the real request
with the credential attached.

```powershell
Copy-Item -Recurse -Force plugins\http-gateway "$env:USERPROFILE\.saife\plugins\"
Copy-Item plugins\http-gateway\http-gateway.example.json "$env:USERPROFILE\.saife\http-gateway.json"
echo <token> | target\debug\saife.exe secret set http-gateway JIRA_API_TOKEN
target\debug\saife.exe run --no-prompt --plugin http-gateway -- powershell
# inside the session:
curl.exe "http://web.sandbox.invalid/jira/rest/api/3/issue/ABC-1"
```

It is not an API client: it does not parse JQL and does not shape responses. The
authority a caller gets is the credential's authority, so narrow the credential
at the provider (a service account with access to three projects, a scoped token
with `read:jira-work` only). The route's `path_deny` list is a mistake filter, not
the security boundary. `plugins/http-gateway/README.md` has the schema and the
refusal vocabulary.

Still missing: per-operation enforcement inside a service-specific sidecar, OAuth
token refresh, and `saife plugin list`.

---

## 7. Reading the proof line

Every successful session prints, on stderr:

```text
[saife] mxc: guardrail 1 proof probes=1 accepted=1 tunnels=1 unauthenticated=0
```

| Field | Meaning |
|---|---|
| `probes` | the wrapper's own pre-flight probe reached this run's proxy |
| `accepted` | requests this run authenticated and the policy decided |
| `tunnels` | upstream connections actually established |
| `unauthenticated` | requests that reached the proxy **without** this run's credential |

A session is refused when the probe never arrived (`proxy_probe_unmet` — the
child could not reach the proxy at all) or when something tried and nothing ever
authenticated (`workload_cannot_authenticate` — the GUI/system-proxy class;
remedy: `--backend appcontainer`).

---

## 8. Audit

Every run writes `%LOCALAPPDATA%\saife\audit\<sid>.ndjson` plus a signed root.

```powershell
saife run --allow-cwd --print-sid -- cmd /c echo audit-demo     # prints the session id
saife run --allow-cwd --sid 20261022-205214-43984 -- cmd /c echo audit-demo
saife audit show 20261022-205214-43984
saife audit show 20261022-205214-43984 --json --filter 'disposition=deny'
saife audit verify 20261022-205214-43984
```

`show` gives a per-session summary and the events by type; `--filter` takes
`key=value`, `key~=substring`, `key>=number` joined with `&`. `verify` recomputes
the chain and checks the signature:

- `OK` — the chain is intact and matches the signed root.
- `INCOMPLETE` — the session did not end cleanly (for example the supervisor was
  killed). The leaves that were written are still readable and still chained;
  that is the point of writing the root before the child starts.

### What the audit does and does not answer

`SESSION_START` also records the **enforced filesystem posture**, so a question
like "was `.ssh` really denied in that session?" is answered from the record
instead of from the profile on disk (which is not necessarily what the launch
used):

```powershell
saife audit show 20261022-224340-89068 --json --filter 'fs_deny~=.ssh'
saife audit show 20261022-224340-89068 --json --filter 'fs_readwrite~=opencode'
```

* `fs_workspace` — the working directory the session ran in.
* `fs_readwrite` / `fs_readonly` / `fs_deny` — the granted and denied paths, as
  enforced. These are arrays: `=` matches any element, `~=` matches any element
  containing the text.

They appear on `mxc` sessions. The AppContainer path does not record them yet
(its DACL grants are computed later in the run).

What the audit cannot answer is what was **attempted**: the backend reports no
denial events, so a refused file open leaves no trace. The record states the
policy, not the accesses — for that, run with the failure in view.

The `SESSION_START` leaf records the containment tier (`tier`, `tier_source`,
`tier_needs_dacl_augmentation`), whether the supervisor was `elevated`, and the
`proxy_endpoint`. A refused session carries `disposition: deny` on the root plus
a `SESSION_REFUSED` leaf naming the reason.

Learned (permanent) prompt decisions:

```powershell
saife learned list
saife learned revoke api.example.com
saife learned clear
```

---

## 8a. Building in the sandbox (the runner)

> **Not in a released build yet.** This section describes the runner being implemented on
> `feat/gradle-build-runner`: the `saife runner` commands do not exist in 0.3.x, and the
> design, measurements and remaining tasks are in
> [the plan](../plans/2026-10-30-gradle-build-runner.md) and
> [the measurements](../research/build-runner/measurements.md). It is documented here so the
> shape is reviewable before the code lands, not to promise a shipped feature.

Some toolchains cannot work inside a session at all: Gradle's daemon, its workers and its
compiler daemons all talk over loopback, and loopback is closed inside a session in both
directions (`connect()` fails with `WSAEACCES 10013`, and nothing outside can dial in).
Rather than punch a hole, saife can **run the build outside the session** and hand the result
back: a runner container (Docker engine) built from a digest-pinned image, reached by the
workload **through the supervisor's facade** — no port, no loopback, no new hole.

```powershell
saife runner status                  # cache size, image, slots on this machine
saife runner prewarm C:\work\app    # download the toolchain ONCE (network on, this once)
```

`prewarm` is the only step that uses the network, and it is deliberate: it fills the cache
volume so builds run `--offline`. Everything a build does happens in a container created with
`NetworkMode: none`.

**The cache is one global named volume**, `saife-runner-cache`, mounted at `/cache`:

- shared by every project and every session — that is what makes the second build fast, and
  it is why `prewarm` is a command you run rather than something a build does silently;
- measured cost: ~900 MB for one Spring Boot project (Gradle distribution + dependencies);
- **nothing evicts it in v1**: the size is reported by `saife runner status`, and removing it
  is a deliberate act (`docker volume rm saife-runner-cache`);
- **sessions share it**, so a build in one session can influence what another session reads.
  Acceptable while saife is single-user on one machine; treat the cache as trusted state.

### Prewarming the cache — once per image, before the first build

`saife runner prewarm <project>` is the refresh step, and it belongs to
image-build time: run it once against the pinned digest, before any session
uses that image.

- It creates `saife-runner-cache` if it is missing, packs the project, starts
  **one** container with the network on, runs the wrapper's `gradlew --version`
  and a dependency-resolution pass against `/cache`, removes that container
  whether it succeeded or not, and reports the volume's size afterwards
  (`cache is now 880 MB` on this machine, warm).
- Warm, it takes **10.2 s**. Cold, on a slow link, it takes **many minutes** —
  measured at more than ten minutes for Gradle 9.8.2 and its dependencies. That
  is a download, not a hang; there is no progress line yet, which is exactly why
  it was misread as one.
- **An interrupted fill leaves a cache that looks warm and is not.** The next
  offline build then fails naming one artifact —
  `No cached version of <group>:<artifact>:<version> available for offline mode`
  — because `--offline` turns a partial cache into a resolution error instead of
  a download. Re-run `prewarm`; never "fix" it by giving a build network.
- The volume is **global on purpose** (plan §4.1): one warm `~/.gradle` is what
  makes an offline build possible at all, and a per-session volume would pay the
  first build's **88.6 s** and **904 MB** again in every session. The price is
  that sessions share it — the cache bullets above.

### What the copy takes — the allow-list

A build request may name `paths`, and a session profile may default them with
`runner.sync.paths` ([profiles/README.md](../profiles/README.md)). **The list is closed:**

- absent, `[]`, or neither list set → the whole project, minus `build/`, `.gradle/` and
  `.git/` at every level;
- present → exactly those entries, relative to the project (a directory brings its subtree),
  with the same skip list applied inside them — and to an entry itself, so naming `build`
  copies nothing;
- a request's `paths` wins **entirely**; it is not merged with the profile's;
- every entry must exist and be a real path. A missing entry, a `..`, a rooted/UNC/device
  path, or a link/junction (on the entry or anywhere below a listed directory) is refused —
  the request answers **400 naming the entry**, never a partial copy. A profile default is
  checked the same way, so a bad `runner.sync.paths` refuses the build instead of quietly
  copying less than the profile promised.

Because nothing is added on the caller's behalf, naming one Gradle project in a monorepo
means also naming what its build reads through the root: `settings.gradle.kts`, every
`includeBuild(...)` root (typically `build-logic`), and any version catalogue
(`gradle/libs.versions.toml`) or `gradle.properties` it uses. Omit one and Gradle fails at
configuration time naming the missing script — the intended, visible failure. Measured cost
of the copy itself: ~0.1 ms per file, so 20 000 files ≈ 2 s and a 10 % subset ≈ 0.2 s
([measurements §10](research/build-runner/measurements.md)).

### What the copy does to a Windows tree

The project is copied in, not mounted ([ADR-0006](adr/0006-build-runner.md)), so
Windows-specific facts get a defined answer instead of being left to whatever
the filesystem does. Each row says which of the three it is: **handled**,
**refused**, or a **known limitation**.

| behaviour | what happens | status |
|---|---|---|
| line endings (CRLF) | bytes are copied verbatim; nothing normalises in either direction. A script with CRLF fails inside the Linux container with a shell error about a carriage return (`$'\r': command not found`, or `bad interpreter` for the shebang) — and a `gradlew` checked out with `core.autocrlf=true` is such a script. | **documented**: fix it in the repo (`.gitattributes`), never in the sync |
| executable bit | the host has no mode, so every packed file is `0o755` — which is what makes `./gradlew` runnable (before it, the first real build died with exit 126). | **handled**, pinned by a test |
| a file locked by another process, copy-in | the pack opens every file; one that is open without sharing fails the **whole** sync with `runner: open <path>` naming it. Nothing is half-copied, nothing is silently skipped. | **refused**, by name |
| a file locked during copy-out | the build still reports success and its log carries `[saife] sync out failed: …`, so a jar can be missing from `build/libs` while the build is green. | **documented**: read the last lines of the log, not just the exit code |
| paths longer than 260 characters | unsupported: the sync adds no `\\?\` prefix and nothing declares the process long-path aware, so a deeper path fails the pack, naming the file. | **known limitation** |
| two names differing only in case | NTFS cannot hold the pair, so the collision can only be *created inside the container*; copying out writes both onto a case-insensitive directory and the second silently replaces the first. | **known limitation** (last writer wins, no message) |
| a file deleted or renamed on the host | the copy only adds: a removed file stays in `/src` for the rest of the session, so a build can compile a source the agent deleted. | **known limitation**, open (T3.5) |
| an edit made during a build | the copy happens once, before the container's command starts, so the build sees the tree as of that moment; the edit lands only in the **next** build. | **handled by design** — a snapshot, not a live tree |
| `build/`, `.gradle/`, `.git/` | excluded from the copy: the first two would make a build start from a stale output, and `.git` is skipped too — so a plugin that stamps the commit hash sees no repository. | **known limitation** (open) |

Two limits worth knowing before relying on it: the runner's container reaches the host's
**entire loopback** through the engine's host gateway (measured), which is why v1 gives it no
network at all; and the audit chain records the facade requests, not what happens inside the
container.

## 8b. Asking what the session allows (the capability oracle)

An agent that plans before it acts should not have to find the limits by failing at
them. Every session carries a small read-only endpoint, `caps.sandbox.invalid`, and any
tool inside can ask it two questions.

| question | call |
|---|---|
| what was this session given? | `GET /` |
| may I read, write or execute this path? | `GET /check?path=C:\work\a.txt&mode=write` |
| may I reach this host? | `GET /check?host=crates.io&mode=connect` |

```powershell
curl.exe -sS "http://caps.sandbox.invalid/check?path=C:\work\a.txt&mode=write"
{"schema":1,"path":"C:\\work\\a.txt","mode":"write","decision":"granted","reason":"granted_readwrite"}
```

There are three answers, and the last two are not the same no:

| `decision` | meaning | what an agent does next |
|---|---|---|
| `granted` | a rule allows this mode here | proceed |
| `denied` | a rule **names** this path or host | stop: an exposure is decided before the session starts |
| `unlisted` | no rule mentions it | try once; a failure is the default, not a fault |

`denied` carries a class instead of a path - `credential_store`, `credential_tool`,
`control_plane`, `policy_deny` - and for a host the reasons are `hard_deny`,
`network_blocked`, `host_denied`. An `unlisted` host says whether the session would have
a static-rule answer: `no_static_rule`, with a `prompt` field that states whether the
session would ask the operator, and a `scope` field that says this covers the static
lists only. An allow-listed
host answers `granted` with a caveat: the name is allowed, and the proxy still checks the
address it resolves to.

The answer comes from the policy the session **applied**, not from the profile file: a
`--allow` flag or `--allow-cwd` is reflected, and the filesystem comparison is the same
`path_covers` the launch pre-flight uses. What it deliberately does not do:

- no directory listing, and no walk of any tree;
- no list of denied paths - only the class, because that list is an index of where the
  secrets are and this answer ends up in a model's transcript;
- it never opens the path, so a path that does not exist answers exactly like one that
  exists and was not granted. It cannot be used to test for existence.

A tool finds out it is contained by reading `SAIFE_SESSION_SID`, which `saife run` sets
on both backends to the same id the audit chain and `saife ps` use; `HTTP_PROXY` alone is
not proof, because a host shell can carry one and a session with no listener has none.

Where it exists: `--backend mxc` in every posture (a `--block-net` session binds a
listener that carries the `blocked` posture, so the mount costs no egress grant), and
`--backend appcontainer` when the network is not blocked. It is absent under
`appcontainer --block-net` (that backend registers no loopback exemption there) and
absent entirely with `--no-capabilities`.

It is not a security decision: the mount is read-only, spends no capability, and a
`granted` answer is not permission - the operating system's verdict still wins.

For a reader on the host, `saife ps --json` shows what each session was given, taken
from its `SESSION_START` leaf:

```json
{"schema":1,"session_id":"20261206-233148-08884","sessions":[
  {"session_id":"20261206-233148-08884","started":"2026-12-06T23:31:48Z","command":"cmd /c net.cmd",
   "capabilities":{"write":["C:\\Users\\marku\\AppData\\Local\\Temp\\capsprobe"],
                   "read_only":["C:\\Users\\marku\\projekte\\saife\\target\\debug"],
                   "denied_classes":["control_plane","credential_store","credential_tool"],
                   "network":{"posture":"allow_list","allow":["*.crates.io"]}}}]}
```

`saife ps --all` lists every session rather than the newest. Every backend now records
the filesystem policy on its root, so a `capabilities` key is always present; a chain
that cannot be read at all is reported as a session with an `error` key rather than
being dropped, and never as "allowed nothing".

An agent-facing skill and a one-command shim live in
`contrib/opencode-skill/saife-caps/`; the shim's exit code is the decision (0 granted,
2 unlisted, 3 denied).

## 9. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `failed to start '<tool>': ... file not found` | the tool's directory is not granted, so the path is invisible | `--read-only <dir>` and/or an absolute path |
| `denied path ... contains the granted path` | a `deny` in the profile covers a writable grant | deny a subdirectory instead of the whole tree, or move the grant |
| `workload_cannot_authenticate` | the workload's client stack cannot use a proxy (WinINet, PS 5.1) | `--backend appcontainer` |
| `proxy_probe_unmet` | the child never reached the proxy (loopback blocked, dead listener, wrong credential) | check the run is unelevated/loopback is reachable; report with the leaf |
| The run seems to hang on an unlisted host | a prompt is waiting in a context with no dialog | `--no-prompt`, or set `onUnavailable` |
| `this build was made with --no-default-features ... falling back` | the binary was built without the default backend | rebuild without `--no-default-features` |
| `audit verify` says `INCOMPLETE` | the session did not end cleanly | expected after a kill; the leaves are still valid evidence |
| PowerShell prints `InitializeDefaultDrives ... provider "FileSystem"` | PS 5.1 startup noise in the container's filesystem view | ignore |
| `no command: pass the workload after -- ... or set launch.command` | no CLI command and no profile `launch.command` (exit 2) | pass `-- <command>`, or add `launch.command` to the profile |
| `launch section in <path> is refused ... only inside ...profiles` | a profile with a `launch` section sits outside `%USERPROFILE%\.saife\profiles\` | copy the file into the store, or pass the options on the command line |
| A tool fails at once with rc=1 and `[saife] taskkill cannot kill processes in this sandbox` | the `mxc` tier cannot run `taskkill` (it would wait at a password prompt); the session shim fails it fast | expected on `mxc`: the caller's own kill (`child.kill()`, PowerShell `Stop-Process`) works |
| `--allow-host-loopback needs a network session` (exit 2) | `launch.allow_host_loopback: true` with `network.block_net: true` / `profile: "none"` | drop one; a blocked session has no listener to open loopback on |

---

## 10. Limits

- **GUI and system-proxy applications** have no egress on `mxc`; use
  `--backend appcontainer`.
- **One session per supervisor** on `mxc`; a second concurrent run is refused.
- **`appcontainer` needs admin** for networked sessions (loopback exemption).
- **Windows version support rests on ADR-0004's reading of the MXC SDK's build
  list** (Windows 11 24H2 / build 26100 or later). The per-build test matrix is
  still to come (plan step P5); until then the tested images are Insider builds,
  so treat other builds as untested rather than supported.
- **Sibling-session isolation inside a workspace** is not expressible on `mxc`:
  the filesystem policy is additive over the workspace, so two sessions share
  what the workspace already allows.
