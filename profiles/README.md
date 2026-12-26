# Sample profiles

Copy the one you need to `%USERPROFILE%\.saife\profiles\` and run
`saife run --profile <name> --allow-cwd -- <command>`.

Shipped here: `node.json`, `jvm.json` and `opencode.json` (the three a release bundle
copies) plus `gradle-runner.json`, which is documented ahead of the runner, and
`blender-opencode.json`, a sample of the `launch` section (opencode with the mcp
plugin). `opencode.json` carries `launch.command: ["opencode", "--standalone"]`,
so `saife start` launches it once copied into the store. There is
**no** `claude-code.json`: Claude Code's filesystem needs have not been measured on this
host, so `saife setup` reports that harness as "this build ships none; author it" and
`--require claude` fails until one exists. `opencode.json` is the starting point — it
grants an agent's state directories and its provider hosts, and a Claude Code profile
wants the same shape with `~/.claude` in place of opencode's directories.

Paths use the variables the loader expands: `$CWD`, `$HOME`, `$USERPROFILE`,
`$TEMP`, `$LOCALAPPDATA`, `$APPDATA`, `$JAVA_HOME`, `$SID`. (`$LOCALAPPDATA`/`$APPDATA` were
added on 2026-10-23; before that the samples spelled `AppData/Local` out.
`$JAVA_HOME` was added on 2026-10-25 so `jvm.json` stops naming one JDK version;
it must be set in the environment the supervisor starts in, and is refused
otherwise rather than expanding to nothing.)

These profiles were built from the toolchains installed on this machine and each
one was exercised in a real sandboxed run, not just parsed.

## Windows caveat: `.cmd` and `.bat` entry points

`saife`, `npm`, `npx`, `gradle`, `mvn`, `yarn` and `pnpm` are batch shims on
Windows (`npm.cmd`, `gradle.bat`, ...). The launcher starts the program directly
and does **not** apply `PATHEXT`, so:

```powershell
saife run --profile node --allow-cwd -- npm --version        # fails: file not found
saife run --profile node --allow-cwd -- cmd /c "npm --version"   # works
saife run --profile node --allow-cwd -- npm.cmd --version    # also works
```

Use `cmd /c "..."` (or the explicit extension). This is a known launcher gap, not
a profile restriction.

## `node.json` — Node.js / npm

| access | path | why |
|---|---|---|
| read-write | `$CWD` | the project, `node_modules` |
| read-write | `$LOCALAPPDATA\npm-cache` | npm's content cache |
| read-write | `$APPDATA\npm` | global installs and shims |
| read-only | `$LOCALAPPDATA\nvm` | the Node versions nvm-windows manages |
| read-only | `C:\nvm4w` | the `NVM_SYMLINK` that `node`/`npm` resolve through |
| read-only | `$HOME\.npmrc` | user config |
| network | `registry.npmjs.org`, `registry.npmjs.com`, `nodejs.org` | packages, and nvm version downloads |

Verified: `npm install left-pad` from a scratch project completed and `require`d
the package inside the sandbox (`v24.13.0` resolved through the nvm symlink,
npm `11.6.2`).

The npm cache is 23k objects / ~2 GB. That is fine on the default backend — the
grants are path rules in a kernel policy. On `--backend appcontainer` this path
is **not** fully granted: that backend stops propagating DACLs at 20,000 objects,
which is the `grant propagation ... truncated` warning.

## `jvm.json` — Java, Gradle, Maven

| access | path | why |
|---|---|---|
| read-write | `$CWD` | the project, `build/`, `target/` |
| read-write | `$HOME\.gradle` | Gradle caches, wrapper distributions, daemon logs |
| read-write | `$HOME\.m2` | Maven local repository |
| read-only | `$JAVA_HOME` | the JDK, wherever this machine keeps it |
| network | `repo.maven.apache.org`, `repo1.maven.org`, `plugins.gradle.org`, `services.gradle.org`, `downloads.gradle.org` | dependencies and wrapper downloads |

`$JAVA_HOME` rather than the install path: the grant is the JDK directory itself,
not its parent (`C:\Program Files\Microsoft` also holds `OneDrive`, which must not
be readable), and the profile survives a JDK upgrade. If `JAVA_HOME` is unset the
profile is refused instead of granting an empty path — set it, or write the path
out.

Verified: `javac Hello.java && java Hello` printed `JVM-OK 25.0.4.1`, and
`gradle --version` started with launcher JVM 25.0.4.1.

**Gradle builds do not run under the default backend.** `gradle build` fails with
`Could not connect to the Gradle daemon`: the daemon listens on `127.0.0.1:<port>`
and connects the client over loopback, which the session's egress policy denies
(`WSAEACCES` on `Connect` to `127.0.0.1`; measured in-sandbox). This is the
policy working as designed — proxy-only egress has no loopback exception — not a
missing grant, and `--no-daemon` does not help because Gradle forks a single-use
daemon and connects to it anyway. Options: run the build under
`--backend appcontainer` (elevated, with loopback), or decide an ADR-level change
to permit loopback egress. `javac`/`java` and Maven, which build in-process, are
unaffected.

`~/.m2` does not exist on this machine and Maven is not installed: the profile
carries the paths, but it is unverified until Maven is. Create the directory
first (`mkdir %USERPROFILE%\.m2`) — an allow entry cannot create the root it
grants.

## Default credential-file denies

Several shipped profiles grant a tree RWX because the tool that owns it cannot
run otherwise — `jvm.json` grants `~/.gradle` and `~/.m2`, `node.json` grants
`$APPDATA\npm`, and `opencode.json` (which extends both) inherits all of it.
Those trees also hold credentials. Rather than remove the grants (which would
make the profiles unlaunchable), the sandbox denies the credential FILES
themselves as descendants of the granted directories, on **both backends** and
for **every** profile, whatever the operator grants:

- `~/.gradle/gradle.properties`
- `~/.m2/settings.xml`
- `~/.cargo/credentials.toml`
- `~/.git-credentials`
- `~/.docker/config.json`
- `~/.kube/config`
- `~/.config/gh` (the directory - the deny inherits, so `hosts.yml` inside it
  is covered; the entry stays the `gh` subtree, never `~/.config`)
- `%APPDATA%\NuGet\NuGet.Config`
- `~/.pypirc`

A missing file is skipped silently on the AppContainer backend (the tool is
not installed); the mxc backend lists it as an inert policy entry.

The list is classified: the trees above are `secret` (never exposable - the set
also covers Google Cloud's store, `~/.config/gcloud` and the Windows spelling
`%APPDATA%\gcloud`), the files are `tool-credential` (exposable per session with
`--expose-credential <label>` - `gh`, `kube`, `docker`, `gradle`, `maven`,
`cargo`, `git`, `pypi`, `nuget` - which is loud and audited, and exists because
`gh`/`kubectl`/`docker` cannot run without their credential). `saife credentials
list` shows the set; `%PROGRAMDATA%\saife\deny.d\*.json` adds entries machine-wide
without being able to remove one. See the user guide, section 4.4a. A grant of
one of these files *itself* is refused at session start (the deny names the
file), while a grant of its parent directory still passes — that asymmetry is
what keeps `jvm.json` launchable.

**`~/.npmrc` is deliberately NOT denied.** `node.json` grants it read-only, and
npm must read it to find both the registry URL and the auth token: denying it
breaks every authenticated install. The token in `.npmrc` is therefore a
documented residual — if it must not be reachable, run the session without the
`node`/`opencode` profile or rotate the token out of `.npmrc` (an
unauthenticated registry read is the threat, and a denied `.npmrc` does not
remove the token from the machine).

## `gradle-runner.json` — a session that builds through the runner

**Not in a released build.** The runner lives on `feat/gradle-build-runner`; the
commands named below do not exist in 0.3.x, and this profile is documented so
the shape is reviewable before the code is merged.

| access | path | why |
|---|---|---|
| read-write | `$CWD` | the sources the runner copies **in**, and `build/libs` it copies **back** |
| read-only | `$HOME/.gitconfig` | git's identity, for the commit a build session usually ends with |
| deny | `$HOME/.ssh`, `$HOME/.aws` | the same secrets every other sample denies |
| network | **none** (`block_net: true`) | the build's network is the container's, and the container has none |
| limits | `workloadTimeoutSecs: 7200` | a build session is a long session; the default is 30 min |

What it deliberately does **not** grant: the JDK and `$USERPROFILE/.gradle`. The
image carries the toolchain (the sample project's conventions require Java 25,
and the pinned digest is a JDK 25 image), and the cache volume carries
`~/.gradle` *inside* the container at `/cache`. Granting either on the host
would hand the session back exactly what moving the build out of it was for;
`jvm.json` is the profile that needs both, because it runs Gradle on the host.

### `runner.sync.paths` — what the runner copies in

The sample carries `"runner": { "sync": { "paths": ["."] } }`: `.` is the project root, so
this is the same "copy everything" the runner does when there is no list at all. Name entries
instead to copy a subset, which is what a monorepo with several Gradle projects wants:

| key | value | why |
|---|---|---|
| `runner.sync.paths` | `["."]` here | the default copy allow-list for build requests that name none |

**The list is closed.** The runner copies exactly the entries named - files or directories,
relative to the **project** (never to `$CWD`), a directory meaning its subtree - and adds
nothing on the caller's behalf. So a request that names `apps/payments` must also name what
that project's build reads through the root: `settings.gradle.kts`, every `includeBuild(...)`
composite root (typically `build-logic`), and any version catalogue or `gradle.properties` it
uses. Omit one and the build fails at configuration time naming the missing script - which is
the intended, visible failure; auto-including them would make the copy something the list
does not describe. The built-in skip list (`build/`, `.gradle/`, `.git/` at every level) still
applies inside a listed directory, and to a listed entry itself — naming `build` copies
nothing. An entry that does not exist, climbs out with `..`, is rooted/UNC, or is (or
contains) a link or junction is refused by name rather than half-copied.

Precedence: a request that carries `paths` wins **entirely** (it is not merged with this
list); a request without one inherits this list; with neither, the whole project is copied.

```json
{
  "meta": { "name": "monorepo-subset", "version": "1.0.0", "schema_version": 1 },
  "runner": {
    "sync": {
      "paths": ["settings.gradle.kts", "gradle.properties", "build-logic", "apps/payments"]
    }
  }
}
```

**The runner's `profile` field is not this file.** A build request names
`"profile": "gradle"`, which is one of the runner's own names
(`src/runner/mod.rs::PROFILES`), not a saife profile. This file is the session
posture *around* the runner: what the agent may touch, and that it has no
network at all.

**The one honest gap.** `block_net: true` names **no listener**
(`net::resolve_network_with` returns `NetworkConfig::Blocked`; test
`a_facade_does_not_survive_block_net`), and the runner is reached through the
supervisor's facade, which lives in that listener. So this is the "build-only,
no egress at all" posture. A session that has to *ask* the runner for a build
needs the facade flag rather than `block_net`, and that wiring does not exist
yet (nothing outside `src/runner/` calls `runner::server::spawn` or
`DockerBuilds`). When it lands, the choice between "no listener" and "a listener
with an empty allow-list" belongs to that task, not to a profile.

## `ui.clipboard` - what the workload may do with the clipboard

```json
{ "ui": { "clipboard": "write" } }
```

`none` (the default, and what a profile written before the section gets) denies
both directions. `write` lets the workload replace the clipboard - the half a TUI
needs for its own copy action, and what the shipped `opencode.json` asks for.
`read`/`all` are accepted by the schema and **refused at session start** by the
`mxc` backend: with the job-object restriction lifted, the container token still
cannot open clipboard data (`GetClipboardData` → `ERROR_INVALID_HANDLE 6`), so
the grant would do nothing. `--clipboard <none|read|write|all>` overrides the
file for one run. The terminal's own selection/copy always works — it happens
outside the session.

## `blender-opencode.json` - the `launch` section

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

`launch` carries the options the command line would otherwise repeat for every
run, plus the workload command, so `saife run --profile blender-opencode` is the
whole launch. It is honoured only inside `%USERPROFILE%\.saife\profiles\` (copy
the file there); a `launch` section anywhere else is refused. The plugin (`mcp`)
must be installed under `%USERPROFILE%\.saife\plugins\mcp` and the policy file
the one the plugin expects, so treat this sample as unverified until both exist -
the profile itself only names them. `saife profile show blender-opencode
--expanded` prints the resolved section. `plugin_config` values expand the profile
variables except `$CWD` and `$SID` (both refused there: a host-side config file
must not point at the workspace, and `$SID` has no value at load time).

## `opencode.json` - see the user guide

`opencode` has its own section in `docs/USER-GUIDE.md` (interactive tools); its
profile additionally grants the three AppData state directories, the WinGet tree
read-only (so the executable is found), and its model-catalogue and provider
hosts. Its `launch` section carries `command: ["opencode", "--standalone"]`, so
`saife start` launches it from the operator store without a workload command.

The profile carries one `env` entry:

```json
{ "env": { "OPENCODE_PTY_BIN": "C:\\nonexistent\\opencode-pty.exe" } }
```

`OPENCODE_PTY_BIN` is the environment variable OpenCode uses to locate its
persistent-PTY helper (`opencode-pty`). Inside a saife container the helper's
named pipe lives in the container's object namespace
(`\Sessions\<n>\AppContainerNamedObjects\<sid>\`) while the client's
`WaitNamedPipe` resolves the unqualified `\\.\pipe\<name>`, so a busy instance is
reported as a failed connect. OpenCode then spends two five-second readiness
windows (10–30 s per shell tool call) before falling back to spawning the shell
directly. Pointing the variable at a path that cannot be spawned makes that
failure immediate (a spawn error is not retried), so every shell call runs at the
speed of the command itself. The cost is that OpenCode's *persistent* terminals
are unavailable — which they already are in the container. Remove the entry once
the helper understands container pipe namespaces (see the upstream issue in
`docs/notes/`).
