# FAQ — SAIFE Sandbox

Collected from real debugging/support sessions. Each entry starts from a symptom
a user actually saw, gives the verified cause, and states what to do (and what
NOT to do). New entries go in the same shape; an entry without a verification
record (control run, probe output, audit) is a hypothesis, not a FAQ entry.

Entries are ordered by how likely a user is to hit them.

---

## Why does PowerShell inside the sandbox print "Fehler beim Ausführen des InitializeDefaultDrives-Vorgangs für den Anbieter \"FileSystem\"." at startup?

**Symptom.** A PowerShell command run under the sandbox prints, before any
output, one line like

```
Fehler beim Ausführen des InitializeDefaultDrives-Vorgangs für den Anbieter "FileSystem".
```

(on German-locale hosts; on other locales the message names the same
`InitializeDefaultDrives` operation for the `FileSystem` provider). It recurs on
**every** PowerShell 5.1 (`powershell.exe`) child the session spawns — for
agent CLIs that shell out through PS, that means one line per executed command.
The command itself still succeeds and prints correct output afterwards.

**Verified by A/B probe** (same command, same cwd, in and out of the sandbox):

| Observation | outside the sandbox | inside the sandbox |
|---|---|---|
| PowerShell 5.1 startup | clean | the error line above |
| mapped network drives (`H:`/`M:`/`T:`/`U:` → `\\yggdrasil2\…`) | `ready=True`, volume labels readable | `type=Network ready=False`, volume labels empty, unreadable |
| `Get-PSDrive` | all drives listed | only `C:` remains |
| the command itself (`Get-ChildItem`) | correct output | correct output |

**Cause.** Windows exposes the logon session's mapped network drives to every
process, but the sandbox's container blocks raw SMB egress (network access is
loopback-proxy-only: HTTPS through the local proxy, only for allowlisted or
user-approved hosts — `saife audit show <sid>` records those decisions; no SMB
leaf exists). So the mapped drives are in the drive list but unreachable, and
PowerShell's `FileSystem` provider throws once while inspecting them during
startup, then continues normally. The line is the sandbox's network posture
surfacing through PowerShell's own startup diagnostics.

**Verdict: harmless. Ignore it.**

- It is NOT a failed command, NOT a file-access denial, and NOT evidence of a
  missing grant. The audit trail shows nothing denied.
- Do **not** work around it by granting SMB/UNC access (`\\server\share` paths
  or the WKSS/redirector) — that would open raw network egress and break the
  sandbox's network model. A file that lives on a share should be copied into
  the workspace by the operator, not reached from inside the session.

### Related trivia (do not confuse with the above)

- `Get-ChildItem`/dir listings *of the workspace* failing is a different thing
  — that is a filesystem grant question (`fs_readwrite` in
  `saife audit show <sid>`), and it leaves no trace in the audit when refused.
- PowerShell 7 (`pwsh`) inside the sandbox is its own topic: it may refuse to
  start sandboxed at all depending on host conditions; that phrasing
  (`A specified logon session does not exist (0x80070520)`) is unrelated to
  this entry.

## How do I run Gradle (or a JVM build / local server test) inside the sandbox?

**Short answer: do not run Gradle inside the session.** Its daemon, workers and compiler
daemons talk over loopback, and loopback is closed in both directions inside a session, so
neither a grant nor `--no-daemon` changes the outcome (both measured — see
[below](#why---no-daemon-is-not-the-answer-measured)). Three answers exist, in the order worth
trying them:

| answer | state | cost |
|---|---|---|
| **the runner** — the build runs in a digest-pinned container with **no network**, reached through the supervisor's facade, artifacts synced back | **on `feat/gradle-build-runner`; in no released build** | a container engine (Rancher Desktop / Docker Desktop), the pinned image, and one `saife runner prewarm <project>` |
| **`--backend appcontainer`** | works today | an elevated shell; the session SID is exempted for **all** loopback; its DACL walk truncates at 20 000 objects, which an agent's own state dirs exceed — so a separate, lean build session, not the agent session |
| **build outside the sandbox** (a plain host shell) | always | no containment at all — say so out loud rather than implying the tool did something |

What the runner looks like where it exists: `saife runner status` (cache size, image, slots) and
`saife runner prewarm <project>` (the one step with network) are implemented and were run;
the piece that lets a *session* ask for a build — the facade mount — is not wired yet, so no
`saife run` session builds through it today. Shape, cache rules and the sync's Windows
semantics: [USER-GUIDE §8a](USER-GUIDE.md#8a-building-in-the-sandbox-the-runner). The decision
and its rejected alternatives: [ADR-0006](adr/0006-build-runner.md).

The long answer below is what *inside* the session costs, and it stays because every other JVM
tool hits the same wall.

**Symptom.** A `gradlew.bat build` inside a sandboxed agent session fails with
some combination of:

- `SocketException: Permission denied: getsockopt` connecting to
  `services.gradle.org` (deps never download) — while PowerShell downloads in
  the same session succeed;
- `Could not connect to the Gradle daemon` / a loopback connect that fails with
  access denied (`WSAEACCES` on a `127.0.0.1` probe);
- write access to `~/.gradle` denied (wrapper dists, lock files).

**Cause, per symptom.**

1. *Direct TCP fails.* Sandbox egress is **proxy-only by design** in every
   backend: HTTPS through the local proxy, only for allowlisted or
   user-approved hosts; raw outbound TCP is never grantable. PowerShell worked
   because .NET honors the injected `HTTP_PROXY`/`HTTPS_PROXY` env vars — **the
   JVM ignores them**, so Gradle tried a direct connect. Fix: point the JVM at
   the session proxy via system properties (recipe below); the child can
   derive everything from its own env (`HTTP_PROXY` carries
   `sandbox:<token>@127.0.0.1:<port>`, `SAIFE_PROXY_PORT` is injected too).
2. *Loopback fails.* The Gradle daemon listens on `127.0.0.1` and the client
   connects to it over loopback; `--no-daemon` does NOT avoid this (Gradle
   forks a single-use daemon anyway). Under the default `mxc` backend loopback
   is unreachable by design, so `gradle build` **cannot work under `mxc`**.
   The `appcontainer` backend exempts the session SID for loopback, so the
   daemon (and a Spring Boot server binding `127.0.0.1`, curled from the same
   session) works there — but `appcontainer` network sessions require an
   elevated shell.
3. *`~/.gradle` denied.* A profile grant question: add `$USERPROFILE/.gradle`
   (and the JDK install tree read-only, or bare `java` fails with `0x80070002`
   and reads like "not installed"). The repo's `jvm` sample profile carries
   all of this; `opencode` `extends` it.

**The backend dilemma (measure before choosing).** The two backends price a
grant differently: `mxc` takes ONE path entry per grant, while the
`appcontainer` DACL walk caps at 20 000 objects per grant and truncates with a
warning. On this machine (measured 2026-10-24): an agent session's own state
easily exceeds the cap (`.local/share/opencode` ≈ 24k objects, a tool cache
≈ 20k), while the `jvm` grants are cheap (`.gradle` ≈ 11k, JDK tree ≈ 600,
`.m2` empty). Consequence: **an opencode session under `appcontainer` is not
viable** (its own grants truncate), but a **separate, lean session for the
build** is:

- agent/edit session: default backend (`mxc`), unelevated — Java file work,
  `javac`/`java`, and Maven (in-process, no daemon) all work there;
  `gradlew build` and server bind-and-curl tests do not.
- build/test session: elevated, `--backend appcontainer`, profile `jvm`,
  started at the **project root**.

**Procedure (build session; verified mechanism-by-mechanism, not yet run
end-to-end — treat as the working recipe until a green run):**

```powershell
# elevated PowerShell, project root:
saife run --profile jvm --backend appcontainer -- powershell.exe -NoProfile -File _gradle-inside.ps1
```

`_gradle-inside.ps1`:

```powershell
$u  = [Uri]$env:HTTP_PROXY
# PS 5.1 quirk: Uri.UserName/.Password are EMPTY even with userinfo present.
$sandbox, $token = ($u.UserInfo -split ':', 2)
$env:GRADLE_OPTS = "-Dhttps.proxyHost=$($u.Host) -Dhttps.proxyPort=$($u.Port) " +
                   "-Dhttp.proxyHost=$($u.Host) -Dhttp.proxyPort=$($u.Port) " +
                   "-Dhttps.proxyUser=$sandbox -Dhttps.proxyPassword=$token " +
                   "-Dhttp.proxyUser=$sandbox -Dhttp.proxyPassword=$token"
.\gradlew.bat build
# server tests work in the same session: loopback is exempted for it
```

Two PowerShell 5.1 traps this recipe avoids: `[Uri].UserName`/`.Password`
return empty strings even when the URL carries userinfo (parse
`[Uri].UserInfo` instead), and `$ErrorActionPreference='Stop'` turns a
redirected native-stderr stream (`java -version 2>&1`) into a terminating
`NativeCommandError` — redirect inside `cmd /c` if you must capture it.

Verify with `saife audit show <sid>`: `CONNECT … allowed` leaves for
`services.gradle.org`, `plugins.gradle.org`, `repo.maven.apache.org`
(`downloads.gradle.org`, `repo1.maven.org` as needed).

**Do NOT:**

- ask for "outbound TCP/443 from any process" or "allow loopback" as a grant —
  the first does not exist (egress is proxy-only), the second is a backend
  design constraint, not a profile setting;
- expect `--no-daemon` to fix the daemon connect;
- widen the profile to `$HOME` to silence grant errors — narrow grants plus the
  secret-dir denies are the point;
- run the build inside the agent session on `appcontainer` — the agent's own
  state dirs exceed the 20k-object grant cap before Gradle is even involved.

### Why `--no-daemon` is not the answer (measured)

**Measured, not assumed.** The current Gradle docs claim that with
`org.gradle.daemon=false` *and* the client JVM's args matching
`org.gradle.jvmargs` the daemon is skipped entirely and the build runs in the
client JVM. On Gradle 9.2.0 under `mxc` we tried four configurations (plain
`--no-daemon`; `daemon=false` + `GRADLE_OPTS` args matching the default
daemonOpts; `daemon=false` + `org.gradle.jvmargs` mirrored in
`gradle.properties` with the proxy props moved out of `GRADLE_OPTS` so they
could not break the equality; the same mirrored into `JAVA_OPTS` as well). All
four still forked a single-use daemon and died with `Could not connect to the
Gradle daemon` at the refused loopback. Until the in-client path can actually
be triggered, treat **any Gradle build under `mxc` as impossible**. The
daemon-free path stays a design question: F-6 (a WFP callout driver, per-port)
inside the session, or the runner outside it — the short answer at the top of
the Gradle entry.

## Why does `mvn` fail with "SocketException: Permission denied: getsockopt" when the hosts are allow-listed?

**Symptom.** `mvn` (and `gradlew`, before its daemon stage) dies with
`SocketException: Permission denied: getsockopt` on an allow-listed host, while
PowerShell in the same session downloads from that host without trouble.

**Cause: the JVM ignores the proxy environment, and the wrapper's own
downloader ignores the proxy credentials.**

Java ignores the injected `HTTP_PROXY`/`HTTPS_PROXY` env vars entirely, so the
build tool tries a direct connect — the error reads like a missing grant and is
not one. It has to be pointed at the session proxy explicitly, and the session
env carries everything needed to do it:

```powershell
$u = [Uri]$env:HTTP_PROXY                      # http://sandbox:<token>@127.0.0.1:<port>
$sandbox, $token = ($u.UserInfo -split ':', 2) # PS 5.1: [Uri].UserName/.Password are EMPTY
$env:GRADLE_OPTS = "-Dhttps.proxyHost=$($u.Host) -Dhttps.proxyPort=$($u.Port) " +
                   "-Dhttp.proxyHost=$($u.Host) -Dhttp.proxyPort=$($u.Port) " +
                   "-Dhttps.proxyUser=$sandbox -Dhttps.proxyPassword=$token " +
                   "-Dhttp.proxyUser=$sandbox -Dhttp.proxyPassword=$token"
```

Verified on Gradle 9.2.0 (2026-10-24): with these props the wrapper reached the
proxy and was **challenged 407** — but never authenticated, because the
dist-download step of the wrapper uses plain `HttpURLConnection`, which ignores
`proxyUser`/`proxyPassword` (those properties are read by Gradle's OWN build
client, not by Java's URL stack). The proxy turned the session into a
`workload_cannot_authenticate` guardrail refusal. Consequence: bootstrap the
wrapper distribution OUTSIDE the sandbox first (`gradlew.bat --version` once on
the host so `~/.gradle/wrapper/dists` holds the unpacked dist); the in-sandbox
wrapper then never downloads, and dependency resolution rides Gradle's own
client, which honors the properties.

Verify via the audit (`saife audit show <sid>`): `CONNECT … allow` leaves for
`services.gradle.org` + `downloads.gradle.org` (wrapper dist) and
`plugins.gradle.org` + `repo.maven.apache.org` (dependency resolution). A
`workload_cannot_authenticate` guardrail line means a client stack reached the
proxy but answered no credential — the 407 story above, not a deny rule.

## Do I need to clean up grants after a crash (or regularly)?

**Short answer: no schedule needed — but know the one residue that does
accumulate.**

**Filesystem grants (AppContainer DACLs) are self-healing.** Every session ACE
the supervisor writes is journaled to
`%LOCALAPPDATA%\saife\dacl-restore\<runid>.jsonl`, whose header carries the
supervisor's pid AND its process-creation time (so PID reuse cannot make a dead
owner look alive). Normal teardown restores the host DACLs *before* deleting
the journal. If the supervisor is killed or crashes, the next `saife run`
reaps the orphans before it touches any DACL itself: for every journal whose
owner is no longer alive it re-applies (restores) the recorded entries and
deletes the journal; unparseable journals are quarantined as `*.jsonl.corrupt`,
never silently dropped (`src/sandbox/dacl_journal.rs::recover_orphans`).

Practical consequences:

- A crash costs nothing as long as you start another sandbox session at some
  point — recovery rides along. Only if saife is never started again do stale
  ACEs linger on the paths the crashed session had granted.
- Check after a crash: `icacls <granted-path> | findstr S-1-15-2` — a session
  SID that matches no live `saife` process is residue. A belt-and-braces
  sweep exists (`tests/Clear-HostTestArtifacts.ps1`; some paths need
  elevation — it names them instead of failing silently), and
  `maintenance/cleanup-session-aces.ps1` handles the kernel-written session ACEs
  that `icacls /findsid` cannot match.
- Live sessions look identical to residue: an ACE belongs to a live session
  while its supervisor (and the journal) exists. Two `saife` processes in
  `Get-Process` mean two sessions' ACEs are LEGITIMATELY on disk — do not
  strip ACEs while a session is running; you would break its containment
  grants mid-run.

**Loopback exemptions do accumulate.** `register_loopback` adds the session's
AppContainer SID to the machine's loopback-exemption list
(`NetworkIsolationSetAppContainerConfig`) and nothing deregisters it at
teardown — the API has no per-run removal and the exemption is all-or-nothing
per SID. Each `--backend appcontainer` network session therefore leaves one
exemption behind. A dead session's random SID is not reused, so the residue
does not grant anything to new processes, but it is real machine state: audit
it with `CheckNetIsolation LoopbackExempt -s` and treat a growing list as
cleanup debt (no shipped sweeper yet).

**What needs NO cleanup:** the audit trail (`%LOCALAPPDATA%\saife\audit`,
`.root`/`.sig`/`.ndjson` per session) is evidence by design and is never
pruned by saife; journals are deleted after successful restore; `mxc` sessions
write no host ACLs at all (only `%TEMP%` scratch dirs).

## Why did my session just end with "workload_budget_exceeded"?

```
[saife] mxc: session ended at its deadline (1980000 ms = prompt 60 s + workload 1800 s + slack 120 s) - reason workload_budget_exceeded
```

**This is the session budget expiring by design, not a crash.** Every session
has a hard deadline built from three terms:

| term | default | what it covers |
|---|---|---|
| prompt | 60 s | how long an unlisted host's permission prompt may wait |
| workload | 1800 s (30 min) | the container's own budget for the workload |
| slack | 120 s | teardown/recovery head-room on top |

Total ≈ 33 minutes. A long build, a downloaded dependency graph, or a
long-running agent session can legitimately spend the workload term, and the
supervisor then kills the container and reports which term ran the clock out
(the `reason` token, here `workload_budget_exceeded`). The process exit code is
**124** (`EXIT_TIMEOUT`), deliberately distinct from a refused session and from
the child's own exit code — a script can tell "my command failed" from "saife
ended it at its budget".

The session still seals its audit chain and prints the guardrail proof line
(`accepted=` / `tunnels=` are the egress counters — `accepted=3 tunnels=0` just
means three authenticated proxy requests, zero completed tunnels; it is not an
error).

**Raise the workload term in the profile** (top-level `limits` section, cap
7 days = 604800):

```json
{
  "network": {
    "block_net": false,
    "profile": "developer",
    "allow_domain": ["..."]
  },
  "limits": {
    "promptTimeoutSecs": 60,
    "workloadTimeoutSecs": 14400
  }
}
```

`workloadTimeoutSecs` is validated `1..=604800` and `promptTimeoutSecs`
`0..=604800` (`0` still means "instant deny"); an out-of-range value falls back to
the default (30 min / 60 s) with a warning line,
so check the resolved value with `saife profile show <name> --expanded` (it
prints them under `limits`). Both keys were `network.*` until 2026-10-25 and that
location is **refused** now, so an installed or copied old profile fails with
`unknown field `workloadTimeoutSecs`` plus a hint naming `limits`.

There is no CLI flag for it — profile only, and like every grant it belongs in
BOTH the installed profile (`%USERPROFILE%\.saife\profiles\`) and the repo
sample (`profiles/`).

## Why is a session in my home directory refused ("writable grant … contains the launcher")?

```
[saife] mxc: writable grant "C:\\Users\\marku" contains the launcher "C:\\Users\\marku\\AppData\\Local\\Programs\\saife\\saife-launch.exe": the launcher runs on the host at the next launch, so a workload that can replace it is scheduling code to run with the supervisor's rights. Narrow the grant.
```

**Why (the short reason):** the `mxc` backend starts the container through
`saife-launch.exe`, which sits beside the supervisor — and that launcher is
executed **on the host at the NEXT launch** (it is what carries `NO_PROXY` /
`SAIFE_PROXY_PORT` into the child). A writable grant that contains it therefore
lets the workload swap the binary and get its own code run with the
supervisor's rights next time. So a grant covering your home directory (which
contains `AppData\Local\Programs\saife\`) — or any ancestor of it, e.g.
`C:\Users` — is refused **before the child starts**: no container is created,
no audit session is opened for it at all (no new file under
`%LOCALAPPDATA%\saife\audit`, not even a `SESSION_START` root), and the exit
code is **2** (a refusal, deliberately distinct from the workload's own exit
code and from the 124 deadline kill). This is a designed refusal, not a bug.
Measured on the installed build and on a clean `target/release` build.

**What to do:** run in the project directory (the workspace is granted anyway),
or grant the specific directories the workload needs (`--allow <path>`) instead
of `$HOME`. Do not try to work around it by moving the launcher: the refusal
follows the launcher's location. Note it is an `mxc`-backend rule — the
`appcontainer` backend has no host-side launcher wrapper.

### The same refusal hits the BUILD TREE (and no flag narrows it)

```powershell
cd target\release
.\saife.exe run --allow-cwd -- cmd /c echo hello
[saife] mxc: writable grant "...\target\release" contains the launcher
        "...\target\release\saife-launch.exe": ...
```

The workspace is **always** a writable grant - `filesystem_policy` seeds the
request with `readwrite_paths = [cwd]` before any operator grant is added - so
when the current directory *is* the one holding `saife-launch.exe`, the refusal
is unavoidable by flags: `--allow-cwd`, `--read-only .` and `--allow .:read` all
still produce it (measured). The build output directory can never be a sandbox
workspace; that is the rule, not a missing switch.

Invoke the freshly built binary by absolute path **from a project directory**:

```powershell
cd C:\work\project
& C:\Users\<you>\projekte\saife\target\release\saife.exe run --allow-cwd -- cmd /c echo hello
```

## Why does `mxc` refuse with "the probe … reported no tier" on my other machine?

```
[saife] mxc: guardrail 2: this session requires tier `base-container`, but the probe of the exact request
reported no tier (tier_source `unavailable`) — refused before launch, so the workload never ran
  What to do: this host's MXC probe named no dispatcheable tier, …
```

**Why:** guardrail 2 requires the tier the session actually dispatches to, and that
tier is *probed per request* — never inferred from the OS build number. On a host
where the probe names no tier (`tier_source unavailable`), no session can dispatch,
so the launch is refused before the child exists. That is fail-closed by design:
a tier that cannot be shown is treated as not met.

**Check the host before running:** `saife setup --check-only` now prints the same
probe on a representative base request:

| line reads | meaning |
|---|---|
| `base-container (tier_source \`probe\`, needs_dacl_augmentation=false)` | sessions should dispatch normally |
| `appcontainer-dacl (tier_source \`probe\`, needs_dacl_augmentation=true) — NOT the tier this session requires (\`base-container\`): saife run will refuse here; use --backend appcontainer` | the probe reached the DEGRADED tier: guardrail 2 refuses it by design (build 26100 behaved exactly like this) |
| `no tier reported (tier_source \`unavailable\`) — the mxc backend refuses at launch on this host; use --backend appcontainer` | `mxc` cannot run here |
| `probe failed: …` | the SDK probe itself errored — the message is the diagnosis |
| `not built in: this binary has no \`mxc\` backend` | built with `--no-default-features`; sessions use appcontainer |

The setup probe uses a representative base request, so a tier named there is not a
guarantee for a request with unusual policy — the run probes its own exact request
and that verdict is the one that counts. **On an unsupported host, use
`--backend appcontainer`** (it needs no MXC tier) or run on a supported build.

## How do I know whether an agent is runnable under saife?

`saife setup --check-only` prints a `Harnesses (launch readiness)` section:

| line reads | meaning |
|---|---|
| `runnable — … (bare name resolves)` | the executable is visible and its directory is on `PATH`; `-- opencode` works |
| `runnable by path only — … (its directory is not on PATH)` | the executable is visible, but a bare name will not resolve; use the absolute path, which the line already shows |
| `shim only — … is a shell shim, not a PE image` | an npm `.cmd`/`.ps1` was found; saife starts a PE image with no shell, so install the native build or run `cmd /c "<shim>"` |
| `installed — … but the profile does not grant it` | add a read-only grant for the named directory (or pass `--allow <dir>:read` to the run) |
| `no profile <name> in …` | the profile store holds no file for that harness. `opencode` ships one — copy `profiles\opencode.json` there; `claude-code` ships none, so author it |
| `profile <name> could not be loaded: …` | the file is there and the loader refused it; the cause is in the line. Fix it or replace it — recreating a working file discards the grants it carries |
| `not detected` | nothing was found; the line names the official channel |

`--require <id>` (repeatable; ids `opencode` and `claude`) makes `setup` exit nonzero after
the report when a named harness is not runnable — useful for unattended setup and CI. The
check is read-only: it installs nothing, touches no network, and starts no workload.

Two things the report does **not** know. It reads the resolved profile, so a grant passed per
invocation (`--allow`, `--allow-cwd`) is invisible to it: a session started with the right
`--allow` can work while the report still says the harness is not granted. And `--require claude`
cannot pass on a fresh machine, because this build ships no `claude-code` profile — the report
tells you to author one before it can be granted.

## `install.ps1` fails with "An Application Control policy has blocked this file"

**Symptom** (from the installer's self-check or the version probe):

```
Program 'saife.exe' failed to run: An Application Control policy has blocked this file
```

**Cause:** the host enforces an application-control policy — **Smart App Control**,
**AppLocker** or **WDAC** — and saife ships **unsigned**. Those policies commonly
block unsigned executables from *user-writable* paths (`%TEMP%`, `%LOCALAPPDATA%`),
which is exactly where a fresh download and a per-user install live. The download
itself is fine: in the reporter's own transcript the SHA256 matched and the
archive extracted before the execute failed.

**Diagnose on the machine** — start with the Code Integrity events; they name the
policy that blocked it. `Win32_DeviceGuard` is NOT reliable for this: on some
builds it answers `Invalid class` (0x80041010) and tells you nothing.

```powershell
# WHICH policy blocked it — 3033/3077 carry the policy id
Get-WinEvent -LogName 'Microsoft-Windows-CodeIntegrity/Operational' -MaxEvents 60 |
  Where-Object { $_.Id -in 3033,3077 } | Select-Object -First 4 |
  ForEach-Object { "--- $($_.TimeCreated) Id=$($_.Id)"; $_.Message }

# Smart App Control: 0 = off, 1 = on, 2 = evaluation
(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -ErrorAction SilentlyContinue).VerifiedAndReputablePolicyState

# AppLocker — "<AppLockerPolicy Version="1" />" means NO rules, so AppLocker is not the cause
Get-AppLockerPolicy -Effective -Xml

# active Code Integrity policies — presence alone is normal (system policies are often
# present in audit mode), so read the events above rather than the file list
Get-ChildItem 'C:\Windows\System32\CodeIntegrity\CiPolicies\Active' -ErrorAction SilentlyContinue
```

**Options:**
1. Allow the install directory (or the binary) in the AppLocker/WDAC policy — needs an admin.
2. Sign the release with a code-signing certificate — the durable, product-level fix.
3. Install on a host without that policy.

### Confirmed case: Smart App Control (measured 2026-10-26)

On the reporting machine the answer was unambiguous:

```
(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy').VerifiedAndReputablePolicyState   ->  1   # SAC is ON
Get-AppLockerPolicy -Effective -Xml                                                                    ->  <AppLockerPolicy Version="1" />  # no rules
CodeIntegrity event 3077: ... powershell.exe attempted to load ...\Programs\saife\saife.exe
  that did not meet the Enterprise signing level requirements ... (Policy ID:{0283ac0f-...})
```

`1` means **Smart App Control is on**, and SAC refuses **unsigned** binaries on
every path — there is no per-file allow list to add, and the `3033/3077` pairing
(the `3077` carries the policy id) is its standard signature. Note the policy file
`{0283AC0F-…}.cip` is also present on hosts where SAC is off (there it audits), so
the **state value**, not the file list, is what decides.

Consequences worth stating plainly:

- SAC cannot be satisfied by a **self-signed** certificate; passing it needs a
  trusted publisher (and even then, reputation matters).
- Turning SAC **off** is one-way: re-enabling requires resetting/reinstalling
  Windows. Treat it as a machine-owner decision, not an installer flag.
- Until the release is signed, a SAC-on host cannot run saife at all —
  path tricks, copying elsewhere, or running elevated do not help.

The installer now warns about this **before** downloading (it reads the same
registry value), and the blocked-execution message repeats the diagnosis.

**The installer's own behaviour** (after the fix this entry documents): a refused
execution is reported as a host condition with the diagnosis and those options, not
as a PowerShell stack trace.
Because `%TEMP%` is blocked more often than a real install path, the version probe
falls back to the **installed** copy; if *that* copy is refused too, the files stay
copied, nothing is added to the user Path, and the exit code is 1.

<!-- NEXT FAQ ENTRY GOES HERE -->

## Why does `saife-launch` say "failed to start `<cmd>`: 0x80070002" for a command that works outside?

`0x80070002` is `ERROR_FILE_NOT_FOUND` from `CreateProcess`. Bare names are resolved the way
Windows resolves them - by walking `PATH` - and a `PATH` directory the session may not **read**
is skipped silently, so a missing grant is reported as a missing file:

```
PS> saife run --profile opencode -- opencode
saife-launch: failed to start `opencode`: Das System kann die angegebene Datei nicht finden. (0x80070002)
```

Measured cause (2026-11-03): `opencode.exe` lives in `C:\Users\<you>\.local\bin`, that
directory is on the session `PATH` (the child inherits it unchanged), but the profile granted no
access to it. Inside the session, `Test-Path "$env:USERPROFILE\.local\bin\opencode.exe"`
returned **Access denied** and `cmd /c where opencode` found nothing - the file was there the
whole time.

The fix is a read grant on the directory holding the executable:

```json
{ "filesystem": { "read_only": ["$HOME/.local/bin"] } }
```

`read_only` grants `RX` (read + execute), so the image can be launched but not replaced - which
is exactly what an install directory needs. One-line diagnosis inside the session:

```powershell
saife run --profile <p> -- powershell -NoProfile -Command 'Test-Path "$env:USERPROFILE\.local\bin\mycmd.exe"'
```

*Access denied* means a missing grant, not a missing file. Do not "fix" it by adding the
directory to writable `allow`: a workload that can replace the binary it is running from is the
same hazard the launcher rule refuses.

Python via `uv` reports the same failure in different words: the `python.exe` shim in
`$HOME/.local/bin` starts (it has RX) and then fails with
`uv trampoline failed to spawn Python child process ... permission denied (os error 5)` —
the uv-managed interpreter in `%APPDATA%\uv\python` is unreadable. The fix is the same class:
`"read_only": ["$APPDATA/uv"]` (measured: `python --version` fails without the grant, works
with it).

## Why does opencode v2 hang in the sandbox - even with `--standalone`?

opencode v2 is a **thin client plus a local HTTP server**: the server owns sessions,
configuration, tools and permissions, and every client speaks to it over `127.0.0.1`.
Under the `mxc` backend loopback is denied by design, so the client can never reach its
own server and the command hangs instead of failing loudly:

```
PS> saife run --profile opencode -- opencode
Starting background server...
                                    (hangs; nothing further)
PS> saife run --profile opencode -- opencode run --standalone "Reply with OK"
                                    (also hangs - still a local server)
```

Measured (2026-11-04), same connect probe in and out of a session:

```
inside mxc : WSAEACCES 10013 - "Zugriff ... auf Grund der Zugriffsrechte ... unzulaessig"
outside    : WSAECONNREFUSED    - a normal closed port
```

That contrast is the whole diagnosis: the socket is refused by POLICY inside, and merely
closed outside. It is the same class as the Gradle daemon - client and server are two
processes, and their channel is loopback.

What does **not** help: `--standalone` (it means "private server", not "no server"),
`opencode service set disabled true` (it stops the SHARED service; a standalone run still
starts its own), `--server http://localhost:4096` (same loopback), and any grant.

What does: **`--allow-host-loopback` on the default mxc backend** (ADR-0007). The session's
loopback is then open, so the v2 server and its client meet on `127.0.0.1` inside the session:

```powershell
saife run --profile opencode --allow-host-loopback -- opencode
```

The flag is an accepted downgrade, not a grant: loopback is open UNSCOPED (the substrate has no
per-port form), so the workload can reach every loopback service on the host - databases, a dev
server, Ollama - and loopback traffic crosses no decision point. The startup warning says so, and
the session's audit leaf records `loopback: open-unscoped`. What does not change: internet egress
still passes the proxy and its allow-list, direct egress stays kernel-denied, and the host still
cannot reach a listener inside the session.

The fallback is the appcontainer backend from an elevated shell (the loopback exemption registers
automatically) - strictly weaker than the flag on every network axis, and it needs elevation:

```powershell
saife run --profile opencode --backend appcontainer -- opencode
```

Unelevated, `appcontainer` prints `warning: loopback exemption failed ... Re-run 'saife run'
as administrator (loopback is registered automatically when elevated)`, and the workload hits
the same denial. If neither is acceptable, run opencode outside the sandbox and keep the
sandbox for workloads that do not need a local server (`--block-net` gives those the strongest
posture).

The generalisation matters more than the tool: **any** client + local-server architecture
(LSP servers, dev servers, Testcontainers) needs loopback, and the same flag provides it - with
the same accepted downgrade. Two exceptions worth naming:

- **Gradle: prefer `--runner`** (ADR-0006) over `--allow-host-loopback`. The runner exists for
  exactly this case and buys more than loopback does: a pinned JDK/Gradle toolchain from the
  image, a warm cache volume that survives across sessions (`saife runner prewarm`), and a
  declared-operations facade instead of an open loopback. Use the flag for tools like opencode;
  use the runner for builds.
- `--block-net` and `--allow-host-loopback` are mutually exclusive: a session with no proxy has
  no network session whose loopback could be opened, and `saife run` refuses the combination.

## How do I stop retyping the same long `saife run` line?

**Symptom.** Every launch repeats the same five options:

```powershell
saife run --profile opencode --plugin mcp `
  --plugin-config mcp.policy_file=%USERPROFILE%\.saife\mcp\blender-mcp.json `
  --allow-host-loopback -- opencode --standalone
```

**Fix.** Put the launch into the profile's `launch` section. The profile lives in
`%USERPROFILE%\.saife\profiles\`, the section names the plugin, its policy
file, the option and the command:

```json
{
  "meta": { "name": "blender-opencode", "version": "1.0.0", "schema_version": 1 },
  "extends": ["opencode"],
  "launch": {
    "command": ["opencode", "--standalone"],
    "plugins": ["mcp"],
    "plugin_config": { "mcp": { "policy_file": "$USERPROFILE/.saife/mcp/blender-mcp.json" } },
    "allow_host_loopback": true
  }
}
```

and the whole launch is:

```powershell
saife run --profile blender-opencode
```

What to know before you move options there:

- **The `launch` section works only inside `%USERPROFILE%\.saife\profiles\`.**
  A profile at any other path — a sample in a repository, a file in a clone —
  that carries one is refused with `launch section in <path> is refused: a
  launch section is honoured only inside ...`. That is deliberate: a cloned
  repository must not gain host-side plugin code or wider reach by being
  launched. Copy the file into the store, or keep the options on the command
  line.
- **The command line still wins.** `--plugin` appends, `--plugin-config` for
  the same key replaces the profile value, a boolean flag ORs with the profile,
  and words after `--` replace `launch.command` whole.
- **`--expose-credential`, `--plugin-dir` and `--backend` stay on the command
  line** — an exposure is a loud per-session decision, and the other two
  describe host code and host state.
- **`plugin_config` values refuse `$CWD` and `$SID`.** The value names a file the
  plugin sidecar reads on the host; `$CWD` is the workspace the workload can
  write, and `$SID` has no value when a profile loads. Use `$USERPROFILE`,
  `$LOCALAPPDATA`, ... or an absolute path.
- **`saife profile show <name> --expanded`** prints the resolved launch section
  (expanded variables, merged `extends`) before a session starts. An unknown
  key fails there with the message you would see at run time; a missing
  `launch.command` prints as `"command": null` and is refused when the session
  starts (exit 2).
- The session's audit root records `launch_profile: <name>` when the profile
  supplied a launch option, so `saife audit show <sid> --json` tells a stored
  launch from a typed command line.

Details and the merge rules across `extends`: `docs/USER-GUIDE.md` §5.0a.

## How do I isolate opencode sessions for different clients or projects?

**Symptom.** Two `saife run --profile opencode` sessions share one SQLite
session database. A session for client A can read client B's conversations,
prompt history and cached tool output.

**Cause.** `profiles/opencode.json` grants read-write access to
`$HOME/.local/share/opencode` and `$HOME/.local/state/opencode`. The session
database `opencode.db` lives in the first directory; `prompt-history.jsonl` and
`service.json` live in the second. A new sandbox SID scopes the container, not
those host paths. Both sessions open the same host database.

**Fix.** Give each client scope its own profile and its own XDG roots. XDG means
the base-directory variables that OpenCode reads. OpenCode appends `opencode` to
each XDG value. Set the four variables to directories under one client root,
grant those directories in `filesystem.allow`, and omit `extends`:

```json
{
  "meta": { "name": "opencode-client-a", "version": "1.0.0", "schema_version": 1 },
  "filesystem": {
    "allow": [
      "C:/Users/you/AppData/Local/saife-workspaces/client-a/data",
      "C:/Users/you/AppData/Local/saife-workspaces/client-a/state",
      "C:/Users/you/AppData/Local/saife-workspaces/client-a/config",
      "C:/Users/you/AppData/Local/saife-workspaces/client-a/cache"
    ],
    "read_only": [
      "$HOME/.local/bin",
      "$LOCALAPPDATA/Microsoft/WinGet",
      "$HOME/.gitconfig"
    ]
  },
  "network": {
    "block_net": false,
    "profile": "developer",
    "allow_domain": ["*.trustedtokens.eu"]
  },
  "env": {
    "XDG_DATA_HOME": "C:\\Users\\you\\AppData\\Local\\saife-workspaces\\client-a\\data",
    "XDG_STATE_HOME": "C:\\Users\\you\\AppData\\Local\\saife-workspaces\\client-a\\state",
    "XDG_CONFIG_HOME": "C:\\Users\\you\\AppData\\Local\\saife-workspaces\\client-a\\config",
    "XDG_CACHE_HOME": "C:\\Users\\you\\AppData\\Local\\saife-workspaces\\client-a\\cache",
    "OPENCODE_PTY_BIN": "C:\\nonexistent\\opencode-pty.exe"
  },
  "ui": { "clipboard": "write" }
}
```

Create the four directories before the first run; an allow entry cannot create
the root it grants. Save the file as
`%USERPROFILE%\.saife\profiles\opencode-client-a.json`. Copy your shared
`~/.config/opencode` files into `...\client-a\config\opencode` if that client
needs the same skills, agents or plugins. Then launch with loopback open:

```powershell
saife run --profile opencode-client-a --allow-host-loopback -- opencode
```

Loopback is needed by the opencode v2 local server; see the entry above. To
check the effective database path inside a session, run
`opencode debug paths db`.

**What NOT to do.**

- **Do not set the XDG variables while keeping the shared grants.** Environment
  variables only tell OpenCode where to write. The filesystem grant is the
  barrier. With the old grant present, the workload can still open
  `C:\Users\you\.local\share\opencode\opencode.db` by path.
- **Do not use `"extends": ["opencode"]` on an isolated profile.** `extends`
  concatenates `filesystem.allow`, so the shared data and state directories stay
  granted. Write the isolated profile as a standalone file (or extend a base
  that does not grant them).
- **Do not put the client root inside `~/.saife` or `%LOCALAPPDATA%\saife`.**
  SAIFE always denies both trees to workloads (`saife credentials list`).
- **Do not reuse one client root for two clients.** `auth.json`,
  `account.json` and the database credential rows live inside the XDG data root.
  A fresh root starts logged out; put that client's own credentials in it.

**Verified on host** (opencode v2.2.5, SAIFE with `env` profile support; probe
root `%LOCALAPPDATA%\Temp\saife-xdg-probe`, `--block-net`):

| Command | Result |
|---|---|
| `opencode debug paths db` outside a session | `C:\Users\marku\.local\share\opencode\opencode.db` |
| `opencode debug paths db` inside the isolated profile | `C:\Users\marku\AppData\Local\Temp\saife-xdg-probe\data\opencode\opencode.db` |
| `opencode debug paths state` inside | `C:\Users\marku\AppData\Local\Temp\saife-xdg-probe\state\opencode` |
| `opencode debug paths config` inside | `C:\Users\marku\AppData\Local\Temp\saife-xdg-probe\config\opencode` |
| `if exist C:\Users\marku\.local\share\opencode\opencode.db` inside | `SHARED-HIDDEN` |

The probe only checks path resolution and file access. It does not start an
interactive opencode server; the loopback flag above comes from the earlier
opencode entry.

**Current limit.** Profile `env` values are literal, so `$SID` does not expand
there. You can isolate per client scope by writing one profile per scope. A
separate root for every single `saife run`, chosen automatically, needs `$SID`
substitution in `env` and grants; that is not in this build.
## Why does opencode's `grep`/`glob` hang inside the sandbox on Windows?

Symptom: the model call succeeds, but the first broad `grep` or `glob` tool call stays
`running` forever (an interrupt records `Tool execution interrupted: grep`), so the
session looks stuck after the first LLM response. Narrow searches finish normally.

Cause: when a grep/glob result is truncated or times out, opencode kills the still-running
`rg.exe` with `cmd /d /s /c "taskkill /pid <pid> /T /F"` through a `child_process.exec`
pipe that is never closed. Inside the `mxc` BaseContainer tier `taskkill` cannot work at
all: with stdin on an open pipe it waits at a credential prompt forever, and with stdin at
NUL it fails at once with rc=1. It cannot terminate even a child the same session
started. The AppContainer backend was measured without the hang.

Fix: every `mxc` session writes `taskkill.cmd` into `<cwd>\.sandbox\<sid>\bin\` and
puts that directory first on the session PATH. The shim calls the real `taskkill.exe` with
stdin from NUL and returns the tool's own exit code (plus one `[saife]` line on stderr
saying why). The call fails in milliseconds, and opencode falls back to its own
`proc.kill()` (`TerminateProcess`), which works in the session. The tree is removed when
the session ends and `.sandbox/` is in `.gitignore`, so nothing appears in the repository.

Limits: the tree kill (`/T`) does not work in the tier; only the direct child dies, through
the caller's fallback. The shim is `taskkill.cmd`, so shell command resolution finds it
(`cmd`, PowerShell). A caller that names `C:\Windows\System32\taskkill.exe` by absolute
path, or starts `taskkill` without a shell (`CreateProcessW` ignores `.cmd`), bypasses the
shim and can still block at the credential prompt. The shim is a compatibility aid inside
the workspace grant, not a containment boundary.

Upstream: opencode issue #73753 and fix PR #73814 make opencode stop depending on
`taskkill`; the shim stays useful for every other `taskkill` caller and is inert for
opencode once that release ships. Measurements, limits and the design are in
`docs/plans/2026-12-24-mxc-taskkill-shim.md`.

