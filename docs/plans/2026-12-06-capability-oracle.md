# Capability oracle — a facade mount that answers "may I?" (Implementation Plan)

> **Status:** S-1, S-2 and S-3 are implemented. §11 records the decisions that
> changed once the code met the tree - each was a plan line the tree disproved, and
> they are listed rather than quietly edited away.

**Goal:** any tool running inside a session (an agent, a build shim, a script) can ask
the supervisor what the policy says about one concrete operation, and gets an answer
in a stable shape. The answer is cheapest at the moment of use, not at session start:
no snapshot to fetch, no snapshot to go stale.

**Non-goals (chosen deliberately):**

- No directory walk, no `find`-style enumeration of what is readable or writable.
- No list of denied paths, ever. Denials are reported as a **class**, never a name.
- No enforcement authority. The OS verdict wins; the oracle describes the rules.
- No oracle on an `appcontainer` session under `--block-net`: that backend registers
  the loopback exemption only for a non-blocked run, so a listener there would bind a
  port the workload cannot reach. `--backend mxc` serves the mount in every posture.

---

## 1. Why a facade mount and not a file in the session

A snapshot file has three defects a live query does not: it is wrong the moment the
operator changes anything, it is copied into the agent's transcript wholesale, and it
must be kept readable by a grant that widens the session.

The facade gives the same reach with none of that. Measured properties of the existing
machinery, from this tree:

| property | where it comes from |
|---|---|
| the request is an ordinary proxy request, audited like any other | `src/net/proxy.rs` |
| only declared `(method, path)` pairs are relayed; the rest is `403 facade_operation_not_declared` | `facade_action` |
| the mount token is **injected by the supervisor**, so no client holds a credential | `src/net/proxy.rs:3485` (`X-Facade-Token`) |
| an undeclared mount is `404`, so the registry is closed by default | `src/plugin/mod.rs` |
| a `--block-net` session still relays a declared facade operation | `a_blocked_listener_still_relays_a_declared_facade_post` |

Two costs are new and must be paid in the design, not discovered in review:

1. **The registry is relay-only today.** `FacadeTarget { mount, port, token }` sends the
   request to a loopback listener. The oracle has no process and no port of its own, so
   the registry needs a local variant: `enum FacadeRoute { Relay { port, token }, Local(Arc<dyn FacadeHandler>) }`.
   This is the single structural change in the plan, and it belongs in `src/plugin/mod.rs`
   beside `FacadeTarget`, not in `net::proxy` (the proxy only asks the registry for a
   route and dispatches).
2. **In-process means `--block-net` reachability comes for free**, which is the property
   that made the file-in-the-session design look necessary. It is not.

## 2. The two operations

Exact-path declarations only; a per-item resource goes in a query parameter
(`references/agent-facing-capabilities.md`), which is what `check` does.

### `GET /` — the session card (mount label `caps`)

```json
{
  "schema": 1,
  "session": "01J…",
  "backend": "mxc",
  "profile": "rust",
  "filesystem": {
    "write": ["C:\\Users\\marku\\projekte\\saife", "C:\\Users\\marku\\.cargo"],
    "read_only": ["C:\\Users\\marku\\.rustup", "C:\\Program Files\\…\\MSVC"],
    "denied_classes": ["credential_store", "policy_deny"]
  },
  "network": { "posture": "allow_list", "allow": ["*.crates.io", "docs.rs"], "prompt": true },
  "limits": { "workload_timeout_secs": 7200 },
  "how_to_ask": "GET http://caps.sandbox.invalid/check?path=<abs>&mode=read|write|exec"
}
```

`denied_classes` is a fixed, short vocabulary — the presence of the class, never the
path. A tool that wants to know *whether* credential stores are denied learns that;
a tool (or a model transcript) never learns where they are.

### `GET /check?path=<absolute>&mode=read|write|exec` — one verdict

```json
{ "schema": 1, "path": "C:\\work\\repo\\src\\main.rs", "mode": "write",
  "decision": "granted", "reason": "granted_write", "rule": "profile:rust" }
```

```json
{ "schema": 1, "path": "C:\\Users\\marku\\.ssh\\id_ed25519", "mode": "read",
  "decision": "denied", "reason": "credential_store", "rule": "builtin-deny" }
```

```json
{ "schema": 1, "path": "D:\\scratch\\x.txt", "mode": "write",
  "decision": "unlisted", "reason": "no_grant",
  "hint": "default deny; a read may still succeed where the machine grants every app-container access" }
```

**Three values, on purpose.** The distinction that carries action is `denied` vs
`unlisted`:

- `granted` — a rule allows this mode on this path. Use it.
- `denied` — a rule names this path. Do not request a grant; this is a boundary.
- `unlisted` — no rule mentions it. Default deny, but the machine's own
  `ALL APPLICATION PACKAGES` ACEs may still permit a read (this host does that on
  system directories). Try it once; do not plan around it.

A boolean would collapse the last two and lose the only sentence an agent can act on.

## 3. How the answer is computed

The oracle must not re-resolve the profile. The session already built the exact
`Vec<AllowEntry>` it applied to the DACLs; that vector is the answer's source, kept on
the session state next to the audit handle. Consequences, each of which is a test:

- **`--allow`, `--allow-cwd`, `--read-only` and CLI-only flags are reflected**, because
  they are in the applied vector and not in any profile file.
- **Deny wins**, mirroring `SetEntriesInAclW`, which orders `DENY_ACCESS` ahead of
  `SET_ACCESS` in the resulting DACL.
- **Comparison uses `src/paths.rs`** (`path_key`, `fold_case`, `trim_component`), the
  same family the ACL layer uses. A second case-folding rule is how the oracle starts
  disagreeing with enforcement.
- **The path is never opened, stat'ed or resolved.** An answer for a path that does not
  exist is byte-identical to the answer for an existing ungranted path. Otherwise the
  oracle becomes an existence probe with better ergonomics than `dir`.
- **Junction caveat, stated in the doc and not hidden:** matching is lexical, so a
  granted directory reached through a junction reports by the name the caller used. The
  ACE travels with the target; the oracle describes rules, not object identity.

Refusal tokens, so a caller can branch: `mode_invalid`, `path_not_absolute`,
`capability_operation_not_declared` (the existing proxy refusal, unchanged).

## 4. Audit

One `capabilities_mount` leaf at session start, recording that the mount is live and
which vocabulary it serves. **No leaf per check**, with the reason in the code: a check
spends no capability, opens nothing, and is the one endpoint an agent may call a hundred
times; a leaf per call floods a Merkle chain whose value is that every entry matters.
The alternative — sampling, or a count in the session-end leaf — is named in the module
doc so a reviewer can disagree in one place.

## 5. Delivery: the skill is the interface

The mount is useless if a tool does not know it exists. The delivery is a skill in the
same shape as `contrib/opencode-skill/saife-build/`: `SKILL.md`, a `saife-caps.ps1`
shim that calls `curl.exe --proxy $env:HTTP_PROXY`, and `EXPLANATION.md`.

Rules the skill must carry, in this order:

1. Ask before a write you are not sure about; ask once per distinct path.
2. `granted` → proceed. `denied` → stop, report the class, do not work around it.
3. `unlisted` → try it once; on failure, report the path and stop. Never copy a file
   into a granted directory to defeat the rule.
4. `404` from the mount (appcontainer backend) → the oracle is not present; behave as
   the pre-oracle rule says and try once.
5. **The OS verdict wins.** If the sandbox says `granted` and the write fails, that is
   the truth; re-read, do not retry blindly.

## 6. Part B: the manifest for tooling

`saife profile show <name> --expanded` already prints pretty JSON
(`profile::to_expanded_json`), so the host-side manifest exists; it needs a documented
contract (stable field names, `schema` key) and one addition: the **applied** grants for
a live session, in `saife ps --json`, in the same shape as `/caps`. That is the surface
CI, the harness prompt builder and the runner's preflight can read. The oracle and this
view share one serializer, or they drift.

## 7. Slices

| # | slice | proves |
|---|---|---|
| S-1 | `FacadeRoute` + local handler + `GET /` | a local route reaches the proxy's declaration check; undeclared path is `403`; absent mount is `404` |
| S-2 | `GET /check` + matching engine | the four decisions; deny-first; `paths.rs` parity; no existence leak |
| S-3 | skill + `ps --json` + docs | a real agent asks, and the answer matches what the OS then does |

## 8. Tests that pin the properties

- A path inside `--allow-cwd` answers `granted`; the same path with `mode=write` after
  `--read-only` answers `unlisted`.
- A builtin credential deny answers `denied/credential_store` and the response contains
  no part of the denied path.
- A nonexistent path answers exactly what an existing unlisted path answers.
- Deny wins over an allow that covers the same path (the precedence test that the DACL
  order gives for free and the engine must reproduce).
- Case folding: `c:\WORK\repo\X` matches `C:\work\repo`.
- A `--block-net` session still answers both operations.
- An `appcontainer` session answers `404` (mount not registered), and the skill's rule 4
  covers it.
- The audit chain has no `capabilities_mount` leaf: §11.4 records the decision that a
  check writes a budgeted `CAPABILITY_CHECK` leaf instead (first eight, then one aggregate
  per window), and that the session's root states the mount is live.

## 9. Risks

| risk | answer |
|---|---|
| the oracle is a reconnaissance primitive | no existence signal, no deny names, no enumeration; a workload already has `stat` |
| two authorities (agent tool layer vs sandbox) | skill rule 5 names the OS as final, and the docs repeat it once |
| the engine drifts from enforcement | one source (the applied vector) and one path-key family |
| a new `403`/`404` token nobody can query | add it to `audit::filter::KNOWN_KEYS` or state in the doc that it is not queryable |

## 10. Open questions

1. Does the oracle answer about **network** too (`mode=connect&host=…`)? Network already
   carries reason tokens at the point of refusal, so the marginal value is lower — but
   "will this host be allowed" before a request is exactly the shape the agent wants.
   Defer to a follow-up unless the skill needs it on day one.
2. `--no-capabilities` off switch for operators who do not want the surface at all?
   Cheap to add, one more flag to document.

## 11. What the first implementation changed in this plan

Each of these was a plan line that the tree disproved, recorded here rather than
quietly edited away.

1. **The mount needs the proxy, so a blocked session now binds a listener.**
   `start_session_proxy` returns `None` for `NetworkConfig::Blocked` unless the
   session asked for a facade (`serve_without_egress`). A session with no network
   policy therefore had no socket at all, and the oracle answered nothing (measured:
   `curl: (6) Could not resolve host: caps.sandbox.invalid`). The mxc backend now
   passes `enable_runner || !plugins.is_empty() || caps.is_some()`, which is the
   existing T6.1 path: the listener carries the `blocked` posture, so it buys the
   mount and no origin. The cost is one loopback socket per session, closed at
   teardown, with 128 bits of token in front of it.
2. **`facade_requested` in network resolution stays `!plugins.is_empty()`.**
   Passing the oracle's presence there would have turned every network-less session
   into an `Allow { allow: [], prompt: true }` session - a listener that prompts for
   every host. The oracle must never change the egress posture, only ride a socket
   that already exists or that a blocked session may have for a facade.
3. **The registry is relay-or-local, not a new mount kind.** `FacadeTarget` gained
   no field: `FacadeRegistry` now stores `FacadeRoute::{Relay, Local}`, `insert`
   keeps its signature for sidecars, `insert_local` is new, and `lookup` became a
   test-only accessor because production asks `route`. The declaration check in
   `facade_action` runs for both kinds from one accessor, so a local mount cannot
   be the one route the operator could not review.
4. **Zero audit leaves per check, verified.** Three oracle requests in one session
   left exactly one leaf, `SESSION_START`. The decision in §4 holds in practice.
5. **Part B is smaller than written.** The `SESSION_START` leaf already carries
   `fs_readwrite`, `fs_readonly` and `fs_deny` for the session, so the applied-grant
   view exists host-side. B reduces to a documented contract plus the same shape in
   `saife ps --json`.

Test evidence at this point: 1045 unit tests green, `clippy --all-targets` clean,
`--no-default-features` builds; and a real `--backend mxc` session answered the card,
`granted` for a path inside the write root, `denied/credential_store` for
`~\.ssh\id_ed25519`, `unlisted` for a path outside every rule, and
`path_not_absolute` for `relative\x`, with the guardrail proof reporting
`probes=1`.

6. **`ps --json` reads the audit root, not a new state file.** The `SESSION_START`
   leaf already states what a session was given; a second copy on disk would be a
   second thing to keep true. Two leaf fields were added for it (`net_posture`,
   `net_allow`), because the leaf recorded the filesystem policy and nothing about
   egress. A session whose leaf carries no policy (the AppContainer path arms its
   root before it computes one) reports no `capabilities` key: "not recorded" stays
   distinguishable from "allowed nothing".
7. **`running` is gone from `ps --json`.** It was hard-coded `false` and nothing
   measured liveness; a field that always lies is worse than no field. `session_id`
   (newest) stays for existing readers, `sessions` carries the new view.
8. **`--no-capabilities` exists** because the oracle is a surface the workload can
   query, and an operator who wants no surface at all should not have to trust that
   it is read-only. It removes the mount and, with it, the listener a blocked
   session would otherwise bind.

## 12. The review round

Fifteen findings on the pull request, all upheld and all closed here. The four that
changed behaviour rather than wording:

1. **The egress answer is static-only and says so.** `unlisted` carries
   `reason: no_static_rule`, `scope: static_rules_only` and the `prompt` setting; a
   loopback literal answers `denied / loopback_refused`. The proxy's learned store and
   standing prompt answers are NOT consulted, and the answer no longer pretends they are.
2. **The policy is built from the applied vectors** (`caps::Applied`), one per backend:
   `MxcFilesystemInput` on one path, the applied `AllowEntry` list on the other. The
   AppContainer leaf records the same list (`with_filesystem`), so `ps` and the oracle
   read one set.
3. **Operator denies are not confirmed.** Only builtin classes answer `denied`; an
   operator or machine-policy deny answers `unlisted`, and never falls through to a
   covering grant.
4. **Checks are budgeted** (`CAPABILITY_CHECK` leaves, `RefusalBudget`), so the chain can
   answer "was the oracle used to map the sandbox" without an unbounded write path.

The ingress question needed a measurement rather than a fix: the mount made the T6.1
listener the default for `--block-net` sessions. A live leg now asserts that the listener
answers the oracle and that a second host-loopback port is still refused
(`a_default_block_net_session_serves_the_oracle_and_no_other_loopback_port`, `#[ignore]`
like the other container tests). It passes on this host.

