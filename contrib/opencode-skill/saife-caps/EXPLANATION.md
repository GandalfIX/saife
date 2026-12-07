# Asking a saife session about its own policy — what an agent needs to know

This is the reference the `saife-caps` skill is written from. It describes the mount as it
is implemented on the capability-oracle branch, not as it was planned.

## Why an oracle and not a document

A generated policy document is wrong in both directions. saife applies grants as Allow ACEs
on directories for the session's AppContainer SID, so what a workload can actually read is
`grants ∪ everything the machine already allows an app container` — and a profile-derived
list cannot see the second half, cannot enumerate the deny side at all (default deny means
"no ACE exists"), and goes stale the moment the operator edits a profile.

A point query has none of those defects: it is answered from the rules the session applied,
at the moment of the question, and it costs one request.

## The contract

```
GET http://caps.sandbox.invalid/
```

```json
{"schema":1,"session":"20261206-231110-81120","backend":"mxc","mount":"caps.sandbox.invalid",
 "filesystem":{"write":["C:\\work\\repo"],"read_only":["C:\\toolchain"],
               "denied_classes":["control_plane","credential_store"]},
 "network":{"posture":"blocked","allow":[],"prompt":false},
 "limits":{"workload_timeout_secs":1800},
 "how_to_ask":"GET /check?path=<absolute>&mode=read|write|exec"}
```

```
GET http://caps.sandbox.invalid/check?path=<absolute>&mode=read|write|exec
```

Three answers:

| `decision` | `reason` | meaning |
|---|---|---|
| `granted` | `granted_readwrite` / `granted_read_only` | a rule allows this mode here |
| `denied` | the deny class | a rule names this path; do not ask for a grant |
| `unlisted` | `no_grant` | no rule mentions it: default deny |

Egress takes `host` in place of `path` and always `mode=connect`:

```
GET http://caps.sandbox.invalid/check?host=crates.io&mode=connect
{"schema":1,"host":"crates.io","mode":"connect","decision":"granted","reason":"allowed",
 "note":"name-level only: the proxy also checks the resolved address and refuses a name that lands in a private range"}
```

| `decision` | `reason` | meaning |
|---|---|---|
| `granted` | `allowed` | an allow-list entry covers the name |
| `denied` | `network_blocked` | the session has no network at all |
| `denied` | `host_denied` | `network.denyDomain` (or `--deny-domain`) names it |
| `denied` | `hard_deny` | a name Windows will not let a sandbox dial (metadata endpoints) |
| `unlisted` | `no_static_rule` | no static rule lists it (see `scope` and `prompt`) |

`granted` is a name-level answer. The proxy refuses an allow-listed name that resolves
into a private range, so a connect can still fail; the oracle does not resolve, because
resolving would be a network operation and a leak.

Every host answer carries `scope: "static_rules_only"` and the session's `prompt`
setting. The proxy also consults the learned store and the operator's standing prompt
answers, which change during a session, so `no_static_rule` means "no list names it" -
never "the session will ask you". `127.0.0.1` and other loopback literals are the one
egress decision that is exact: the proxy refuses them before any list, and so does this.

Malformed questions answer `400` with `path_missing`, `host_missing`, `host_invalid`,
`mode_invalid` or `path_not_absolute`.
An operation the mount does not declare (anything but `GET /` and `GET /check`) is refused
by the proxy with `403 facade_operation_not_declared`, the same token a sidecar mount uses.

## What the three values are for

`denied` and `unlisted` are both "no", and they call for different actions:

- `denied` — the rule exists on purpose. A credential store has to be exposed by the
  operator *before* the session starts (`--expose-credential <label>`), and a control-plane
  tree can never be exposed at all. Working around it is the failure mode the sandbox exists
  to prevent.
- `unlisted` — nothing names the path. On Windows that is a default deny, but a read may
  still succeed where the machine grants every app container access (system directories on
  most hosts). So: try once, and treat a failure as the expected answer.

A boolean would merge them and lose the only sentence an agent can act on.

## What the oracle deliberately does not say

- **No deny paths.** The deny list is an index of where the secrets are, and an answer
  travels into a model's transcript, which leaves the machine. Only the class is reported.
- **No existence.** The path is never opened or stat'ed, so an answer for a path that does
  not exist is identical to one for an existing ungranted path. Otherwise the oracle would
  be an existence probe with better ergonomics than `dir`.
- **No enumeration.** There is no call that lists a directory or walks a tree. The card names
  the roots a session was given; it never lists their contents.
- **No enforcement.** The OS verdict wins. If the oracle says `granted` and the write fails,
  the file system is the truth.

## How a client knows it is contained

`SAIFE_SESSION_SID` is the marker, and it is the same value the audit chain and
`saife ps` use, so a client can quote it in a report. The supervisor sets it on both
backends: as part of the AppContainer env block, and as the one entry in the mxc
request's environment allow-list. A nested session overwrites it, so the inner value is
always the inner session.

    contained  = SAIFE_SESSION_SID is set and non-empty
    has_oracle = contained and HTTP_PROXY is set

`HTTP_PROXY` on its own proves nothing: a host shell can carry one, and a session with
`--no-capabilities` has none.

## Reachability

The mount lives in the supervisor's proxy, so it needs a listener:

| session | oracle reachable |
|---|---|
| `--backend mxc`, any network posture | yes — a blocked session binds a listener that carries the `blocked` posture, so the mount needs no egress grant |
| `--backend appcontainer`, network allowed | yes |
| `--backend appcontainer --block-net` | no — this backend registers the loopback exemption only for a non-blocked run, so a listener would bind a port the workload cannot reach |
| `--no-capabilities` | no — the mount is not published |
| not inside a session | no — there is no `HTTP_PROXY` |

## The shim

`saife-caps.ps1` is the one-command form. It holds no credential of its own: the
`HTTP_PROXY` value already carries the session's run token, and that is what the proxy's
`Proxy-Authorization` gate checks before the request reaches the handler. (`X-Facade-Token`
is the RELAY path's credential - the header the supervisor mints when it forwards to a
sidecar. A local mount has no sidecar and no token of its own, so nothing sends it here.)

```
saife-caps                          # the card
saife-caps check C:\work\a.txt write
saife-caps host crates.io
```

| exit | meaning |
|---|---|
| 0 | granted |
| 2 | unlisted |
| 3 | denied |
| 1 | the question could not be asked |

## Auditing

The mount is registered at session start; the requests themselves write **no** audit leaf.
A check spends no capability, opens nothing and is the one endpoint an agent may call in a
loop, so a leaf per call would flood a Merkle chain whose value is that every entry matters.
The `SESSION_START` leaf already records the applied write/read-only/deny sets for the
session, which is where a reviewer looks.
