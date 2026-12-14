#!/usr/bin/env python3
"""gh-gateway: run DECLARED `gh` verbs for a sandboxed workload.

Runs OUTSIDE the sandbox, in the supervisor's job object. The GitHub token this
sidecar uses lives host-side (Windows Credential Manager, read by the supervisor
into `SIDECAR_SECRET_GITHUB_TOKEN`) and never enters the container: the workload
asks the facade for a declared verb and receives the command's bytes.

Why a host-side `gh` and not a proxied one: `gh` speaks HTTPS only. It sends a
TLS ClientHello to whatever `GH_HOST` names and has no plain-HTTP switch, and the
facade refuses `CONNECT` (`facade_requires_http`), so the binary cannot be
pointed at `http://gh.sandbox.invalid/`. Either the credential holder runs the
command, or the workload holds a token. This plugin is the first shape.

Protocol (plain HTTP/1.0 on 127.0.0.1:$SIDECAR_PORT):

    GET  /status  -> {"ok": true, "mount": ..., "verbs": N, "credential": bool}
    GET  /verbs   -> the declared verbs, the repo allow-list and the limits
    POST /exec    -> run one declared verb; body is JSON:
                     {"verb": "pr list", "repo": "acme/app",
                      "args": ["--state", "open", "--limit", "20"],
                      "stdin": "optional stdin payload"}
                     success: 200, body = gh stdout (verbatim bytes)
                     gh failed: 502, body = the gh stderr text
                     verb/repo not declared, or an overriding flag: 403
                     malformed request or argument: 400
                     no stored credential: 503

Policy comes from the policy file (SIDECAR_CFG_POLICY_FILE, env-expanded):

    {
      "verbs": ["pr list", "pr view", "issue list", "api"],
      "repos": ["acme/app"],
      "workspace": "%USERPROFILE%\\projekte\\acme-app",
      "max_output_mb": 8,
      "concurrent": 4,
      "timeout_s": 120
    }

Invariants:

  * a verb not in `verbs` is refused before any process is spawned (403), and
    the verb is a gh SUBCOMMAND PATH, never a free command line: it matches
    `[a-z][a-z0-9-]*` words joined by single spaces, so `pr list` is a verb and
    `pr list; id` is not;
  * every argument token is one argv element, charset-checked, and refused when
    it names an absolute path or a `..` segment. A flag that would move the call
    off the declared repo or host (`--repo`, `-R`, `--repo=...`, `--hostname`,
    `-H`) is refused by name, or `repos` would be a suggestion rather than an
    allow-list;
  * the child gets a MINIMAL environment plus `GH_TOKEN`, and a plugin-private
    `GH_CONFIG_DIR`: the user's own `gh auth login` state can never authorise a
    sandbox call, and the token never rides on the workload's environment;
  * `max_output_mb` bounds MEMORY: stdout is read through a bounded reader and
    the child is killed at the cap, instead of buffering first and checking
    after; a spent `timeout_s` and a hung-up client both kill the child;
  * `/exec` holds one of a bounded number of slots (default 4); over-cap calls
    are a named 503, never a queue;
  * every request except /status requires the facade token;
  * every /exec - refused or run - leaves one structured EXEC record on stderr
    (verb, repo, argument count and digest, stdin bytes, status, exit, bytes).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PORT = int(os.environ.get("SIDECAR_PORT", "0"))
TOKEN = os.environ.get("SIDECAR_FACADE_TOKEN", "")
MOUNT = os.environ.get("SIDECAR_MOUNT", "gh")
# The plugin name keys the credential namespace (`saife/<plugin>/<NAME>`), so the
# sidecar must know it to read a credential its manifest never declared.
PLUGIN = re.sub(r"[^A-Za-z0-9._-]", "", os.environ.get("SIDECAR_PLUGIN", "")) or "gh-gateway"
POLICY_FILE = os.environ.get("SIDECAR_CFG_POLICY_FILE", "")

PLUGIN_DIR = Path(__file__).resolve().parent

# A verb is a gh SUBCOMMAND PATH: one to three lowercase words. `\Z`, not `$`:
# `$` also matches before a trailing newline, so "pr list\n" would pass here and
# then split into argv elements that run a second subcommand.
VERB_RE = re.compile(r"^[a-z][a-z0-9-]*(?: [a-z][a-z0-9-]*){0,2}\Z")
# One argv element. A leading '-' is legal (flags ride after the subcommand);
# quotes, whitespace, semicolons and newlines are not, so a token can never
# become two arguments.
ARG_RE = re.compile(r"^[A-Za-z0-9@._,:=/+*-]{1,200}\Z")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}\Z")
HOST_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,253}\Z")

# The complete key set, refused like the manifest's `deny_unknown_fields`. A
# policy is a security control that an operator edits by hand, so a misspelled
# key has to be an error: silently ignoring `aegs` (a real one) leaves the file
# reading like it carries default arguments and the call behaving as if it does
# not.
POLICY_KEYS = ("verbs", "repos", "workspace", "max_output_mb", "timeout_s",
               "concurrent", "host", "credential")

# The supervisor's rule for a secret NAME (`src/secret/store.rs`): it becomes the
# suffix of `SIDECAR_SECRET_<NAME>`, so anything else would address a different
# variable or nothing at all.
CREDENTIAL_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}\Z")

# Which secret this sidecar uses when the policy names none. Keeping the old
# default means an existing policy and a stored `GITHUB_TOKEN` behave as before.
DEFAULT_CREDENTIAL = "GITHUB_TOKEN"

# Flags that decide WHERE a call goes. Allowed through, they turn the `repos`
# allow-list into a suggestion: `gh pr list --repo other/private` reads another
# repository with the same token.
ORIGIN_FLAGS = ("--repo", "-R", "--hostname", "-H")

MAX_ARGS = 32
MAX_STDIN_BYTES = 1024 * 1024
READ_CHUNK = 64 * 1024
DEFAULT_MAX_OUTPUT_MB = 8
MAX_OUTPUT_MB = 64
DEFAULT_TIMEOUT_S = 120
MAX_TIMEOUT_S = 600
DEFAULT_CONCURRENT = 4


def resolve_gh_binary(program_files: str | None = None) -> str | None:
    """Resolve gh.exe once at startup, preferring the installed GitHub CLI.

    Spawning `gh` by BARE NAME lets CreateProcess search the sidecar's own cwd
    (the plugin directory) before PATH, so a `gh.exe` dropped beside
    `sidecar.py` would win. Resolving an absolute path once closes that: the
    child is spawned by the resolved path, never by a name a directory listing
    can shadow. Returns None when nothing resolves, and `main` then refuses to
    serve rather than turning a startup fault into per-request 502s.
    """
    root = (program_files if program_files is not None
            else (os.environ.get("ProgramFiles") or r"C:\Program Files"))
    if root:
        preferred = os.path.join(root, "GitHub CLI", "gh.exe")
        if os.path.isfile(preferred):
            return preferred
    found = shutil.which("gh")
    return found


GH_BIN = resolve_gh_binary()


def expand_env(path: str) -> str:
    """Expand %NAME% (Windows style) and $NAME / ${NAME} in one string."""
    out = re.sub(r"%([A-Za-z_][A-Za-z0-9_]*)%",
                 lambda m: os.environ.get(m.group(1), m.group(0)), path)
    return os.path.expandvars(out)


def _positive_int(data: dict, key: str, default: int, limit: int) -> tuple[int, list[str]]:
    value = data.get(key, default)
    if not isinstance(value, int) or isinstance(value, bool):
        return default, [f"{key} must be an integer"]
    if not 1 <= value <= limit:
        return default, [f"{key} must be between 1 and {limit}"]
    return value, []


def validate_policy(data: object) -> tuple[dict, list[str]]:
    """Turn the policy file into the settings this sidecar enforces.

    ANY problem refuses the WHOLE policy (zero verbs), never one entry at a
    time: partial acceptance is how an operator declares twelve verbs, gets
    three, and never learns which nine a typo removed. Zero verbs is loud at
    /status and every call names the reason.
    """
    empty = {"verbs": [], "repos": [], "workspace": None, "host": None,
             "max_output_mb": DEFAULT_MAX_OUTPUT_MB,
             "timeout_s": DEFAULT_TIMEOUT_S,
             "concurrent": DEFAULT_CONCURRENT}
    if not isinstance(data, dict):
        return empty, ["policy must be a JSON object"]
    problems: list[str] = []

    unknown = sorted(set(data) - set(POLICY_KEYS))
    if unknown:
        problems.append("unknown key(s) " + ", ".join(repr(k) for k in unknown)
                        + "; accepted keys are " + ", ".join(POLICY_KEYS))

    verbs = data.get("verbs")
    if not isinstance(verbs, list) or not verbs:
        problems.append("verbs must be a non-empty list of gh subcommand paths")
        verbs = []
    else:
        kept: list[str] = []
        for verb in verbs:
            if not isinstance(verb, str) or not VERB_RE.match(verb):
                problems.append(f"verb {verb!r} must be 1-3 lowercase words, e.g. 'pr list'")
                continue
            kept.append(verb)
        verbs = kept

    repos = data.get("repos", [])
    if repos is None:
        repos = []
    if not isinstance(repos, list) or not all(isinstance(r, str) for r in repos):
        problems.append("repos must be a list of 'owner/name' strings")
        repos = []
    elif not all(REPO_RE.match(r) for r in repos):
        problems.append("every repo must look like 'owner/name'")
        repos = []

    credential = data.get("credential")
    if credential is not None and (not isinstance(credential, str)
                                   or not CREDENTIAL_NAME_RE.match(credential)):
        problems.append("credential must be a secret NAME: uppercase letters, digits "
                        "and '_', starting with a letter")

    host = data.get("host")
    if host is not None and (not isinstance(host, str) or not HOST_RE.match(host)):
        problems.append("host must be a lowercase hostname (github.com is the default)")

    workspace = data.get("workspace")
    if workspace is not None:
        if not isinstance(workspace, str) or not workspace:
            problems.append("workspace must be a path string")
            workspace = None
        else:
            expanded = expand_env(workspace)
            if not os.path.isdir(expanded):
                # Loud, not fatal: a stale path is a configuration fault, and
                # the safe fallback (the plugin directory) still cannot reach
                # anything the operator did not grant.
                print(f"sidecar[{MOUNT}]: workspace is not a directory, "
                      f"falling back to the plugin directory: {expanded}",
                      file=sys.stderr)
                workspace = None
            else:
                workspace = expanded

    max_output_mb, bad = _positive_int(data, "max_output_mb", DEFAULT_MAX_OUTPUT_MB,
                                       MAX_OUTPUT_MB)
    problems += bad
    timeout_s, bad = _positive_int(data, "timeout_s", DEFAULT_TIMEOUT_S, MAX_TIMEOUT_S)
    problems += bad
    concurrent, bad = _positive_int(data, "concurrent", DEFAULT_CONCURRENT, 16)
    problems += bad

    for problem in problems:
        print(f"sidecar[{MOUNT}]: refused policy: {problem}", file=sys.stderr)
    if problems:
        return empty, problems
    return ({"verbs": verbs, "repos": repos, "workspace": workspace, "host": host,
             "credential": credential,
             "max_output_mb": max_output_mb, "timeout_s": timeout_s,
             "concurrent": concurrent}, [])


def load_policy(path: str | None = None) -> tuple[dict, list[str], str]:
    """Read the policy file; returns (policy, problems, the path it read).

    A missing or broken file means NO verbs, not a crash - and `main` then
    refuses to serve, naming this path. The path is returned so the refusal and
    the startup line can quote the file that was actually read: an operator who
    edited a different copy (the one inside the plugin directory, say) otherwise
    sees a healthy sidecar and a 403 per call with no clue which file won.
    """
    if path is None:
        if not POLICY_FILE:
            print(f"sidecar[{MOUNT}]: no policy file configured "
                  f"(SIDECAR_CFG_POLICY_FILE is empty)", file=sys.stderr)
            policy, problems = validate_policy({})
            return policy, problems, ""
        path = expand_env(POLICY_FILE)
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"sidecar[{MOUNT}]: policy file unusable ({path}): {exc}", file=sys.stderr)
        policy, problems = validate_policy({})
        return policy, problems, path
    policy, problems = validate_policy(data)
    return policy, problems, path


def read_credential(target: str) -> str | None:
    """Read one secret from Windows Credential Manager, or None.

    The value normally arrives from the supervisor, which resolves the names a
    MANIFEST declares - one namespace per plugin. A policy that names a different
    credential (`ACME_TOKEN`) could never be served that way, and that is exactly
    the case one plugin directory serving several policies needs. Reading the
    value here is the same target and the same process rights; it just moves the
    lookup after the policy, where the name is known.

    The blob is UTF-8, because that is what `saife secret set` writes
    (`src/secret/store.rs`).
    """
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class CREDENTIALW(ctypes.Structure):
            _fields_ = [
                ("Flags", wintypes.DWORD),
                ("Type", wintypes.DWORD),
                ("TargetName", wintypes.LPWSTR),
                ("Comment", wintypes.LPWSTR),
                ("LastWritten", wintypes.FILETIME),
                ("CredentialBlobSize", wintypes.DWORD),
                ("CredentialBlob", ctypes.POINTER(ctypes.c_byte)),
                ("Persist", wintypes.DWORD),
                ("AttributeCount", wintypes.DWORD),
                ("Attributes", ctypes.c_void_p),
                ("TargetAlias", wintypes.LPWSTR),
                ("UserName", wintypes.LPWSTR),
            ]

        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        advapi.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                     ctypes.POINTER(ctypes.POINTER(CREDENTIALW))]
        advapi.CredReadW.restype = wintypes.BOOL
        advapi.CredFree.argtypes = [ctypes.c_void_p]
        advapi.CredFree.restype = None
        handle = ctypes.POINTER(CREDENTIALW)()
        # 1 = CRED_TYPE_GENERIC, the type `saife secret set` writes.
        if not advapi.CredReadW(target, 1, 0, ctypes.byref(handle)):
            return None
        try:
            size = int(handle.contents.CredentialBlobSize)
            if size <= 0:
                return ""
            return ctypes.string_at(handle.contents.CredentialBlob, size).decode(
                "utf-8", "replace")
        finally:
            advapi.CredFree(handle)
    except Exception as exc:  # a vault that refuses is "no value", never a crash
        print(f"sidecar[{MOUNT}]: credential read failed for {target}: {exc}", file=sys.stderr)
        return None


def resolve_credential(policy: dict, environ=None,
                       reader=read_credential) -> tuple[str, str, str | None]:
    """(name, value, source) for this session's credential.

    The supervisor's `SIDECAR_SECRET_<NAME>` wins when it is set (the manifest
    declared that name), so a manifest-declared secret and a policy naming it are
    one resolution path. Otherwise the store is read directly, which is what makes
    a policy-named credential work.
    """
    env = os.environ if environ is None else environ
    name = policy.get("credential") or DEFAULT_CREDENTIAL
    from_env = env.get("SIDECAR_SECRET_" + name, "")
    if from_env:
        return name, from_env, "env"
    try:
        stored = reader(f"saife/{PLUGIN}/{name}") or ""
    except Exception:
        stored = ""
    return name, stored, ("credman" if stored else None)


POLICY, POLICY_PROBLEMS, POLICY_PATH = load_policy()
CREDENTIAL_NAME, CREDENTIAL, CREDENTIAL_SOURCE = resolve_credential(POLICY)
EXEC_PERMITS = threading.BoundedSemaphore(POLICY["concurrent"])


def startup_refusal(policy: dict, problems: list[str], path: str,
                    credential: str = "", credential_name: str = "") -> str | None:
    """Why this sidecar must not serve, or None.

    A plugin that can serve no declared verb is a misconfiguration, and starting
    anyway turns it into a healthy-looking sidecar that answers `403` to every
    call - the workload learns nothing and the operator has to guess. The health
    gate is the one moment the supervisor can refuse the session and print a
    reason, so refuse here.
    """
    if not policy.get("verbs"):
        why = problems[0] if problems else "no verb is declared"
        return f"policy_unusable: {why} (policy file: {path or '<unset>'})"
    if not credential:
        name = credential_name or DEFAULT_CREDENTIAL
        return (f"credential_missing: no value for `{name}`; run "
                f"`saife secret set {PLUGIN} {name}`")
    return None


def gh_config_dir() -> str:
    """A plugin-private config directory for the child.

    gh reads its own OAuth token from `hosts.yml` under its config directory.
    Handing the child the user's directory would make every sandbox call use the
    user's interactive login, which is the broad credential this plugin exists
    to avoid. The private directory holds no credential: the only authentication
    the child sees is `GH_TOKEN` in its environment.

    Keyed by the PLUGIN name, not by the mount: an operator who runs two sessions
    against different repositories installs two plugin copies that share the mount
    `gh`, so keying by the mount would put two concurrent sidecars on one
    directory and let gh's own config writes race.
    """
    base = os.environ.get("LOCALAPPDATA") or str(PLUGIN_DIR)
    path = Path(base) / "saife" / PLUGIN / "ghconfig"
    try:
        path.mkdir(parents=True, exist_ok=True)
        return str(path)
    except OSError as exc:
        print(f"sidecar[{MOUNT}]: cannot create {path} ({exc}); "
              f"using the plugin directory for GH_CONFIG_DIR", file=sys.stderr)
        return str(PLUGIN_DIR)


GH_CONFIG = gh_config_dir()

# Passed through to the child. Everything else in this process's environment is
# dropped: the sidecar holds `SIDECAR_SECRET_GITHUB_TOKEN` and the per-session
# facade token, and a child that prints its environment must not print those.
CHILD_ENV_ALLOW = (
    "PATH", "PATHEXT", "SystemRoot", "SystemDrive", "windir", "COMSPEC",
    "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "HOMEDRIVE",
    "HOMEPATH", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
)


def child_env(credential: str | None = None) -> dict:
    """The environment one gh call runs under: addresses and a token, nothing else."""
    token = CREDENTIAL if credential is None else credential
    env = {key: os.environ[key] for key in CHILD_ENV_ALLOW if key in os.environ}
    env.update({
        "GH_CONFIG_DIR": GH_CONFIG,
        # Prompts in a sidecar hang the request until the timeout kills it; a
        # command that wants input must fail fast and say so.
        "GH_PROMPT_DISABLED": "1",
        "GH_NO_UPDATE_NOTIFIER": "1",
        "GH_PAGER": "cat",
        "NO_COLOR": "1",
        "CLICOLOR": "0",
        "GIT_TERMINAL_PROMPT": "0",
    })
    if token:
        env["GH_TOKEN"] = token
    if POLICY.get("host"):
        env["GH_HOST"] = POLICY["host"]
    return env


def audit(fields: dict) -> None:
    """One structured line per /exec on stderr (the supervisor's sidecar log).

    The facade leaf records THAT a call crossed the boundary; it carries the
    mount and the path only. This record is what answers WHICH verb, which repo,
    how many argument bytes, what gh did. Arguments travel as a digest: a
    reviewer needs to correlate calls, not to log content.
    """
    record: dict = {"op": "EXEC", "mount": MOUNT}
    record.update(fields)
    print("sidecar-audit: " + json.dumps(record, separators=(",", ":"), default=str),
          file=sys.stderr)


def peer_gone(sock) -> bool:
    """True when the HTTP client hung up (peek, never consume)."""
    try:
        ready, _, _ = select.select([sock], [], [], 0)
        if not ready:
            return False
        return sock.recv(1, socket.MSG_PEEK) == b""
    except (OSError, ValueError):
        return True


def arg_problem(token: str) -> str | None:
    r"""Why one argument token may not reach the child, or None.

    The token is already one argv element, so it cannot split. What it can still
    do is point the command at data outside the declared scope: an absolute path
    (`C:\Users\...`, `\\server\share`, `/etc/...`) or a `..` segment resolves
    against the host filesystem, not the workspace.

    A leading `/` is refused even though `gh api` takes one: `--input` reads a
    file, so allowing the shape per verb would reopen a host read for every verb
    that has a file flag. `gh api repos/owner/name` is the accepted spelling.
    """
    if not isinstance(token, str) or not ARG_RE.match(token):
        return "argument must be 1-200 chars of [A-Za-z0-9@._,:=/+*-]"
    if token.startswith("/") or token.startswith("\\") or re.match(r"^[A-Za-z]:", token):
        return ("argument may not be an absolute path (gh api takes 'repos/owner/name', "
                "not '/repos/owner/name')")
    segments = re.split(r"[\\/]", token)
    if any(segment == ".." for segment in segments):
        return "argument may not contain a '..' segment"
    for flag in ORIGIN_FLAGS:
        if token == flag or token.startswith(flag + "="):
            return f"argument may not override the call target ({flag})"
    return None


def repo_allowed(repo: str) -> bool:
    """The declared repos, or (when none are declared) any well-formed repo."""
    declared = POLICY.get("repos") or []
    if not declared:
        return True
    return repo.lower() in {entry.lower() for entry in declared}


def run_gh(verb: str, repo: str | None, args: list, stdin: bytes,
           client=None, credential: str | None = None) -> tuple[int, bytes, dict]:
    """Spawn gh for one verb; return (http_status, body, meta).

    Request-derived values are re-validated HERE, not only in the HTTP handler.
    This function is the sink, and a sink must not trust its callers:

      * CodeQL flags the handler-only shape as py/command-line-injection
        (critical) - the taint path request -> `cmd` is real even when an
        upstream check exists;
      * a second call site (a new endpoint, a refactor) would otherwise skip
        every check the handler makes.

    These checks duplicate `do_POST` ON PURPOSE - do not delete them as
    redundant. A refusal returns before any process is spawned.

    The child is supervised, not waited on blindly: stdout is read through a
    bounded reader (the cap kills the child, so `max_output_mb` bounds the
    sidecar's MEMORY, not just the reply), and this thread kills the child on a
    spent budget or a hung-up client. `client` is the handler's socket, or None
    in tests.
    """
    meta: dict = {"outcome": "ok", "exit": None, "output_bytes": 0}
    if not isinstance(verb, str) or not VERB_RE.match(verb):
        meta["outcome"] = "refused:verb"
        return (400, b"verb must be 1-3 lowercase words, e.g. 'pr list'", meta)
    if not POLICY.get("verbs") or verb not in POLICY["verbs"]:
        meta["outcome"] = "refused:verb_not_declared"
        return 403, f"verb_not_declared: {verb}".encode(), meta
    if verb == "api" and repo is not None:
        # `gh api` has no `--repo` (it answers "unknown flag"), and the repository
        # belongs in the path (`repos/owner/name/...`). Refuse the field by name
        # rather than spawning a call gh will reject with its usage text.
        meta["outcome"] = "refused:api_takes_no_repo"
        return (400, b"api_takes_no_repo: gh api addresses the repository in its path "
                     b"(repos/owner/name/...); omit 'repo'", meta)
    if verb != "api" and repo is not None:
        if not isinstance(repo, str) or not REPO_RE.match(repo):
            meta["outcome"] = "refused:repo"
            return 400, b"repo must look like 'owner/name'", meta
        if not repo_allowed(repo):
            meta["outcome"] = "refused:repo_not_declared"
            return 403, f"repo_not_declared: {repo}".encode(), meta
    elif verb != "api" and POLICY.get("repos"):
        # With an allow-list declared, a call that names no repo would run
        # against whatever remote the working directory happens to have, which is
        # the one repository the operator did not choose. Require the name.
        # `api` is exempt: it addresses the repository in its path and the list
        # cannot bound it anyway, so requiring a name would only break the verb.
        meta["outcome"] = "refused:repo_required"
        return 400, b"repo_required: this policy declares repos, so every call names one", meta
    if not isinstance(args, list):
        meta["outcome"] = "refused:args"
        return 400, b"args must be a list of strings", meta
    if len(args) > MAX_ARGS:
        meta["outcome"] = "refused:args"
        return 400, f"args may hold at most {MAX_ARGS} elements".encode(), meta
    for token in args:
        why = arg_problem(token)
        if why is not None:
            meta["outcome"] = "refused:arg_token"
            return 400, why.encode(), meta

    token = CREDENTIAL if credential is None else credential
    if not token:
        meta["outcome"] = "no_credential"
        return (503,
                f"credential_missing: no value for `{CREDENTIAL_NAME}`; run "
                f"`saife secret set {PLUGIN} {CREDENTIAL_NAME}`".encode(),
                meta)
    if not GH_BIN:
        meta["outcome"] = "gh_not_found"
        return 502, b"gh_not_found: no gh executable was resolved at startup", meta

    cmd = [GH_BIN, *verb.split()]
    if repo:
        cmd += ["--repo", repo]
    cmd += list(args)

    cwd = POLICY.get("workspace") or str(PLUGIN_DIR)
    cap = int(POLICY.get("max_output_mb", DEFAULT_MAX_OUTPUT_MB)) * 1024 * 1024
    budget = int(POLICY.get("timeout_s", DEFAULT_TIMEOUT_S))
    started = time.monotonic()
    err_file = tempfile.TemporaryFile()
    try:
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE if stdin else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=err_file,
                cwd=cwd,
                env=child_env(token),
            )
        except FileNotFoundError:
            meta["outcome"] = "gh_not_found"
            return 502, b"the 'gh' executable was not found on the host", meta
        except OSError as exc:
            meta["outcome"] = "gh_spawn_failed"
            return 502, f"gh could not be spawned: {exc}".encode(), meta

        if stdin:
            def feed() -> None:
                try:
                    proc.stdin.write(stdin)
                    proc.stdin.flush()
                    proc.stdin.close()
                except (OSError, ValueError):
                    pass  # the child may be gone; the caller hears of it below

            threading.Thread(target=feed, daemon=True).start()

        out = bytearray()
        outcome = {"why": None}
        done = threading.Event()

        def reader() -> None:
            try:
                while True:
                    chunk = proc.stdout.read(READ_CHUNK)
                    if not chunk:
                        break
                    out.extend(chunk)
                    if len(out) > cap:
                        outcome["why"] = "output_cap"
                        proc.kill()
                        break
            finally:
                done.set()

        threading.Thread(target=reader, daemon=True).start()

        deadline = started + budget
        while not done.wait(0.05):
            if outcome["why"]:
                continue
            if client is not None and peer_gone(client):
                outcome["why"] = "client_gone"
                proc.kill()
            elif time.monotonic() >= deadline:
                outcome["why"] = "timeout"
                proc.kill()

        proc.wait(timeout=5)
        meta["duration_ms"] = int((time.monotonic() - started) * 1000)
        meta["output_bytes"] = len(out)
        why = outcome["why"]
        if why == "output_cap":
            meta["outcome"] = "output_cap"
            return (502,
                    f"output exceeds max_output_mb ({cap // (1024 * 1024)} MB); child killed"
                    .encode(), meta)
        if why == "timeout":
            meta["outcome"] = "timeout"
            return 504, f"gh timed out: {verb}".encode(), meta
        if why == "client_gone":
            meta["outcome"] = "client_gone"
            return 502, b"caller disconnected; gh killed", meta
        returncode = proc.returncode
        meta["exit"] = returncode
        if returncode != 0:
            err_file.seek(0)
            detail = err_file.read(8192).decode("utf-8", "replace").strip()
            # A rejected credential must surface as a NAMED refusal with the
            # remedy, not as a generic 502: the operator's next step is to rotate
            # the stored value, and the message has to say so.
            lowered = detail.lower()
            if ("bad credentials" in lowered or "authentication failed" in lowered
                    or "http 401" in lowered or "requires authentication" in lowered):
                meta["outcome"] = "credential_rejected"
                hint = ("credential_rejected: GitHub refused the stored token; "
                        "rotate it with `saife secret set gh-gateway GITHUB_TOKEN`: ")
                return 502, (hint + detail).encode()[:8192], meta
            # A token that authenticates but may not WRITE is a different fault
            # with a different fix, and `gh` says it in a GraphQL error rather
            # than a 401. Name it, or the operator rotates a token that is fine.
            if ("resource not accessible" in lowered
                    or "not accessible by personal access token" in lowered
                    or "must have push access" in lowered):
                meta["outcome"] = "token_scope_insufficient"
                hint = ("token_scope_insufficient: the token authenticated but may not "
                        "perform this action; for a fine-grained PAT grant the permission "
                        "this verb needs (e.g. Pull requests: Read and write) and select "
                        "the repository: ")
                return 502, (hint + detail).encode()[:8192], meta
            meta["outcome"] = "gh_failed"
            return 502, f"gh exit {returncode}: {detail}".encode()[:8192], meta
        return 200, bytes(out), meta
    finally:
        err_file.close()


def token_ok(supplied: str) -> bool:
    return bool(TOKEN) and hmac.compare_digest(supplied, TOKEN)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = f"sandbox-sidecar-{MOUNT}"

    def log_message(self, fmt, *args):  # keep stdout/stderr for the supervisor
        print(f"sidecar[{MOUNT}]: " + (fmt % args), file=sys.stderr)

    def _reply(self, code: int, body: bytes, ctype: str = "text/plain; charset=utf-8") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Sidecar-Mount", MOUNT)
        self.end_headers()
        self.wfile.write(body)

    def _deny(self, code: int, why: str) -> None:
        self._reply(code, (why + "\n").encode())

    def _json(self, code: int, obj: dict) -> None:
        self._reply(code, json.dumps(obj).encode(), "application/json")

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        if self.path == "/status":
            self._json(200, {"ok": True, "mount": MOUNT,
                             "verbs": len(POLICY["verbs"]),
                             "credential": bool(CREDENTIAL),
                             "credential_name": CREDENTIAL_NAME,
                             "credential_source": CREDENTIAL_SOURCE})
            return

        supplied = self.headers.get("X-Facade-Token", "")
        # The token is per session and only proves "the supervisor sent this".
        # A caller that reaches the port directly cannot pass it.
        if not token_ok(supplied):
            self._deny(401, "facade token required")
            return

        if self.path == "/verbs":
            self._json(200, {
                "verbs": list(POLICY["verbs"]),
                "repos": list(POLICY["repos"]),
                "credential": bool(CREDENTIAL),
                "credential_name": CREDENTIAL_NAME,
                "max_output_mb": POLICY["max_output_mb"],
                "timeout_s": POLICY["timeout_s"],
            })
            return

        self._deny(404, "operation not declared by this plugin")

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        if self.path != "/exec":
            self._deny(404, "operation not declared by this plugin")
            return

        supplied = self.headers.get("X-Facade-Token", "")
        if not token_ok(supplied):
            self._deny(401, "facade token required")
            return

        # Framing is validated BEFORE any body byte is read. A negative
        # Content-Length reaches `rfile.read(-1)` - read to EOF - so the handler
        # parks until the caller hangs up, and a non-numeric one raises out of
        # the handler so the connection is dropped with no reply. The sidecar
        # speaks Content-Length framing only: a chunked request is refused by
        # name, never decoded, and never silently read as an empty body.
        if self.headers.get("Transfer-Encoding"):
            self._deny(400, "Transfer-Encoding is not supported; send Content-Length")
            return
        try:
            length = max(0, int(self.headers.get("Content-Length", "0") or 0))
        except ValueError:
            self._deny(400, "Content-Length must be a non-negative integer")
            return
        length = min(length, MAX_STDIN_BYTES + 65536)
        raw = self.rfile.read(length) if length else b""
        try:
            req = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._deny(400, "body must be JSON")
            return
        if not isinstance(req, dict):
            self._deny(400, "body must be a JSON object")
            return

        verb = req.get("verb", "")
        repo = req.get("repo")
        args = req.get("args", [])
        stdin_text = req.get("stdin", "")
        args_digest = None
        if isinstance(args, list) and args:
            joined = "\n".join(a for a in args if isinstance(a, str))
            args_digest = hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]
        base_audit = {
            "verb": verb if isinstance(verb, str) else None,
            "repo": repo if isinstance(repo, str) else None,
            "args_count": len(args) if isinstance(args, list) else None,
            "args_sha256": args_digest,
        }

        def refuse(code: int, why: str, outcome: str) -> None:
            audit({**base_audit, "status": code, "outcome": outcome})
            self._deny(code, why)

        if not isinstance(verb, str) or not VERB_RE.match(verb):
            refuse(400, "verb must be 1-3 lowercase words, e.g. 'pr list'", "refused:verb")
            return
        if not POLICY.get("verbs") or verb not in POLICY["verbs"]:
            refuse(403, f"verb_not_declared: {verb}", "refused:verb_not_declared")
            return
        if verb == "api" and repo is not None:
            refuse(400, "api_takes_no_repo: gh api addresses the repository in its path "
                        "(repos/owner/name/...); omit 'repo'", "refused:api_takes_no_repo")
            return
        if verb != "api" and repo is not None:
            if not isinstance(repo, str) or not REPO_RE.match(repo):
                refuse(400, "repo must look like 'owner/name'", "refused:repo")
                return
            if not repo_allowed(repo):
                refuse(403, f"repo_not_declared: {repo}", "refused:repo_not_declared")
                return
        elif verb != "api" and POLICY.get("repos"):
            # Declaring `repos` and then letting a call omit the repo would run it
            # against the workspace's own remote - the one repository the
            # operator did not name. `api` is exempt: it addresses the repository
            # in its path, and the list cannot bound it anyway.
            refuse(400, "repo_required: this policy declares repos, so every call names one",
                   "refused:repo_required")
            return
        if not isinstance(args, list) or len(args) > MAX_ARGS:
            refuse(400, f"args must be a list of at most {MAX_ARGS} strings", "refused:args")
            return
        for token in args:
            why = arg_problem(token)
            if why is not None:
                refuse(400, why, "refused:arg_token")
                return
        if not isinstance(stdin_text, str) or len(stdin_text.encode("utf-8")) > MAX_STDIN_BYTES:
            refuse(400, f"stdin must be text of at most {MAX_STDIN_BYTES} bytes",
                   "refused:stdin")
            return
        if not CREDENTIAL:
            refuse(503, f"credential_missing: no value for `{CREDENTIAL_NAME}`; run "
                        f"`saife secret set {PLUGIN} {CREDENTIAL_NAME}`", "no_credential")
            return

        # The slot is held across the WHOLE gh invocation, kill paths included -
        # that resource bound is the point. Over-cap is a named refusal, not a queue.
        if not EXEC_PERMITS.acquire(blocking=False):
            refuse(503, "sidecar_busy: every exec slot is held; retry later", "busy")
            return
        stdin_bytes = stdin_text.encode("utf-8")
        try:
            code, body, meta = run_gh(verb, repo, args, stdin_bytes, client=self.connection)
        finally:
            EXEC_PERMITS.release()
        audit({**base_audit, "stdin_bytes": len(stdin_bytes), "status": code, **meta})
        ctype = "application/octet-stream" if code == 200 else "text/plain; charset=utf-8"
        self._reply(code, body, ctype)


def main() -> int:
    # gh must be resolvable BEFORE the port opens - a sidecar that serves /exec
    # and only discovers at the first call that it cannot spawn gh would turn a
    # startup misconfiguration into per-request 502s.
    if not GH_BIN:
        print("sidecar: gh_executable_not_found: no gh.exe under "
              "%ProgramFiles%\\GitHub CLI and none on PATH; refusing to start",
              file=sys.stderr)
        return 2
    if not PORT:
        print("sidecar: SIDECAR_PORT not set", file=sys.stderr)
        return 2
    refusal = startup_refusal(POLICY, POLICY_PROBLEMS, POLICY_PATH, CREDENTIAL, CREDENTIAL_NAME)
    if refusal:
        print(f"sidecar: {refusal}; refusing to start", file=sys.stderr)
        return 2
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"sidecar[{MOUNT}]: listening on 127.0.0.1:{PORT}, "
          f"{len(POLICY['verbs'])} verb(s) declared in {POLICY_PATH}, "
          f"credential {'present' if CREDENTIAL else 'MISSING'}", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
