#!/usr/bin/env python3
"""mcp: one sidecar hosting many MCP servers behind the facade.

Runs OUTSIDE the sandbox, in the supervisor's job object. The policy file names
every MCP server this session may use, one entry per server, each with its own
credential. The workload addresses each entry at the facade mount:

    POST http://mcp.sandbox.invalid/mcp/<entry>    one MCP Streamable HTTP endpoint
    GET  http://mcp.sandbox.invalid/servers        {"servers": [...]} - names only

The sidecar is the MCP *client* of every upstream entry (it speaks the protocol
to them) and the MCP *server* of the facade (it speaks it to the workload). It
exists so a workload can use an MCP server that holds a host credential without
the credential, the host process or the local port ever crossing into the
container.

Two upstream transports, per entry:

  * `stdio` - the server is a child process of this sidecar; JSON-RPC messages
    are newline-delimited on its stdin/stdout. The sidecar multiplexes several
    in-flight requests by JSON-RPC id.
  * `http`  - the server is a local Streamable HTTP MCP server; this sidecar
    starts it on a free loopback port (`{port}` in `command`), waits for its
    MCP handshake and forwards every POST to its endpoint (`path`, default
    `/mcp`).

Protocol revisions: an upstream is either *modern* (2026-07-28; per-request
`_meta` metadata, no handshake, rule served statelessly) or *legacy*
(2025-11-25 and earlier; `initialize` handshake, sessions). The sidecar detects
the era at startup the way the spec defines it - `server/discover` probe on
stdio, a modern request inspected for a recognized modern error on HTTP - and
performs the legacy handshake itself. A legacy client's `initialize` is then
answered from the stored result, so the upstream session is opened exactly
once.

Policy file (SIDECAR_CFG_POLICY_FILE, env-expanded; default
`%USERPROFILE%\\.saife\\mcp\\default.json`):

    {
      "servers": {
        "jira-a": {
          "transport": "http",
          "command": ["uvx", "mcp-atlassian", "--port", "{port}"],
          "path": "/mcp",
          "credential": "TOKEN_A",
          "credential_env": "JIRA_TOKEN",
          "env": {"JIRA_USER": "a@acme.example"},
          "timeout_s": 120,
          "concurrent": 8
        },
        "github": {
          "transport": "stdio",
          "command": ["npx", "-y", "@modelcontextprotocol/server-github"],
          "credential": "SECRET_NAME",
          "credential_env": "GITHUB_PERSONAL_ACCESS_TOKEN"
        }
      }
    }

Invariants:

  * the key set is CLOSED, and ANY problem refuses the whole policy - the
    sidecar does not start (`policy_unusable`, exit 2) instead of serving a
    partial MCP surface that reads as "the tool is broken";
  * `credential` is a secret NAME, never a value: the sidecar reads
    `saife/<plugin>/<NAME>` from Credential Manager itself (the supervisor's
    `SIDECAR_SECRET_<NAME>` still wins when it is set) and gives the value to
    that entry's child environment only;
  * a child gets a minimal environment (an allowlist plus the entry's own
    `env`), never this process's environment with its tokens;
  * one in-flight permit per request, bounded by `concurrent`; a closing client
    cancels its upstream request;
  * one structured line per call on stderr, never a credential value.
"""

from __future__ import annotations

import ctypes
import hmac
import json
import os
import queue
import re
import select
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

#: The largest request body accepted, in bytes. Same figure as the supervisor's
#: `MAX_FACADE_BODY`: the proxy refuses a larger one before it reaches here.
MAX_BODY = 1024 * 1024
#: Largest single JSON-RPC reply read from a child or an upstream, in bytes.
MAX_REPLY_BYTES = 8 * 1024 * 1024

MODERN_VERSION = "2026-07-28"
LEGACY_VERSION = "2025-11-25"
UNSUPPORTED_PROTOCOL_VERSION = -32022

#: A policy entry name: the path segment after `/mcp/`.
ENTRY_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}$")
#: A secret name, as `saife secret set <plugin> <NAME>` accepts it.
CREDENTIAL_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
#: An environment variable NAME an entry may ask for.
ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")

POLICY_KEYS = ("servers",)
ENTRY_KEYS = (
    "transport",
    "command",
    "path",
    "credential",
    "credential_env",
    "env",
    "timeout_s",
    "concurrent",
)
TRANSPORTS = ("stdio", "http")
DEFAULT_PATH = "/mcp"
DEFAULT_TIMEOUT_S = 120
MAX_TIMEOUT_S = 600
DEFAULT_CONCURRENT = 8
MAX_CONCURRENT = 16
PROBE_TIMEOUT_S = 10
HANDSHAKE_TIMEOUT_S = 15

#: What this process's environment keeps for a child: addresses and a shell-free
#: environment, nothing else. The sidecar's own tokens stay in this process.
CHILD_ENV_ALLOW = (
    "PATH",
    "PATHEXT",
    "SystemRoot",
    "SystemDrive",
    "windir",
    "COMSPEC",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "HOMEDRIVE",
    "HOMEPATH",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
)

#: Upstream request headers copied from the client's POST: the Streamable HTTP
#: metadata the MCP server requires. Everything else about the hop is rebuilt.
UPSTREAM_HEADER_NAMES = (
    "mcp-protocol-version",
    "mcp-method",
    "mcp-name",
    "mcp-session-id",
    "last-event-id",
)
UPSTREAM_HEADER_PREFIX = "mcp-param-"

#: Read only so a test can import the module without side effects; the real
#: values come from the environment in `main()`.
MOUNT = "mcp"


# ---------------------------------------------------------------------------
# Policy file: parse and validate, once, before any upstream is started
# ---------------------------------------------------------------------------


def expand_env(path: str) -> str:
    """Expand `%NAME%` (Windows style) and `$NAME` in one string."""
    out = re.sub(
        r"%([A-Za-z_][A-Za-z0-9_]*)%",
        lambda m: os.environ.get(m.group(1), m.group(0)),
        path,
    )
    return os.path.expandvars(out)


def read_credential(target: str) -> str | None:
    """Read one secret from Windows Credential Manager, or None.

    Same target and blob encoding as `saife secret set <plugin> <NAME>` writes:
    `saife/<plugin>/<NAME>`, UTF-8. The sidecar reads the store itself because
    the supervisor only resolves the names a MANIFEST declares, and a policy
    needs one credential per entry.
    """
    if os.name != "nt":
        return None
    try:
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
        advapi.CredReadW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.POINTER(CREDENTIALW)),
        ]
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
                "utf-8", "replace"
            )
        finally:
            advapi.CredFree(handle)
    except Exception as exc:  # a vault that refuses is "no value", never a crash
        print(f"sidecar[{MOUNT}]: credential read failed for {target}: {exc}", file=sys.stderr)
        return None


def make_credential_lookup(namespace: str, environ=None, reader=read_credential):
    """The lookup an entry uses: the supervisor's injected value, else the store.

    `namespace` is the PLUGIN name: `saife secret set <plugin> <NAME>` stores
    under `saife/<plugin>/<NAME>`.
    """

    def lookup(name: str) -> str | None:
        env = os.environ if environ is None else environ
        injected = env.get("SIDECAR_SECRET_" + name, "")
        if injected:
            return injected
        return reader(f"saife/{namespace}/{name}") or None

    return lookup


def _int_in_range(data: dict, key: str, default: int, low: int, high: int) -> tuple[int, list[str]]:
    value = data.get(key, default)
    if not isinstance(value, int) or isinstance(value, bool):
        return default, [f"`{key}` must be an integer"]
    if not low <= value <= high:
        return default, [f"`{key}` must be between {low} and {high}"]
    return value, []


def validate_entry(name: str, raw, namespace: str, credential_lookup=None) -> dict:
    """One policy entry, normalised, or `ValueError` naming what is wrong."""
    if not isinstance(name, str) or not ENTRY_NAME.match(name):
        raise ValueError(
            f"server_name_invalid: {name!r} must be a lowercase label like `jira` or `jira-a`"
        )
    if not isinstance(raw, dict):
        raise ValueError(f"entry_invalid[{name}]: expected an object")

    unknown = sorted(set(raw) - set(ENTRY_KEYS))
    if unknown:
        raise ValueError(
            f"entry_invalid[{name}]: unknown key(s) {', '.join(map(repr, unknown))}; "
            f"accepted keys are {', '.join(ENTRY_KEYS)}"
        )

    transport = raw.get("transport")
    if transport not in TRANSPORTS:
        raise ValueError(f"entry_invalid[{name}]: `transport` must be one of {TRANSPORTS}")

    command = raw.get("command")
    if (
        not isinstance(command, list)
        or not command
        or len(command) > 64
        or not all(isinstance(tok, str) and tok and "\x00" not in tok for tok in command)
    ):
        raise ValueError(f"entry_invalid[{name}]: `command` must be a non-empty list of strings")
    if command[0].startswith("-"):
        raise ValueError(f"entry_invalid[{name}]: `command[0]` must be a program, not a flag")

    path = raw.get("path", DEFAULT_PATH)
    if not isinstance(path, str) or not path.startswith("/") or len(path) > 200:
        raise ValueError(f"entry_invalid[{name}]: `path` must be an absolute path like /mcp")
    if transport == "http" and not any("{port}" in tok for tok in command):
        raise ValueError(
            f"entry_invalid[{name}]: an http entry's `command` must contain {{port}} so the "
            f"sidecar can tell the server which loopback port to bind"
        )

    credential = raw.get("credential")
    credential_env = raw.get("credential_env")
    if credential is not None:
        if not isinstance(credential, str) or not CREDENTIAL_NAME_RE.match(credential):
            raise ValueError(
                f"entry_invalid[{name}]: `credential` must be a secret NAME (uppercase letters, "
                f"digits, '_')"
            )
        if not isinstance(credential_env, str) or not ENV_NAME.match(credential_env):
            raise ValueError(
                f"entry_invalid[{name}]: `credential` needs `credential_env`, the NAME of the "
                f"environment variable the server reads it from"
            )
    elif credential_env is not None:
        raise ValueError(f"entry_invalid[{name}]: `credential_env` given without `credential`")

    env = raw.get("env", {})
    if not isinstance(env, dict) or len(env) > 32:
        raise ValueError(f"entry_invalid[{name}]: `env` must be an object of at most 32 entries")
    for key, value in env.items():
        if not isinstance(key, str) or not ENV_NAME.match(key):
            raise ValueError(f"entry_invalid[{name}]: `env` key {key!r} is not a variable name")
        if not isinstance(value, str) or "\x00" in value or len(value) > 4096:
            raise ValueError(f"entry_invalid[{name}]: `env` value for {key!r} must be a string")
        if key == credential_env:
            raise ValueError(
                f"entry_invalid[{name}]: `env` must not set {key!r}; that is `credential_env`"
            )

    timeout_s, bad = _int_in_range(raw, "timeout_s", DEFAULT_TIMEOUT_S, 1, MAX_TIMEOUT_S)
    if bad:
        raise ValueError(f"entry_invalid[{name}]: {bad[0]}")
    concurrent, bad = _int_in_range(raw, "concurrent", DEFAULT_CONCURRENT, 1, MAX_CONCURRENT)
    if bad:
        raise ValueError(f"entry_invalid[{name}]: {bad[0]}")

    credential_value = None
    if credential is not None:
        credential_value = credential_lookup(credential) if credential_lookup else None
        if not credential_value:
            raise ValueError(
                f"credential_missing[{name}]: no value for `{credential}`; run "
                f"`saife secret set {namespace} {credential}`"
            )

    return {
        "name": name,
        "transport": transport,
        "command": list(command),
        "path": path,
        "credential": credential,
        "credential_env": credential_env,
        "credential_value": credential_value,
        "env": dict(env),
        "timeout_s": timeout_s,
        "concurrent": concurrent,
    }


def validate_policy(data: object, namespace: str, credential_lookup=None) -> tuple[dict, list[str]]:
    """Turn the policy file into the server list this sidecar hosts.

    ANY problem refuses the WHOLE policy (zero entries): one typo must not
    silently remove the other servers from the session. `main` then refuses to
    start and names the path and the first problem.
    """
    if not isinstance(data, dict):
        return {"servers": {}}, ["policy must be a JSON object"]
    problems: list[str] = []

    unknown = sorted(set(data) - set(POLICY_KEYS))
    if unknown:
        problems.append(
            "unknown key(s) "
            + ", ".join(repr(k) for k in unknown)
            + "; accepted keys are "
            + ", ".join(POLICY_KEYS)
        )

    servers_raw = data.get("servers")
    if not isinstance(servers_raw, dict) or not servers_raw:
        problems.append("`servers` must be a non-empty object of named MCP servers")
        return {"servers": {}}, problems

    servers: dict = {}
    for name, raw in servers_raw.items():
        try:
            servers[name] = validate_entry(name, raw, namespace, credential_lookup)
        except ValueError as error:
            problems.append(str(error))

    if problems:
        return {"servers": {}}, problems
    return {"servers": servers}, []


def load_policy(path: str, namespace: str, credential_lookup=None) -> tuple[dict, list[str], str]:
    """Read the policy file; returns `(policy, problems, the path it read)`.

    The path is returned so the refusal and the startup line can quote the file
    that was actually read: an operator who edited a different copy otherwise
    sees a failed session and no clue which file won.
    """
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        return {"servers": {}}, [f"policy_file_unusable: {exc}"], path
    policy, problems = validate_policy(data, namespace, credential_lookup)
    return policy, problems, path


# ---------------------------------------------------------------------------
# Upstream servers: child processes and Streamable HTTP clients
# ---------------------------------------------------------------------------


class EntryStartError(RuntimeError):
    """An upstream server could not be started; the message says why."""


class UpstreamFailed(RuntimeError):
    """An upstream HTTP call failed or the answer was not usable."""


def free_port() -> int:
    """A loopback port the OS just handed out, so two entries do not collide."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def modern_meta() -> dict:
    """The per-request metadata a modern (2026-07-28) message carries."""
    return {
        "io.modelcontextprotocol/protocolVersion": MODERN_VERSION,
        "io.modelcontextprotocol/clientInfo": {"name": "saife-mcp", "version": "0.1.0"},
        "io.modelcontextprotocol/clientCapabilities": {},
    }


def forwardable_headers(headers) -> list[tuple[str, str]]:
    """The client POST's Streamable HTTP metadata fields, wording preserved."""
    out: list[tuple[str, str]] = []
    for name, value in headers.items():
        lower = name.lower()
        if lower in UPSTREAM_HEADER_NAMES or (
            lower.startswith(UPSTREAM_HEADER_PREFIX)
            and len(lower) > len(UPSTREAM_HEADER_PREFIX)
        ):
            out.append((name, value))
    return out


class Pending:
    """One in-flight upstream request: where its answer lands and how to drop it."""

    __slots__ = ("local_id", "queue", "upstream_id")

    def __init__(self, local_id: str, upstream_id):
        self.local_id = local_id
        self.upstream_id = upstream_id
        self.queue: queue.Queue = queue.Queue(maxsize=1)


class Entry:
    """One MCP server of the policy: its child, its transport, its credential."""

    def __init__(self, spec: dict, cwd: str):
        self.name: str = spec["name"]
        self.transport: str = spec["transport"]
        self.command: list[str] = list(spec["command"])
        self.path: str = spec["path"]
        self.env: dict = dict(spec["env"])
        self.credential: str | None = spec.get("credential")
        self.credential_env: str | None = spec.get("credential_env")
        self.credential_value: str | None = spec.get("credential_value")
        self.timeout_s: int = spec["timeout_s"]
        self.cwd = cwd
        self.permits = threading.BoundedSemaphore(spec["concurrent"])

        self.state = "starting"  # starting | ready | failed
        self.era: str | None = None  # modern | legacy
        self.init_result: dict | None = None  # the legacy handshake answer
        self.session_id: str | None = None  # legacy Streamable HTTP session
        self.port: int | None = None
        self.proc: subprocess.Popen | None = None

        self._write_lock = threading.Lock()
        self._pending: dict[str, Pending] = {}
        self._pending_lock = threading.Lock()
        self._seq = 0

    # -- child environment -------------------------------------------------

    def child_env(self) -> dict:
        env = {key: os.environ[key] for key in CHILD_ENV_ALLOW if key in os.environ}
        env.update(self.env)
        if self.credential_env and self.credential_value:
            env[self.credential_env] = self.credential_value
        return env

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> None:
        if self.transport == "http":
            self.port = free_port()
            command = [tok.replace("{port}", str(self.port)) for tok in self.command]
        else:
            command = self.command
        try:
            self.proc = subprocess.Popen(  # noqa: S603 - argv from the host policy file
                command,
                cwd=self.cwd,
                env=self.child_env(),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=None,
                shell=False,
            )
        except OSError as exc:
            raise EntryStartError(f"command did not start: {exc}") from exc
        if self.transport == "stdio":
            threading.Thread(
                target=self._reader, name=f"mcp-{self.name}-reader", daemon=True
            ).start()
            self.era = self._probe_stdio()
        else:
            self._wait_port()
            self.era = self._probe_http()
        if self.era == "legacy":
            self._legacy_handshake()
        self.state = "ready"
        print(
            f"sidecar[{MOUNT}]: entry '{self.name}' ready "
            f"(transport={self.transport}, era={self.era})",
            file=sys.stderr,
            flush=True,
        )

    def stop(self) -> None:
        proc = self.proc
        if proc is None:
            return
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
        except OSError:
            pass
        self.state = "failed"

    # -- stdio pipe --------------------------------------------------------

    def _reader(self) -> None:
        stream = self.proc.stdout if self.proc else None
        if stream is None:
            return
        try:
            while True:
                line = stream.readline(MAX_REPLY_BYTES + 1)
                if not line:
                    break
                if len(line) > MAX_REPLY_BYTES or not line.endswith(b"\n"):
                    print(
                        f"sidecar[{MOUNT}]: entry '{self.name}' reply exceeds {MAX_REPLY_BYTES} "
                        f"bytes; closing its reader",
                        file=sys.stderr,
                    )
                    break
                try:
                    msg = json.loads(line.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    continue
                if not isinstance(msg, dict):
                    continue
                ident = msg.get("id")
                if ident is None:
                    continue  # a server notification this bridge does not subscribe to
                with self._pending_lock:
                    slot = self._pending.get(str(ident))
                if slot is not None:
                    try:
                        slot.queue.put_nowait(msg)
                    except queue.Full:
                        pass
        except (OSError, ValueError):
            pass
        # The child ended: fail every waiter instead of leaving them until timeout.
        with self._pending_lock:
            waiters = list(self._pending.values())
        for slot in waiters:
            try:
                slot.queue.put_nowait({"__closed__": True})
            except queue.Full:
                pass

    def _write_stdio(self, msg: dict) -> None:
        proc = self.proc
        if proc is None or proc.stdin is None or proc.poll() is not None:
            raise UpstreamFailed("the upstream process is not running")
        payload = (json.dumps(msg, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            with self._write_lock:
                proc.stdin.write(payload)
                proc.stdin.flush()
        except (OSError, ValueError) as exc:
            raise UpstreamFailed(f"upstream write failed: {exam_name(exc)}") from exc

    # -- Streamable HTTP upstream -----------------------------------------

    def _wait_port(self) -> None:
        deadline = time.monotonic() + HANDSHAKE_TIMEOUT_S
        while time.monotonic() < deadline:
            if self.proc is not None and self.proc.poll() is not None:
                raise EntryStartError(f"server exited with code {self.proc.returncode}")
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.5):
                    return
            except OSError:
                time.sleep(0.05)
        raise EntryStartError(f"no listener on 127.0.0.1:{self.port} within {HANDSHAKE_TIMEOUT_S}s")

    def _endpoint(self) -> str:
        return f"{self.path}"

    def _post_http(
        self, message: dict, timeout: float, client_headers: list[tuple[str, str]] | None = None
    ) -> tuple[int, dict | None, dict]:
        """POST one JSON-RPC message to the upstream; returns (status, json, headers)."""
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self.era == "legacy":
            # The bridge owns the legacy upstream session: its own id and the
            # negotiated version travel, never the client's.
            if self.session_id:
                headers["Mcp-Session-Id"] = self.session_id
            negotiated = (self.init_result or {}).get("protocolVersion")
            if isinstance(negotiated, str):
                headers["MCP-Protocol-Version"] = negotiated
        for name, value in client_headers or []:
            lower = name.lower()
            if lower == "mcp-session-id":
                continue
            if self.era == "legacy" and lower == "mcp-protocol-version":
                continue
            headers[name] = value
        payload = json.dumps(message, separators=(",", ":")).encode("utf-8")
        conn = HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            conn.request("POST", self._endpoint(), body=payload, headers=headers)
            response = conn.getresponse()
            status = response.status
            response_headers = {k.lower(): v for k, v in response.getheaders()}
            body = response.read(MAX_REPLY_BYTES + 1)
        except (OSError, ValueError) as exc:
            raise UpstreamFailed(f"upstream call failed: {exam_name(exc)}") from exc
        finally:
            conn.close()
        if len(body) > MAX_REPLY_BYTES:
            raise UpstreamFailed(f"upstream reply exceeds {MAX_REPLY_BYTES} bytes")
        ctype = response_headers.get("content-type", "")
        if "text/event-stream" in ctype:
            reply = _first_sse_json(body)
            return status, reply, response_headers
        if not body.strip():
            return status, None, response_headers
        try:
            return status, json.loads(body.decode("utf-8")), response_headers
        except (ValueError, UnicodeDecodeError) as exc:
            raise UpstreamFailed("upstream reply is not JSON") from exc

    # -- era detection and legacy handshake --------------------------------

    def _probe_stdio(self) -> str:
        """`server/discover` on stdio: a modern result or -32022 means modern."""
        probe = {
            "jsonrpc": "2.0",
            "id": self._next_local("probe"),
            "method": "server/discover",
            "params": {"_meta": modern_meta()},
        }
        slot = self._arm_stdio(probe)
        try:
            reply = slot.queue.get(timeout=PROBE_TIMEOUT_S)
        except queue.Empty:
            return "legacy"
        finally:
            self._drop(slot)
        if reply.get("__closed__"):
            return "legacy"
        if isinstance(reply.get("result"), dict):
            return "modern"
        error = reply.get("error")
        if isinstance(error, dict) and error.get("code") == UNSUPPORTED_PROTOCOL_VERSION:
            return "modern"
        return "legacy"

    def _probe_http(self) -> str:
        """A modern `server/discover` POST: 200 or -32022 means modern."""
        probe = {
            "jsonrpc": "2.0",
            "id": self._next_local("probe"),
            "method": "server/discover",
            "params": {"_meta": modern_meta()},
        }
        headers = [
            ("MCP-Protocol-Version", MODERN_VERSION),
            ("Mcp-Method", "server/discover"),
        ]
        try:
            status, reply, _ = self._post_http(probe, PROBE_TIMEOUT_S, headers)
        except UpstreamFailed:
            return "legacy"
        if status == 200 and isinstance(reply, dict) and isinstance(reply.get("result"), dict):
            return "modern"
        if isinstance(reply, dict) and isinstance(reply.get("error"), dict):
            if status == 400 and reply["error"].get("code") == UNSUPPORTED_PROTOCOL_VERSION:
                return "modern"
        return "legacy"

    def _legacy_handshake(self) -> None:
        """`initialize` then `notifications/initialized` with the upstream.

        Runs once, here, so the agent's own legacy `initialize` is answered from
        the stored result instead of opening a second session.
        """
        hello = {
            "jsonrpc": "2.0",
            "id": self._next_local("init"),
            "method": "initialize",
            "params": {
                "protocolVersion": LEGACY_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "saife-mcp", "version": "0.1.0"},
            },
        }
        if self.transport == "stdio":
            slot = self._arm_stdio(hello)
            try:
                reply = slot.queue.get(timeout=HANDSHAKE_TIMEOUT_S)
            except queue.Empty as exc:
                raise EntryStartError("no initialize answer from the stdio server") from exc
            finally:
                self._drop(slot)
            if reply.get("__closed__"):
                raise EntryStartError("the stdio server closed during initialize")
            result = reply.get("result")
            if not isinstance(result, dict):
                raise EntryStartError(f"initialize failed: {describe_error(reply)}")
            self.init_result = result
            self._write_stdio({"jsonrpc": "2.0", "method": "notifications/initialized"})
            return

        status, reply, headers = self._post_http(hello, HANDSHAKE_TIMEOUT_S)
        if not isinstance(reply, dict) or not isinstance(reply.get("result"), dict):
            raise EntryStartError(f"initialize failed: HTTP {status}, {describe_error(reply)}")
        self.init_result = reply["result"]
        self.session_id = headers.get("mcp-session-id")
        try:
            self._post_http(
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                HANDSHAKE_TIMEOUT_S,
            )
        except UpstreamFailed:
            pass

    # -- request plumbing --------------------------------------------------

    def _next_local(self, kind: str) -> str:
        with self._pending_lock:
            self._seq += 1
            return f"saife-{kind}-{self._seq}"

    def _arm_stdio(self, message: dict) -> Pending:
        local_id = self._next_local("req")
        slot = Pending(local_id, local_id)
        with self._pending_lock:
            self._pending[local_id] = slot
        out = dict(message)
        out["id"] = local_id
        self._write_stdio(out)
        return slot

    def _drop(self, slot: Pending) -> None:
        with self._pending_lock:
            self._pending.pop(slot.local_id, None)

    def open(self, message: dict, client_headers: list[tuple[str, str]] | None = None) -> Pending:
        """Send one JSON-RPC request upstream; the answer arrives in `slot.queue`."""
        local_id = self._next_local("req")
        slot = Pending(local_id, local_id)
        out = dict(message)
        out["id"] = local_id
        if self.transport == "stdio":
            with self._pending_lock:
                self._pending[local_id] = slot
            try:
                self._write_stdio(out)
            except UpstreamFailed:
                self._drop(slot)
                raise
            return slot

        def roundtrip() -> None:
            try:
                status, reply, _ = self._post_http(out, self.timeout_s, client_headers)
                if isinstance(reply, dict):
                    slot.queue.put_nowait(reply)
                else:
                    slot.queue.put_nowait(
                        {
                            "jsonrpc": "2.0",
                            "id": local_id,
                            "error": {
                                "code": -32000,
                                "message": f"mcp_upstream_failed: HTTP {status}",
                            },
                        }
                    )
            except UpstreamFailed as exc:
                slot.queue.put_nowait(
                    {"jsonrpc": "2.0", "id": local_id, "error": {"code": -32000, "message": str(exc)}}
                )

        threading.Thread(target=roundtrip, name=f"mcp-{self.name}-http", daemon=True).start()
        return slot

    def notify(self, message: dict, client_headers: list[tuple[str, str]] | None = None) -> None:
        """Send a notification upstream (no answer is expected)."""
        if self.transport == "stdio":
            self._write_stdio(message)
            return
        try:
            self._post_http(message, PROBE_TIMEOUT_S, client_headers)
        except UpstreamFailed:
            pass

    def cancel(self, slot: Pending) -> None:
        """Tell the upstream that the request `slot` is no longer wanted."""
        if self.transport == "stdio":
            self._drop(slot)
        try:
            self.notify(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": {"requestId": slot.local_id, "reason": "client disconnected"},
                }
            )
        except UpstreamFailed:
            pass


def exam_name(exc: BaseException) -> str:
    return type(exc).__name__


def describe_error(reply: dict) -> str:
    error = reply.get("error")
    if isinstance(error, dict):
        return f"{error.get('code')} {error.get('message')}"
    return "no result"


def _first_sse_json(body: bytes) -> dict | None:
    """The first JSON-RPC message in an SSE body (one `data:` payload per event)."""
    data_lines: list[str] = []
    for raw_line in body.decode("utf-8", "replace").splitlines():
        line = raw_line.rstrip("\r")
        if line.startswith("data:"):
            data_lines.append(line[5:].strip())
        elif not line and data_lines:
            try:
                parsed = json.loads("\n".join(data_lines))
            except ValueError:
                data_lines = []
                continue
            if isinstance(parsed, dict) and ("result" in parsed or "error" in parsed):
                return parsed
            data_lines = []
    if data_lines:
        try:
            parsed = json.loads("\n".join(data_lines))
        except ValueError:
            return None
        if isinstance(parsed, dict):
            return parsed
    return None


# ---------------------------------------------------------------------------
# The HTTP face the supervisor relays to
# ---------------------------------------------------------------------------


def split_entry_path(path: str) -> tuple[str, str] | None:
    """`/mcp/<entry>` -> `(entry, "")`; None for any other shape."""
    if not path.startswith("/mcp/"):
        return None
    rest = path[len("/mcp/") :]
    if rest.endswith("/"):
        rest = rest[:-1]
    if not rest or "/" in rest:
        return None
    return rest, ""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "saife-mcp"

    entries: dict = {}
    mount: str = MOUNT
    facade_token: str = ""

    def log_message(self, fmt, *args):  # keep stdout/stderr for the supervisor
        print(f"sidecar[{self.mount}]: " + (fmt % args), file=sys.stderr)

    # -- helpers ---------------------------------------------------------

    def _send(self, code: int, body: bytes, content_type: str) -> None:
        try:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if body and self.command != "HEAD":
                self.wfile.write(body)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_text(self, code: int, text: str) -> None:
        self._send(code, text.encode("utf-8"), "text/plain; charset=utf-8")

    def _send_json(self, code: int, obj) -> None:
        self._send(code, json.dumps(obj).encode("utf-8"), "application/json")

    def _event(self, entry: str, method, name, status: int, ms: int) -> None:
        print(
            json.dumps(
                {
                    "kind": "mcp",
                    "entry": entry,
                    "method": method,
                    "name": name,
                    "status": status,
                    "ms": ms,
                },
                separators=(",", ":"),
            ),
            file=sys.stderr,
            flush=True,
        )

    def _authorised(self) -> bool:
        presented = self.headers.get("X-Facade-Token") or ""
        return bool(self.facade_token) and hmac.compare_digest(
            presented.encode("utf-8"), self.facade_token.encode("utf-8")
        )

    def _all_ready(self) -> bool:
        return all(entry.state == "ready" for entry in self.entries.values())

    def _client_gone(self) -> bool:
        """Whether the client closed its socket while we were waiting."""
        try:
            readable, _, _ = select.select([self.connection], [], [], 0)
            if not readable:
                return False
            peek = self.connection.recv(1, socket.MSG_PEEK)
            return peek == b""
        except OSError:
            return True

    # -- routes ----------------------------------------------------------

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/status":
            if not self._all_ready():
                states = {name: entry.state for name, entry in self.entries.items()}
                return self._send_json(503, {"ok": False, "mount": self.mount, "entries": states})
            return self._send_json(
                200, {"ok": True, "mount": self.mount, "entries": sorted(self.entries)}
            )
        if path == "/servers":
            if not self._authorised():
                return self._send_text(403, "facade_token_missing\n")
            return self._send_json(200, {"servers": sorted(self.entries)})
        if path.startswith("/mcp/"):
            return self._send_text(405, "method_not_allowed\n")
        return self._send_text(404, "not_found\n")

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        if not self._authorised():
            return self._send_text(403, "facade_token_missing\n")
        split = split_entry_path(path)
        if split is None:
            return self._send_text(404, "mcp_unknown_server\n")
        name, _ = split
        entry = self.entries.get(name)
        if entry is None:
            self._event(name, None, None, 404, 0)
            return self._send_text(404, "mcp_unknown_server\n")
        if entry.state != "ready":
            self._event(name, None, None, 503, 0)
            return self._send_text(503, "mcp_server_unavailable\n")

        length_raw = self.headers.get("Content-Length")
        try:
            length = int(length_raw) if length_raw is not None else 0
        except ValueError:
            return self._send_text(400, "content_length_invalid\n")
        if length < 0 or length > MAX_BODY:
            self._event(name, None, None, 413, 0)
            return self._send_text(413, "mcp_body_too_large\n")
        body = self.rfile.read(length) if length else b""
        try:
            message = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            message = None
        if not isinstance(message, dict) or not isinstance(message.get("method"), str):
            self._event(name, None, None, 400, 0)
            return self._send_text(400, "mcp_message_invalid\n")

        method = message["method"]
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        target_name = params.get("name") if isinstance(params.get("name"), str) else None
        started = time.monotonic()

        if not entry.permits.acquire(blocking=False):
            self._event(name, method, target_name, 503, 0)
            return self._send_text(503, "mcp_busy\n")
        try:
            if "id" not in message:
                # A legacy agent re-sends `notifications/initialized` after its
                # initialize; the upstream session was initialized at startup, so
                # it is acknowledged here and never forwarded a second time.
                if not (entry.era == "legacy" and method == "notifications/initialized"):
                    entry.notify(message, forwardable_headers(self.headers))
                self._event(name, method, target_name, 202, _ms_since(started))
                return self._send_text(202, "")
            outcome = self._answer(entry, message, target_name)
            status = outcome[0]
            if status == 200:
                self._send_json(200, outcome[1])
            elif status == 504:
                self._send_text(504, "mcp_timeout\n")
            elif status == 499:
                self._send_text(499, "mcp_client_gone\n")
            else:
                self._send_text(status, outcome[1] + "\n")
            self._event(name, method, target_name, status, _ms_since(started))
        finally:
            entry.permits.release()

    def _answer(self, entry: Entry, message: dict, target_name):
        """Return `(status, payload)`: 200 with the response dict, or an error."""
        # A legacy client's handshake is answered from the stored result: the
        # upstream session was opened at startup and must not be re-initialized.
        if entry.era == "legacy" and message.get("method") == "initialize":
            result = dict(entry.init_result or {})
            return 200, {"jsonrpc": "2.0", "id": message.get("id"), "result": result}
        headers = forwardable_headers(self.headers)
        try:
            slot = entry.open(message, headers)
        except UpstreamFailed as exc:
            return 502, f"mcp_upstream_failed: {exc}"
        deadline = time.monotonic() + entry.timeout_s
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    entry.cancel(slot)
                    return 504, None
                try:
                    reply = slot.queue.get(timeout=min(remaining, 0.2))
                    break
                except queue.Empty:
                    if self._client_gone():
                        entry.cancel(slot)
                        return 499, None
        finally:
            entry._drop(slot)
        if reply.get("__closed__"):
            return 502, "mcp_upstream_failed: the upstream process ended"
        if "id" in reply:
            reply["id"] = message.get("id")
        return 200, reply


def _ms_since(started: float) -> int:
    return int((time.monotonic() - started) * 1000)


# ---------------------------------------------------------------------------
# Startup
# ---------------------------------------------------------------------------


def startup_refusal(problems: list[str], path: str) -> str | None:
    """Why this sidecar must not serve, or None.

    Zero usable entries means the policy is missing or broken. Serving anyway
    would yield a healthy-looking sidecar that answers 404 to every entry, so
    the health gate is the one moment the session can be refused with a reason.
    """
    if not problems:
        return None
    return f"policy_unusable: {problems[0]} (policy file: {path or '<unset>'})"


def main() -> int:
    port = int(os.environ.get("SIDECAR_PORT", "0") or 0)
    if not port:
        print("sidecar: SIDECAR_PORT not set", file=sys.stderr)
        return 2
    mount = os.environ.get("SIDECAR_MOUNT", MOUNT)
    namespace = re.sub(r"[^A-Za-z0-9._-]", "", os.environ.get("SIDECAR_PLUGIN", "")) or "mcp"
    policy_file = expand_env(
        os.environ.get("SIDECAR_CFG_POLICY_FILE")
        or os.path.join("%USERPROFILE%", ".saife", "mcp", "default.json")
    )

    policy, problems, path = load_policy(policy_file, namespace, make_credential_lookup(namespace))
    for problem in problems:
        print(f"sidecar[{mount}]: {problem}", file=sys.stderr)
    refusal = startup_refusal(problems, path)
    if refusal:
        print(f"sidecar: {refusal}; refusing to start", file=sys.stderr)
        return 2

    entries: dict[str, Entry] = {}
    plugin_dir = str(Path(__file__).resolve().parent)
    for name, spec in policy["servers"].items():
        entry = Entry(spec, plugin_dir)
        try:
            entry.start()
        except EntryStartError as exc:
            for started in entries.values():
                started.stop()
            entry.stop()
            print(
                f"sidecar: policy_unusable: entry '{name}' did not start: {exc} "
                f"(policy file: {path}); refusing to start",
                file=sys.stderr,
            )
            return 2
        entries[name] = entry

    Handler.entries = entries
    Handler.mount = mount
    Handler.facade_token = os.environ.get("SIDECAR_FACADE_TOKEN", "")
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    listing = ", ".join(f"{name} ({spec['transport']})" for name, spec in policy["servers"].items())
    print(
        f"sidecar[{mount}]: listening on 127.0.0.1:{port}, "
        f"{len(entries)} server(s) from {path}: {listing}",
        file=sys.stderr,
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        for entry in entries.values():
            entry.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
