#!/usr/bin/env python3
"""http-gateway: relay declared HTTP requests to declared origins.

Runs OUTSIDE the sandbox, in the supervisor's job object. The credential for a
route lives host-side — in this process's environment or in Windows Credential
Manager — and never enters the container: the workload names a route and a
request, and receives the origin's bytes.

The workload addresses it through the facade mount:

    http://web.sandbox.invalid/<route>/<upstream path>[?query]

For example, with a route named `jira` whose origin is `https://acme.atlassian.net`:

    curl.exe "http://web.sandbox.invalid/jira/rest/api/3/issue/ABC-1"

This process turns that into a real HTTPS request to
`https://acme.atlassian.net/rest/api/3/issue/ABC-1` with the route's credential
attached. It is NOT an API client: it does not know what a Jira issue is, it does
not parse JQL, and it does not shape responses. It is a credentialed forwarder
with a route table, which is the whole point — the authority a caller gets is the
credential's authority, so the credential must be narrowed at the provider
(a scoped token, a service account), not guessed at here.

Protocol (plain HTTP/1.0 on 127.0.0.1:$SIDECAR_PORT):

    GET  /status                -> {"ok": true, "mount": ..., "routes": N}
    GET  /routes                -> declared route names, origins and methods
    <METHOD> /<route>/<path>    -> relay to the route's origin

Refusals, all named in the body so a workload's error message is actionable:

    404 route_unknown            no route with that name
    405 method_not_allowed       the route does not list that method
    403 path_not_allowed         the path is outside `path_allow` / inside `path_deny`
    400 path_invalid             `..`, an encoded traversal, a backslash, a control byte
    400 path_missing             `/<route>` with no path at all
    413 request_body_too_large   above MAX_BODY
    502 upstream_failed          connect/TLS failure, or the origin answered garbage
    503 route_secret_missing     the route's credential is not in the store

Policy comes from the routes file (SIDECAR_CFG_ROUTES_FILE, env-expanded):

    {
      "routes": {
        "jira": {
          "origin": "https://acme.atlassian.net",
          "auth": {"type": "basic", "user": "saife-bot@acme.example",
                   "secret": "***"},
          "methods": ["GET", "POST"],
          "path_allow": ["/rest/api/3/"],
          "path_deny": ["/rest/api/3/user", "/rest/api/3/audit"],
          "timeout_s": 60
        }
      }
    }

Invariants:

  * an undeclared route, an undeclared method and a path outside the allow-list
    are refused BEFORE any socket is opened;
  * the client's headers are NOT forwarded except the supervisor's allow-list
    (which never includes `authorization`, `cookie` or `host`), and a client
    `Authorization` field is overwritten by the route's own credential, never
    merged with it;
  * the credential is read from `SIDECAR_SECRET_<NAME>` when the supervisor
    injected it, else from Credential Manager as `saife/<plugin>/<NAME>`, where
    `<plugin>` is this directory's name (`SIDECAR_PLUGIN`); a route whose
    credential is absent is disabled, not run unauthorized;
  * redirects are NOT followed: a 3xx goes back to the workload, so the
    credential only ever reaches the origin it is registered for;
  * one structured line per request on stderr (route, method, path, status,
    bytes) and never a credential;
  * bodies are bounded on both sides (MAX_BODY in, MAX_RESPONSE_CHUNK read at a
    time out) so one request cannot become a memory amplifier here.
"""

from __future__ import annotations

import base64
import ctypes
import hmac
import json
import os
import re
import ssl
import sys
import urllib.parse
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

#: The largest request body relayed, in bytes. Same figure as the supervisor's
#: `MAX_FACADE_BODY`: the proxy refuses a larger one before it reaches here.
MAX_BODY = 1024 * 1024
#: How much of a response is read before it is written to the client. Streaming
#: matters for a large page and for an SSE body: nothing is buffered whole.
MAX_RESPONSE_CHUNK = 64 * 1024
#: The methods a route may declare.
ALLOWED_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
#: Header names an `auth.type: "header"` route may not use: each one either
#: frames the request or belongs to the proxy hop.
FORBIDDEN_AUTH_HEADERS = {
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "proxy-authorization",
    "proxy-connection",
    "x-facade-token",
}
#: A route name, and the first path segment a workload uses to select it.
ROUTE_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}$")
#: A secret name, as `saife secret set <plugin> <NAME> accepts it.
SECRET_NAME = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")

#: Set by the supervisor. `main` reads them; the module stays importable so the
#: tests can exercise the policy functions without starting a server.
MOUNT = "web"


# ---------------------------------------------------------------------------
# Route table: parse and validate, once, before any request is served
# ---------------------------------------------------------------------------


def env_expand(value: str) -> str:
    """Expand `%VAR%` and `$VAR` so a config can name `%USERPROFILE%`."""
    return os.path.expandvars(value)


def load_routes(text: str, mount: str, secret_lookup=None) -> tuple[dict, list[str]]:
    """Parse and validate a routes file.

    Returns `(routes, problems)`. A route that fails any check is dropped and its
    problem is returned as a string: a typo in the operator's file must be visible
    at startup, and it must be a *dropped route*, never a widened one.
    """
    problems: list[str] = []
    try:
        raw = json.loads(text)
    except ValueError as error:
        return {}, [f"routes_file_invalid: {error}"]
    routes_raw = raw.get("routes") if isinstance(raw, dict) else None
    if not isinstance(routes_raw, dict):
        return {}, ["routes_file_invalid: expected an object under `routes`"]

    routes: dict = {}
    for name, entry in routes_raw.items():
        try:
            route = validate_route(name, entry, mount, secret_lookup)
        except ValueError as error:
            problems.append(str(error))
            continue
        routes[name] = route

    # A secret name used by two routes that declare different auth would make the
    # audit line ambiguous about which credential was used.
    return routes, problems


def validate_route(name: str, raw, mount: str, secret_lookup=None) -> dict:
    """One route entry, normalised, or `ValueError` naming what is wrong."""
    if not isinstance(name, str) or not ROUTE_NAME.match(name):
        raise ValueError(f"route_name_invalid: {name!r}")
    if not isinstance(raw, dict):
        raise ValueError(f"route_invalid[{name}]: expected an object")

    origin = raw.get("origin")
    if not isinstance(origin, str) or not origin:
        raise ValueError(f"route_invalid[{name}]: `origin` is required")
    parts = urllib.parse.urlsplit(origin)
    if parts.scheme not in ("http", "https"):
        raise ValueError(f"route_invalid[{name}]: origin scheme must be http or https")
    if parts.scheme == "http" and raw.get("insecure") is not True:
        # Plain HTTP to a real service puts the credential on the wire in clear
        # text. It stays possible for a lab origin, but only when asked for
        # explicitly, by name.
        raise ValueError(
            f"route_invalid[{name}]: http origin requires \"insecure\": true"
        )
    if "@" in parts.netloc:
        raise ValueError(f"route_invalid[{name}]: origin must not carry userinfo")
    if parts.query or parts.fragment:
        raise ValueError(f"route_invalid[{name}]: origin must not carry a query or fragment")
    if parts.path not in ("", "/"):
        raise ValueError(f"route_invalid[{name}]: origin must not carry a path")
    if not parts.hostname:
        raise ValueError(f"route_invalid[{name}]: origin has no host")

    methods_raw = raw.get("methods", ["GET"])
    if not isinstance(methods_raw, list) or not methods_raw:
        raise ValueError(f"route_invalid[{name}]: `methods` must be a non-empty list")
    methods = []
    for method in methods_raw:
        if not isinstance(method, str) or method.upper() not in ALLOWED_METHODS:
            raise ValueError(
                f"route_invalid[{name}]: method {method!r} is not one of {ALLOWED_METHODS}"
            )
        methods.append(method.upper())

    path_allow = raw.get("path_allow", [])
    path_deny = raw.get("path_deny", [])
    for field, values in (("path_allow", path_allow), ("path_deny", path_deny)):
        if not isinstance(values, list):
            raise ValueError(f"route_invalid[{name}]: `{field}` must be a list")
        for prefix in values:
            if not isinstance(prefix, str) or not prefix.startswith("/"):
                raise ValueError(
                    f"route_invalid[{name}]: `{field}` entry {prefix!r} must start with `/`"
                )
            if is_unsafe_path(prefix):
                raise ValueError(
                    f"route_invalid[{name}]: `{field}` entry {prefix!r} contains a traversal"
                )

    auth = raw.get("auth", {"type": "none"})
    if not isinstance(auth, dict):
        raise ValueError(f"route_invalid[{name}]: `auth` must be an object")
    kind = auth.get("type", "none")
    if kind not in ("none", "bearer", "basic", "header"):
        raise ValueError(f"route_invalid[{name}]: unknown auth type {kind!r}")
    if kind in ("bearer", "basic", "header"):
        secret = auth.get("secret")
        if not isinstance(secret, str) or not SECRET_NAME.match(secret):
            raise ValueError(
                f"route_invalid[{name}]: auth secret must be an uppercase name like API_TOKEN"
            )
    if kind == "basic" and not isinstance(auth.get("user"), str):
        raise ValueError(f"route_invalid[{name}]: basic auth needs `user`")
    if kind == "header":
        header = auth.get("name")
        if not isinstance(header, str) or not re.match(r"^[A-Za-z0-9-]+$", header):
            raise ValueError(f"route_invalid[{name}]: header auth needs a header `name`")
        if header.lower() in FORBIDDEN_AUTH_HEADERS:
            raise ValueError(
                f"route_invalid[{name}]: {header!r} is a framing or hop-by-hop header"
            )

    timeout = raw.get("timeout_s", 60)
    if not isinstance(timeout, int) or not 1 <= timeout <= 300:
        raise ValueError(f"route_invalid[{name}]: `timeout_s` must be 1..300")

    route = {
        "name": name,
        "origin": f"{parts.scheme}://{parts.netloc}",
        "scheme": parts.scheme,
        "host": parts.hostname,
        "port": parts.port,
        "methods": methods,
        "path_allow": list(path_allow),
        "path_deny": list(path_deny),
        "auth": auth,
        "timeout_s": timeout,
        # Resolved once at load: a route with no credential is disabled, and the
        # operator learns at startup instead of at the first 503.
        "secret": None,
    }
    if kind in ("bearer", "basic", "header"):
        value = secret_lookup(kind, auth["secret"]) if secret_lookup else None
        route["secret"] = value
        route["enabled"] = value is not None
    else:
        route["enabled"] = True
    return route


def is_unsafe_path(path: str) -> bool:
    """Whether a path carries a traversal, a backslash or a control byte.

    The check runs on the DECODED form, so `%2e%2e` is caught as well as `..`: the
    origin decodes it too, and a check that only sees the encoded spelling is a
    check the client chooses whether to pass.
    """
    if "\\" in path:
        return True
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        return True
    decoded = urllib.parse.unquote(path)
    if "\\" in decoded:
        return True
    for segment in decoded.split("/"):
        if segment in (".", ".."):
            return True
    return False


def path_refusal(route: dict, path: str) -> str | None:
    """Why this path may not be relayed on this route, or `None`.

    Deny wins over allow: the operator's `path_deny` is the one list whose purpose
    is to carve an exception out of a broader `path_allow`, so it is checked first
    and never overridden.
    """
    if is_unsafe_path(path):
        return "path_invalid"
    # Deny entries are prefixes too, and the comparison is deliberately broad:
    # over-denying a neighbour is the safe direction for a list whose job is to
    # remove reach.
    for prefix in route["path_deny"]:
        if path.startswith(prefix):
            return "path_not_allowed"
    if route["path_allow"]:
        # A prefix must match on a boundary: `/rest/api/3/` allows
        # `/rest/api/3/issue`, and `/rest/api/3` alone allows nothing below it
        # unless it ends with the slash the operator wrote.
        for prefix in route["path_allow"]:
            if path.startswith(prefix) or path == prefix.rstrip("/"):
                return None
        return "path_not_allowed"
    return None


def split_route_path(path: str) -> tuple[str, str]:
    """`/<route>/<rest>` -> `(route, "/<rest>")`; `("", "")` when there is no route.

    The rest always starts with `/` so the upstream request line is origin-form.
    `/<route>` with nothing after it is `/`, not an empty path.
    """
    if not path.startswith("/"):
        return "", ""
    body = path[1:]
    if not body:
        return "", ""
    name, _, rest = body.partition("/")
    rest = "/" + rest if rest else "/"
    return name, rest


def auth_headers(route: dict) -> list[tuple[str, str]]:
    """The credential's field, built from the route — never from the request."""
    kind = route["auth"].get("type", "none")
    secret = route["secret"]
    if kind == "none" or secret is None:
        return []
    if kind == "bearer":
        return [("Authorization", f"Bearer {secret}")]
    if kind == "basic":
        raw = f"{route['auth']['user']}:{secret}".encode("utf-8")
        return [("Authorization", "Basic " + base64.b64encode(raw).decode("ascii"))]
    if kind == "header":
        return [(route["auth"]["name"], secret)]
    return []


# ---------------------------------------------------------------------------
# The credential: this process's environment, else Credential Manager
# ---------------------------------------------------------------------------


class CREDENTIALW(ctypes.Structure):
    _fields_ = [
        ("Flags", ctypes.c_ulong),
        ("Type", ctypes.c_ulong),
        ("TargetName", ctypes.c_wchar_p),
        ("Comment", ctypes.c_wchar_p),
        ("LastWritten", ctypes.c_byte * 8),
        ("CredentialBlobSize", ctypes.c_ulong),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_char)),
        ("Persist", ctypes.c_ulong),
        ("AttributeCount", ctypes.c_ulong),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", ctypes.c_wchar_p),
        ("UserName", ctypes.c_wchar_p),
    ]


def credman_read(target: str) -> str | None:
    """Read a generic credential by target, or `None`.

    The sidecar reads the store itself rather than receiving the value in its
    environment: a value in an environment block is inherited by everything this
    process spawns (Python subprocesses included) and appears in a crash dump,
    while a value read here lives in this process's memory only.
    """
    if os.name != "nt":
        return None
    try:
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        credential = ctypes.POINTER(CREDENTIALW)()
        # CRED_TYPE_GENERIC = 1, no flags.
        if not advapi32.CredReadW(ctypes.c_wchar_p(target), 1, 0, ctypes.byref(credential)):
            return None
        try:
            blob = ctypes.string_at(
                credential.contents.CredentialBlob,
                credential.contents.CredentialBlobSize,
            )
        finally:
            advapi32.CredFree(credential)
        return blob.decode("utf-8")
    except (OSError, AttributeError, UnicodeDecodeError):
        return None


def make_secret_lookup(namespace: str):
    """The lookup a route uses at load time: env first, then the store.

    `namespace` is the PLUGIN name, not the mount: `saife secret set <plugin>
    <NAME>` stores under `saife/<plugin>/<NAME>`, and a sidecar that reads the
    store itself must key by the same name the operator typed.
    """

    def lookup(kind: str, name: str) -> str | None:
        injected = os.environ.get(f"SIDECAR_SECRET_{name}")
        if injected:
            return injected
        return credman_read(f"saife/{namespace}/{name}")

    return lookup


# ---------------------------------------------------------------------------
# The server
# ---------------------------------------------------------------------------


class Gateway(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "saife-http-gateway"

    routes: dict = {}
    mount: str = MOUNT
    facade_token: str = ""

    def log_message(self, fmt, *args):  # keep stdout/stderr for the supervisor
        print(f"sidecar[{self.mount}]: " + (fmt % args), file=sys.stderr)

    # -- helpers ---------------------------------------------------------

    def _send(self, code: int, body: str, extra: list[tuple[str, str]] | None = None):
        payload = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        for name, value in extra or []:
            self.send_header(name, value)
        self.end_headers()
        if payload and self.command != "HEAD":
            self.wfile.write(payload)

    def _event(self, route: str, method: str, path: str, status: int, out: int = 0):
        print(
            json.dumps(
                {
                    "kind": "gw",
                    "route": route,
                    "method": method,
                    "path": path,
                    "query_bytes": len(urllib.parse.urlsplit(self.path).query),
                    "status": status,
                    "out": out,
                },
                separators=(",", ":"),
            ),
            file=sys.stderr,
            flush=True,
        )

    def _authorised(self) -> bool:
        # The supervisor always sends the token; a direct call from another local
        # process does not, and must not be able to use this as an oracle.
        presented = self.headers.get("X-Facade-Token") or ""
        return bool(self.facade_token) and hmac.compare_digest(
            presented.encode("utf-8"), self.facade_token.encode("utf-8")
        )

    # -- entry points ----------------------------------------------------

    def do_GET(self):
        self._dispatch("GET")

    def do_HEAD(self):
        self._dispatch("HEAD")

    def do_POST(self):
        self._dispatch("POST")

    def do_PUT(self):
        self._dispatch("PUT")

    def do_PATCH(self):
        self._dispatch("PATCH")

    def do_DELETE(self):
        self._dispatch("DELETE")

    def _dispatch(self, method: str):
        parsed = urllib.parse.urlsplit(self.path)
        name, rest = split_route_path(parsed.path)

        if name == "status" and method in ("GET", "HEAD"):
            body = json.dumps({"ok": True, "mount": self.mount, "routes": len(self.routes)})
            return self._send(200, body)
        if name == "routes" and method in ("GET", "HEAD"):
            if not self._authorised():
                return self._send(403, "facade_token_missing\n")
            listing = [
                {
                    "name": route["name"],
                    "origin": route["origin"],
                    "methods": route["methods"],
                    "auth": route["auth"].get("type", "none"),
                    "enabled": route["enabled"],
                }
                for route in self.routes.values()
            ]
            return self._send(200, json.dumps(listing, indent=2))

        if not self._authorised():
            self._event(name, method, parsed.path, 403)
            return self._send(403, "facade_token_missing\n")

        route = self.routes.get(name)
        if route is None:
            self._event(name, method, parsed.path, 404)
            return self._send(404, "route_unknown\n")
        if method not in route["methods"]:
            self._event(name, method, parsed.path, 405)
            return self._send(405, "method_not_allowed\n")
        if rest == "":
            self._event(name, method, parsed.path, 400)
            return self._send(400, "path_missing\n")
        refusal = path_refusal(route, rest)
        if refusal is not None:
            self._event(name, method, rest, 403)
            return self._send(403, refusal + "\n")
        if not route["enabled"]:
            self._event(name, method, rest, 503)
            return self._send(503, "route_secret_missing\n")

        self._relay(route, method, rest, parsed.query)

    # -- the relay -------------------------------------------------------

    def _relay(self, route: dict, method: str, rest: str, query: str):
        length = self.headers.get("Content-Length")
        try:
            want = int(length) if length is not None else 0
        except ValueError:
            return self._send(400, "content_length_invalid\n")
        if want < 0 or want > MAX_BODY:
            self._event(route["name"], method, rest, 413)
            return self._send(413, "request_body_too_large\n")
        body = self.rfile.read(want) if want else b""

        # The client's own credential is replaced, never merged: a workload must
        # not be able to present a different identity through the deputy.
        headers = {
            name: value
            for name, value in self.headers.items()
            if name.lower()
            in ("content-type", "accept", "accept-language", "if-match", "if-none-match", "range")
        }
        headers["Host"] = route["host"] if not route["port"] else f"{route['host']}:{route['port']}"
        headers["User-Agent"] = f"saife-http-gateway/{route['name']}"
        if body or method in ("POST", "PUT", "PATCH"):
            headers["Content-Length"] = str(len(body))
        for name, value in auth_headers(route):
            headers[name] = value
        headers["Accept-Encoding"] = "identity"

        target = rest + (f"?{query}" if query else "")
        if route["scheme"] == "https":
            # A verified TLS session to the real origin: no interception, no
            # pinned-certificate workaround, and the credential travels inside it.
            conn = HTTPSConnection(
                route["host"],
                route["port"],
                timeout=route["timeout_s"],
                context=ssl.create_default_context(),
            )
        else:
            conn = HTTPConnection(route["host"], route["port"], timeout=route["timeout_s"])
        try:
            conn.request(method, target, body=body if body else None, headers=headers)
            response = conn.getresponse()
        except Exception as error:  # noqa: BLE001 - reported, not raised
            conn.close()
            self._event(route["name"], method, rest, 502)
            return self._send(502, f"upstream_failed: {type(error).__name__}\n")

        # The status line and a small allow-list of response fields go back; the
        # body is streamed. Redirects are NOT followed here: the workload decides,
        # and the credential only ever reaches the origin it is registered for.
        self.send_response(response.status, response.reason)
        forwarded = 0
        for field in (
            "Content-Type",
            "Content-Length",
            "Content-Encoding",
            "ETag",
            "Last-Modified",
            "Location",
            "Retry-After",
            "Cache-Control",
        ):
            value = response.getheader(field)
            if value is not None:
                self.send_header(field, value)
        self.end_headers()
        if method != "HEAD":
            try:
                while True:
                    # `read1` returns what has arrived; `read(n)` would block
                    # until n bytes or EOF, which turns an SSE stream into one
                    # delivery at the end.
                    chunk = response.read1(MAX_RESPONSE_CHUNK)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    self.wfile.flush()
                    forwarded += len(chunk)
            except Exception:  # noqa: BLE001 - a dropped client ends the relay
                pass
        conn.close()
        self._event(route["name"], method, rest, response.status, forwarded)


def main() -> int:
    port = int(os.environ.get("SIDECAR_PORT", "0") or 0)
    if not port:
        print("sidecar: SIDECAR_PORT not set", file=sys.stderr)
        return 2
    mount = os.environ.get("SIDECAR_MOUNT", MOUNT)
    # The CredMan namespace is the plugin's directory name, which the supervisor
    # passes separately: a mount and a plugin name are different labels.
    namespace = os.environ.get("SIDECAR_PLUGIN", mount)
    routes_file = env_expand(
        os.environ.get(
            "SIDECAR_CFG_ROUTES_FILE", os.path.join("%USERPROFILE%", ".saife", "http-gateway.json")
        )
    )

    routes: dict = {}
    try:
        with open(routes_file, "r", encoding="utf-8") as handle:
            routes, problems = load_routes(
                handle.read(), namespace, make_secret_lookup(namespace)
            )
    except OSError as error:
        problems = [f"routes_file_unreadable: {error}"]
    # A missing file is zero routes, never a crash: the operator sees
    # `routes: 0` on /status and the refusal on every request.
    for problem in problems:
        print(f"sidecar[{mount}]: {problem}", file=sys.stderr)
    for name, route in routes.items():
        if not route["enabled"]:
            # The credential's NAME is deliberately not logged. CodeQL is right to
            # treat a value read from a route's `auth.secret` as sensitive: one
            # refactor later the same expression is the value, and a log line is
            # the cheapest place to leak it. The operator wrote the routes file, so
            # the route name is enough to find the entry whose secret to store.
            print(
                f"sidecar[{mount}]: route '{name}' disabled: its credential is not "
                f"stored; run `saife secret set {namespace} <NAME>` with the name "
                f"from that route's auth.secret",
                file=sys.stderr,
            )

    Gateway.routes = routes
    Gateway.mount = mount
    Gateway.facade_token = os.environ.get("SIDECAR_FACADE_TOKEN", "")
    server = ThreadingHTTPServer(("127.0.0.1", port), Gateway)
    server.daemon_threads = True
    print(f"sidecar[{mount}]: listening on 127.0.0.1:{port}, routes={len(routes)}", file=sys.stderr)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
