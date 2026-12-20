#!/usr/bin/env python3
"""Policy and protocol tests for the mcp sidecar.

Run from the repository root:

    python -m unittest discover -s plugins/mcp -p "test_*.py" -v

The pure policy functions are exercised directly. The bridge itself is exercised
through the real HTTP face with fixture MCP servers (a stdio child and a local
Streamable HTTP server), each writing the JSON-RPC it received so the tests can
assert on what crossed the boundary.
"""

import concurrent.futures
import http.client
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sidecar  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))

FIXTURE_STDIO = r'''
import json, os, sys, time

LEGACY = os.environ.get("FIXTURE_LEGACY") == "1"
LOG = os.environ.get("FIXTURE_LOG")

def log(event):
    if LOG:
        with open(LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(event) + "\n")

def send(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    mid = msg.get("id")
    if method == "server/discover":
        if LEGACY:
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "no discover"}})
        else:
            send({"jsonrpc": "2.0", "id": mid, "result": {
                "resultType": "complete", "supportedVersions": ["2026-07-28"],
                "capabilities": {"tools": {}}}})
    elif method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
            "serverInfo": {"name": "fixture", "version": "0.1"}}})
    elif method == "notifications/initialized":
        log({"event": "initialized"})
    elif method == "notifications/cancelled":
        log({"event": "cancelled", "requestId": (msg.get("params") or {}).get("requestId")})
    elif method == "tools/call":
        name = (msg.get("params") or {}).get("name")
        args = (msg.get("params") or {}).get("arguments") or {}
        log({"event": "call", "name": name, "id": mid})
        if name == "slow":
            time.sleep(1.5)
        if name == "env":
            seen = {k: os.environ.get(k) for k in ("FIXTURE_TOKEN", "FIXTURE_OTHER") if k in os.environ}
            send({"jsonrpc": "2.0", "id": mid, "result": {"env": seen, "args": args}})
        else:
            send({"jsonrpc": "2.0", "id": mid, "result": {"echo": args}})
    elif mid is not None:
        send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "unknown"}})
'''

FIXTURE_HTTP = r'''
import json, os, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LEGACY = os.environ.get("FIXTURE_LEGACY") == "1"
TOKEN = os.environ.get("FIXTURE_TOKEN", "")
SESSION = "fixture-session-1"
port = int(sys.argv[sys.argv.index("--port") + 1])

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, obj=None, extra=None):
        body = b"" if obj is None else json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            msg = json.loads(raw.decode("utf-8"))
        except ValueError:
            return self._send(400, {"error": "not json"})
        method = msg.get("method")
        mid = msg.get("id")
        auth = self.headers.get("Authorization", "")
        if LEGACY:
            if method == "initialize":
                return self._send(200, {"jsonrpc": "2.0", "id": mid, "result": {
                    "protocolVersion": "2025-11-25", "capabilities": {},
                    "serverInfo": {"name": "fixture-http", "version": "0.1"}}},
                    {"Mcp-Session-Id": SESSION})
            if self.headers.get("Mcp-Session-Id") != SESSION:
                return self._send(400, None)
            if method == "notifications/initialized":
                return self._send(202, None)
            if method == "server/discover":
                return self._send(400, None)  # a legacy 400 without a JSON-RPC body
        else:
            if self.headers.get("MCP-Protocol-Version") != "2026-07-28":
                return self._send(400, {"jsonrpc": "2.0", "id": mid, "error": {
                    "code": -32020, "message": "HeaderMismatch"}})
            if method == "server/discover":
                return self._send(200, {"jsonrpc": "2.0", "id": mid, "result": {
                    "resultType": "complete", "supportedVersions": ["2026-07-28"],
                    "capabilities": {"tools": {}}}})
        if method == "tools/call":
            return self._send(200, {"jsonrpc": "2.0", "id": mid, "result": {
                "token": TOKEN, "auth": auth,
                "args": (msg.get("params") or {}).get("arguments") or {}}})
        return self._send(200, {"jsonrpc": "2.0", "id": mid, "error": {
            "code": -32601, "message": "unknown"}})

ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
'''


def policy_text(servers: dict) -> str:
    return json.dumps({"servers": servers})


class Policy(unittest.TestCase):
    def test_a_minimal_stdio_entry_loads(self):
        policy, problems = sidecar.validate_policy(
            json.loads(policy_text({"github": {"transport": "stdio", "command": ["npx", "-y", "x"]}})),
            "mcp",
        )
        self.assertEqual(problems, [])
        entry = policy["servers"]["github"]
        self.assertEqual(entry["transport"], "stdio")
        self.assertEqual(entry["timeout_s"], sidecar.DEFAULT_TIMEOUT_S)
        self.assertEqual(entry["concurrent"], sidecar.DEFAULT_CONCURRENT)

    def test_two_entries_with_different_credentials_load_and_keep_their_values(self):
        lookup = {"TOKEN_A": "value-a", "TOKEN_B": "value-b"}.get
        raw = json.loads(policy_text({
            "jira-a": {"transport": "stdio", "command": ["srv"], "credential": "TOKEN_A",
                       "credential_env": "VAR_TOKEN"},
            "jira-b": {"transport": "stdio", "command": ["srv"], "credential": "TOKEN_B",
                       "credential_env": "VAR_TOKEN"},
        }))
        policy, problems = sidecar.validate_policy(raw, "mcp", lookup)
        self.assertEqual(problems, [])
        self.assertEqual(policy["servers"]["jira-a"]["credential_value"], "value-a")
        self.assertEqual(policy["servers"]["jira-b"]["credential_value"], "value-b")

    def test_any_problem_refuses_the_whole_policy(self):
        raw = json.loads(policy_text({
            "good": {"transport": "stdio", "command": ["srv"]},
            "bad": {"transport": "stdio", "command": ["srv"], "aegs": ["typo"]},
        }))
        policy, problems = sidecar.validate_policy(raw, "mcp")
        self.assertEqual(policy["servers"], {})
        self.assertEqual(len(problems), 1)
        self.assertIn("bad", problems[0])
        self.assertIn("aegs", problems[0])

    def test_an_http_entry_needs_the_port_placeholder(self):
        raw = json.loads(policy_text({"web": {"transport": "http", "command": ["uvx", "x"]}}))
        policy, problems = sidecar.validate_policy(raw, "mcp")
        self.assertEqual(policy["servers"], {})
        self.assertIn("{port}", problems[0])
        ok = json.loads(policy_text(
            {"web": {"transport": "http", "command": ["uvx", "x", "--port", "{port}"]}}
        ))
        policy, problems = sidecar.validate_policy(ok, "mcp")
        self.assertEqual(problems, [])
        self.assertEqual(policy["servers"]["web"]["path"], "/mcp")

    def test_an_unstored_credential_names_the_secret_and_the_command(self):
        raw = json.loads(policy_text(
            {"jira": {"transport": "stdio", "command": ["srv"], "credential": "TOKEN_A",
                      "credential_env": "VAR_TOKEN"}}
        ))
        policy, problems = sidecar.validate_policy(raw, "mcp", {"TOKEN_A": None}.get)
        self.assertEqual(policy["servers"], {})
        self.assertIn("credential_missing", problems[0])
        self.assertIn("saife secret set mcp TOKEN_A", problems[0])

    def test_credential_needs_an_env_var_name_and_env_may_not_set_it(self):
        base = {"transport": "stdio", "command": ["srv"], "credential": "TOKEN_A"}
        _, problems = sidecar.validate_policy(
            json.loads(policy_text({"x": base})), "mcp", {"TOKEN_A": "v"}.get
        )
        self.assertIn("credential_env", problems[0])
        clash = dict(base, credential_env="VAR_TOKEN", env={"VAR_TOKEN": "x"})
        _, problems = sidecar.validate_policy(
            json.loads(policy_text({"x": clash})), "mcp", {"TOKEN_A": "v"}.get
        )
        self.assertIn("credential_env", problems[0])

    def test_bad_names_shapes_and_numbers_refuse(self):
        cases = [
            {"Bad_Name": {"transport": "stdio", "command": ["srv"]}},
            {"x": {"transport": "sse", "command": ["srv"]}},
            {"x": {"transport": "stdio", "command": []}},
            {"x": {"transport": "stdio", "command": ["-flag"]}},
            {"x": {"transport": "stdio", "command": ["srv"], "timeout_s": 0}},
            {"x": {"transport": "stdio", "command": ["srv"], "concurrent": True}},
            {"x": {"transport": "stdio", "command": ["srv"], "path": "mcp"}},
        ]
        for servers in cases:
            policy, problems = sidecar.validate_policy(json.loads(policy_text(servers)), "mcp")
            self.assertEqual(policy["servers"], {}, servers)
            self.assertTrue(problems, servers)

    def test_unknown_top_level_key_and_zero_entries_refuse(self):
        _, problems = sidecar.validate_policy({"servers": {"a": {"transport": "stdio", "command": ["s"]}}, "extra": 1}, "mcp")
        self.assertTrue(problems)
        _, problems = sidecar.validate_policy({"servers": {}}, "mcp")
        self.assertTrue(problems)
        self.assertIn("policy_unusable", sidecar.startup_refusal(problems, "C:/p.json") or "")
        self.assertIsNone(sidecar.startup_refusal([], "C:/p.json"))

    def test_load_policy_names_the_file_it_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = os.path.join(tmp, "nope.json")
            policy, problems, path = sidecar.load_policy(missing, "mcp")
            self.assertEqual(policy["servers"], {})
            self.assertEqual(path, missing)
            self.assertIn("policy_file_unusable", problems[0])


def _post(port: int, path: str, body, token: str = "tok", extra: dict | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["X-Facade-Token"] = token
    headers.update(extra or {})
    payload = json.dumps(body).encode("utf-8") if isinstance(body, (dict, list)) else body
    conn.request("POST", path, body=payload, headers=headers)
    response = conn.getresponse()
    raw = response.read()
    conn.close()
    return response.status, raw


def _get(port: int, path: str, token: str | None = "tok"):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {}
    if token is not None:
        headers["X-Facade-Token"] = token
    conn.request("GET", path, headers=headers)
    response = conn.getresponse()
    raw = response.read()
    conn.close()
    return response.status, raw


class Bridge(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.stdio_fixture = os.path.join(cls.tmp.name, "fixture_stdio.py")
        cls.http_fixture = os.path.join(cls.tmp.name, "fixture_http.py")
        with open(cls.stdio_fixture, "w", encoding="utf-8") as fh:
            fh.write(FIXTURE_STDIO)
        with open(cls.http_fixture, "w", encoding="utf-8") as fh:
            fh.write(FIXTURE_HTTP)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _entry(self, name: str, raw: dict, credential_lookup=None, cwd: str | None = None):
        spec = sidecar.validate_entry(name, raw, "mcp", credential_lookup)
        return sidecar.Entry(spec, cwd or self.tmp.name)

    def _bridge(self, entries: dict, token: str = "tok"):
        handler = type(
            "H", (sidecar.Handler,), {"entries": entries, "facade_token": token, "mount": "mcp"}
        )
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        # LIFO: close the sockets after the serve loop has stopped, never before.
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        for entry in entries.values():
            self.addCleanup(entry.stop)
        return server.server_address[1]

    def _stdio_entry(self, name="echo", legacy=False, env=None, log=None):
        full_env = {"FIXTURE_LEGACY": "1" if legacy else "0"}
        if log:
            full_env["FIXTURE_LOG"] = log
        full_env.update(env or {})
        entry = self._entry(name, {
            "transport": "stdio",
            "command": [sys.executable, self.stdio_fixture],
            "env": full_env,
            "timeout_s": 10,
        })
        entry.start()
        return entry

    def _http_entry(self, name="web", legacy=False, token="", env=None):
        full_env = {"FIXTURE_LEGACY": "1" if legacy else "0", "FIXTURE_TOKEN": token}
        full_env.update(env or {})
        entry = self._entry(name, {
            "transport": "http",
            "command": [sys.executable, self.http_fixture, "--port", "{port}"],
            "env": full_env,
            "timeout_s": 10,
        })
        entry.start()
        return entry

    # -- routes ----------------------------------------------------------

    def test_status_lists_entries_and_servers_needs_the_token_and_names_only(self):
        entry = self._stdio_entry()
        port = self._bridge({"echo": entry})
        status, body = _get(port, "/status", token=None)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"ok": True, "mount": "mcp", "entries": ["echo"]})
        status, body = _get(port, "/servers", token=None)
        self.assertEqual(status, 403)
        status, body = _get(port, "/servers")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"servers": ["echo"]})

    def test_a_not_ready_entry_answers_503_on_status(self):
        entry = self._stdio_entry()
        entry.state = "starting"
        port = self._bridge({"echo": entry})
        status, body = _get(port, "/status", token=None)
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(body)["entries"], {"echo": "starting"})

    def test_unknown_entry_is_404_and_get_on_mcp_is_405(self):
        entry = self._stdio_entry()
        port = self._bridge({"echo": entry})
        status, body = _post(port, "/mcp/nope", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertEqual(status, 404)
        self.assertIn(b"mcp_unknown_server", body)
        status, body = _get(port, "/mcp/echo")
        self.assertEqual(status, 405)
        status, _ = _post(port, "/mcp/echo", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                          token=None)
        self.assertEqual(status, 403)

    def test_a_body_that_is_not_a_jsonrpc_message_is_400(self):
        port = self._bridge({"echo": self._stdio_entry()})
        status, body = _post(port, "/mcp/echo", b"not json")
        self.assertEqual(status, 400)
        self.assertIn(b"mcp_message_invalid", body)
        status, body = _post(port, "/mcp/echo", {"jsonrpc": "2.0", "id": 1})
        self.assertEqual(status, 400)

    # -- stdio upstreams --------------------------------------------------

    def test_a_modern_stdio_entry_relays_a_tools_call_and_restores_the_client_id(self):
        entry = self._stdio_entry(legacy=False)
        self.assertEqual(entry.era, "modern")
        port = self._bridge({"echo": entry})
        status, body = _post(port, "/mcp/echo", {
            "jsonrpc": "2.0", "id": "client-7", "method": "tools/call",
            "params": {"name": "echo", "arguments": {"text": "hello"},
                       "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}},
        })
        self.assertEqual(status, 200)
        reply = json.loads(body)
        self.assertEqual(reply["id"], "client-7")
        self.assertEqual(reply["result"]["echo"], {"text": "hello"})

    def test_a_legacy_stdio_entry_handshakes_once_and_answers_initialize_from_the_stored_result(self):
        log = os.path.join(self.tmp.name, "legacy-stdio.log")
        entry = self._stdio_entry(legacy=True, log=log)
        self.assertEqual(entry.era, "legacy")
        port = self._bridge({"echo": entry})
        # The agent's own legacy handshake: answered by the bridge, not forwarded.
        status, body = _post(port, "/mcp/echo", {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                       "clientInfo": {"name": "opencode", "version": "1"}},
        })
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["result"]["protocolVersion"], "2025-11-25")
        status, _ = _post(port, "/mcp/echo", {"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertEqual(status, 202)
        with open(log, encoding="utf-8") as fh:
            events = [json.loads(line) for line in fh if line.strip()]
        self.assertEqual([e["event"] for e in events], ["initialized"])
        # A request after the handshake reaches the upstream and comes back.
        status, body = _post(port, "/mcp/echo", {
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "echo", "arguments": {"n": 2}},
        })
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["result"]["echo"], {"n": 2})

    def test_a_notification_is_202_and_never_waits_for_a_reply(self):
        entry = self._stdio_entry()
        port = self._bridge({"echo": entry})
        status, body = _post(port, "/mcp/echo", {
            "jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1},
        })
        self.assertEqual((status, body), (202, b""))

    def test_eight_concurrent_calls_to_one_stdio_entry_all_return_by_id(self):
        entry = self._stdio_entry()
        port = self._bridge({"echo": entry})

        def one(i: int):
            status, body = _post(port, "/mcp/echo", {
                "jsonrpc": "2.0", "id": f"id-{i}", "method": "tools/call",
                "params": {"name": "echo", "arguments": {"i": i}},
            })
            reply = json.loads(body)
            return status, reply["id"], reply["result"]["echo"]["i"]

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(one, range(8)))
        for i, (status, rid, echo) in enumerate(results):
            self.assertEqual((status, rid, echo), (200, f"id-{i}", i))

    def test_two_entries_with_own_credentials_get_only_their_own_environment(self):
        lookup = {"SECRET_A": "token-a", "SECRET_B": "token-b"}.get
        a = self._entry("a", {
            "transport": "stdio", "command": [sys.executable, self.stdio_fixture],
            "credential": "SECRET_A", "credential_env": "FIXTURE_TOKEN",
        }, credential_lookup=lookup)
        b = self._entry("b", {
            "transport": "stdio", "command": [sys.executable, self.stdio_fixture],
            "credential": "SECRET_B", "credential_env": "FIXTURE_TOKEN",
        }, credential_lookup=lookup)
        a.start()
        b.start()
        port = self._bridge({"a": a, "b": b})
        for name, want in (("a", "token-a"), ("b", "token-b")):
            status, body = _post(port, f"/mcp/{name}", {
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "env", "arguments": {}},
            })
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["result"]["env"], {"FIXTURE_TOKEN": want}, name)

    def test_a_client_that_closes_early_sends_a_cancel_to_the_child(self):
        log = os.path.join(self.tmp.name, "cancel.log")
        port = self._bridge({"echo": self._stdio_entry(log=log)})
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        body = json.dumps({
            "jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": {"name": "slow", "arguments": {}},
        }).encode("utf-8")
        head = (
            f"POST /mcp/echo HTTP/1.0\r\nHost: x\r\nX-Facade-Token: tok\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n"
        ).encode("ascii")
        sock.sendall(head + body)
        time.sleep(0.3)  # the child is now sleeping inside the tool call
        sock.close()
        deadline = time.monotonic() + 8
        seen = None
        while time.monotonic() < deadline:
            if os.path.exists(log):
                with open(log, encoding="utf-8") as fh:
                    events = [json.loads(l) for l in fh if l.strip()]
                if any(e["event"] == "cancelled" for e in events):
                    seen = [e for e in events if e["event"] == "cancelled"][0]
                    break
            time.sleep(0.1)
        self.assertIsNotNone(seen, "closing the client must cancel the upstream request")

    # -- http upstreams ---------------------------------------------------

    def test_two_http_entries_of_the_same_server_type_get_own_ports_and_tokens(self):
        a = self._http_entry("web-a", token="token-a")
        b = self._http_entry("web-b", token="token-b")
        self.assertNotEqual(a.port, b.port)
        self.assertEqual(a.era, "modern")
        port = self._bridge({"web-a": a, "web-b": b})
        for name, want in (("web-a", "token-a"), ("web-b", "token-b")):
            status, body = _post(port, f"/mcp/{name}", {
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "echo", "arguments": {"who": name}},
            }, extra={"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call",
                      "Mcp-Name": "echo"})
            self.assertEqual(status, 200, body)
            reply = json.loads(body)
            self.assertEqual(reply["result"]["token"], want)
            self.assertEqual(reply["result"]["args"], {"who": name})

    def test_a_legacy_http_entry_keeps_its_own_session_and_does_not_forward_the_clients(self):
        entry = self._http_entry("web", legacy=True, token="legacy-token")
        self.assertEqual(entry.era, "legacy")
        self.assertEqual(entry.session_id, "fixture-session-1")
        port = self._bridge({"legacy": entry})
        status, body = _post(port, "/mcp/legacy", {
            "jsonrpc": "2.0", "id": "c1", "method": "tools/call",
            "params": {"name": "echo", "arguments": {"x": 1}},
        }, extra={"Mcp-Session-Id": "client-session-should-not-travel",
                  "MCP-Protocol-Version": "2025-06-18"})
        self.assertEqual(status, 200, body)
        reply = json.loads(body)
        self.assertEqual(reply["id"], "c1")
        self.assertEqual(reply["result"]["token"], "legacy-token")

    def test_stop_kills_the_http_server_and_its_port_closes(self):
        entry = self._http_entry("web", token="t")
        port = entry.port
        entry.stop()
        deadline = time.monotonic() + 5
        closed = False
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                    time.sleep(0.1)
            except OSError:
                closed = True
                break
        self.assertTrue(closed, "the upstream port must refuse connections after stop")

    def test_policy_from_the_manifest_uses_the_default_file_and_two_sessions_can_differ(self):
        manifest = json.load(open(os.path.join(HERE, "plugin.json"), encoding="utf-8"))
        self.assertEqual(manifest["name"], "mcp")
        self.assertEqual(manifest["mount"], "mcp")
        ops = {(op["method"], op["path"]) for op in manifest["operations"]}
        self.assertIn(("POST", "/mcp/*"), ops)
        self.assertIn(("GET", "/servers"), ops)
        self.assertIn("policy_file", manifest["config"])
        self.assertEqual(manifest["secrets"], [])
        # The config key reaches the sidecar under the env name it reads.
        self.assertEqual(sidecar.expand_env("%USERPROFILE%/.saife/mcp/default.json"),
                         os.path.expandvars("%USERPROFILE%/.saife/mcp/default.json"))
        self.assertIn("SIDECAR_CFG_POLICY_FILE", open(os.path.join(HERE, "sidecar.py"), encoding="utf-8").read())


if __name__ == "__main__":
    unittest.main(verbosity=2)
