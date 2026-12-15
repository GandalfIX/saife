#!/usr/bin/env python3
"""Unit tests for the gh-gateway sink (the part that spawns gh).

Run from the repository root:

    python plugins/gh-gateway/test_sidecar.py -v

These pin the property CodeQL's py/command-line-injection alert names: the
function that builds the gh argv list must refuse raw request data on its own,
not only because the HTTP handler happened to validate it first. Every refusal
test asserts that **no process was spawned** - a refused request must cost zero
subprocesses, not one that fails later.

They also pin the two controls that make this plugin a narrowing device rather
than a token launderer: the verb list (a call is a declared subcommand path) and
the origin flags (`--repo`/`-R`/`--hostname` cannot move a call off the declared
repo or host, or the `repos` allow-list would be a suggestion).

Stdlib only (unittest), so it runs on the same Python that runs the sidecar.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import sidecar  # noqa: E402 - after sys.path setup

VERBS = ["pr list", "pr view", "api"]
DECLARED = {"verbs": list(VERBS), "repos": ["acme/app"], "workspace": None,
            "max_output_mb": 8, "timeout_s": 2, "concurrent": 2, "host": None}
CRED = "ghp_testtoken_notarealtoken"


def policy(**overrides) -> dict:
    merged = dict(DECLARED, **overrides)
    return merged


def no_spawn(test: unittest.TestCase, attr: str = "Popen"):
    """Patch the spawner so a refused request FAILS the test if it spawns."""

    def boom(*_a, **_k):  # pragma: no cover - only reached on a regression
        test.fail("refused request spawned a process")

    return mock.patch.object(sidecar.subprocess, attr, boom)


class SinkRefusesRawValues(unittest.TestCase):
    """run_gh is the sink: it must not trust its caller (CodeQL py/command-line-injection)."""

    def test_undeclared_verb_is_refused_without_spawning(self):
        with no_spawn(self), mock.patch.object(sidecar, "POLICY", policy()):
            code, body, _meta = sidecar.run_gh("repo delete", None, [], b"",
                                               credential=CRED)
        self.assertEqual(code, 403)
        self.assertIn(b"verb_not_declared", body)

    def test_shell_syntax_verb_is_refused_without_spawning(self):
        with no_spawn(self), mock.patch.object(sidecar, "POLICY", policy()):
            code, _body, _meta = sidecar.run_gh("pr list; id", None, [], b"",
                                                credential=CRED)
        self.assertEqual(code, 400)

    def test_a_verb_that_reads_like_a_flag_is_refused(self):
        # "-R other/repo" as a VERB would be an argument if any refactor ever
        # joined it into the argv; the charset refuses it at the door.
        with no_spawn(self), mock.patch.object(sidecar, "POLICY", policy()):
            code, _body, _meta = sidecar.run_gh("-R", None, [], b"", credential=CRED)
        self.assertEqual(code, 400)

    def test_trailing_newline_verb_is_refused(self):
        # `$` would match before a trailing newline and let a second subcommand
        # through; the charset ends with `\Z`.
        with no_spawn(self), mock.patch.object(sidecar, "POLICY", policy()):
            code, _body, _meta = sidecar.run_gh("pr list\n", None, [], b"",
                                                credential=CRED)
        self.assertEqual(code, 400)

    def test_bad_arg_token_is_refused_without_spawning(self):
        with no_spawn(self), mock.patch.object(sidecar, "POLICY", policy()):
            code, _body, _meta = sidecar.run_gh("pr list", "acme/app", ["a; b"], b"",
                                                credential=CRED)
        self.assertEqual(code, 400)

    def test_an_absolute_path_argument_is_refused(self):
        for token in ("C:\\Users\\example\\.ssh\\id_ed25519", "/etc/passwd",
                      "\\\\server\\share\\x", "c:/windows/win.ini"):
            with self.subTest(token=token), no_spawn(self), \
                    mock.patch.object(sidecar, "POLICY", policy()):
                code, body, _meta = sidecar.run_gh("pr list", "acme/app", ["--body-file", token],
                                                   b"", credential=CRED)
            self.assertEqual(code, 400, body)

    def test_a_traversal_argument_is_refused(self):
        for token in ("docs/../../.ssh/id_ed25519", "..\\..\\secret"):
            with self.subTest(token=token), no_spawn(self), \
                    mock.patch.object(sidecar, "POLICY", policy()):
                code, _body, _meta = sidecar.run_gh("pr list", "acme/app", [token], b"",
                                                    credential=CRED)
            self.assertEqual(code, 400)

    def test_origin_flags_cannot_move_the_call(self):
        for token in ("--repo", "-R", "--repo=other/private", "--hostname", "-H"):
            with self.subTest(token=token), no_spawn(self), \
                    mock.patch.object(sidecar, "POLICY", policy()):
                code, body, _meta = sidecar.run_gh("pr list", "acme/app", [token, "x"],
                                                   b"", credential=CRED)
            self.assertEqual(code, 400, body)
            self.assertIn(b"override the call target", body)

    def test_api_refuses_a_repo_field_with_the_shape_gh_accepts(self):
        # `gh api` has no --repo: appending one made gh answer its usage text.
        with no_spawn(self), mock.patch.object(sidecar, "POLICY", policy()):
            code, body, meta = sidecar.run_gh("api", "acme/app",
                                              ["repos/acme/app/pulls"], b"",
                                              credential=CRED)
        self.assertEqual(code, 400)
        self.assertIn(b"api_takes_no_repo", body)
        self.assertEqual(meta["outcome"], "refused:api_takes_no_repo")

    def test_api_is_exempt_from_the_repo_allow_list(self):
        # A policy that declares `repos` must not make `api` unusable: `api`
        # addresses the repository in its path, and the list cannot bound it.
        FakeProc.mode = "ok"
        with mock.patch.object(sidecar, "POLICY", policy()), \
                mock.patch.object(sidecar.subprocess, "Popen", FakeProc):
            code, _body, _meta = sidecar.run_gh("api", None, ["repos/acme/app/pulls"],
                                                b"", credential=CRED)
        self.assertEqual(code, 200)
        argv = FakeProc.instances[-1].argv
        self.assertNotIn("--repo", argv, "gh api would reject the flag")
        self.assertEqual(argv[1:], ["api", "repos/acme/app/pulls"])

    def test_a_repo_outside_the_allow_list_is_refused(self):
        with no_spawn(self), mock.patch.object(sidecar, "POLICY", policy()):
            code, body, _meta = sidecar.run_gh("pr list", "other/private", [], b"",
                                               credential=CRED)
        self.assertEqual(code, 403)
        self.assertIn(b"repo_not_declared", body)

    def test_an_omitted_repo_is_refused_when_the_policy_declares_repos(self):
        # Otherwise the call runs against whatever remote the working directory
        # has: the allow-list would not be a list of allowed repositories.
        with no_spawn(self), mock.patch.object(sidecar, "POLICY", policy()):
            code, body, _meta = sidecar.run_gh("pr list", None, [], b"", credential=CRED)
        self.assertEqual(code, 400)
        self.assertIn(b"repo_required", body)

    def test_a_malformed_repo_is_refused(self):
        with no_spawn(self), mock.patch.object(sidecar, "POLICY", policy()):
            code, _body, _meta = sidecar.run_gh("pr list", "acme", [], b"",
                                                credential=CRED)
        self.assertEqual(code, 400)

    def test_args_must_be_a_list_of_bounded_length(self):
        with no_spawn(self), mock.patch.object(sidecar, "POLICY", policy()):
            code, _body, _meta = sidecar.run_gh("pr list", "acme/app", "--state open", b"",
                                                credential=CRED)
        self.assertEqual(code, 400)
        with no_spawn(self), mock.patch.object(sidecar, "POLICY", policy()):
            code, _body, _meta = sidecar.run_gh("pr list", "acme/app", ["--x"] * 33, b"",
                                                credential=CRED)
        self.assertEqual(code, 400)

    def test_no_credential_is_a_named_503_without_spawning(self):
        with no_spawn(self), mock.patch.object(sidecar, "POLICY", policy()):
            code, body, meta = sidecar.run_gh("pr list", "acme/app", [], b"", credential="")
        self.assertEqual(code, 503)
        self.assertIn(b"credential_missing", body)
        self.assertIn(b"saife secret set gh-gateway GITHUB_TOKEN", body,
                      "the refusal must name the command that fixes it")
        self.assertEqual(meta["outcome"], "no_credential")

    def test_a_missing_binary_is_refused_at_the_sink(self):
        with mock.patch.object(sidecar, "POLICY", policy()), \
                mock.patch.object(sidecar, "GH_BIN", None), no_spawn(self):
            code, body, meta = sidecar.run_gh("pr list", "acme/app", [], b"", credential=CRED)
        self.assertEqual(code, 502)
        self.assertIn(b"gh_not_found", body)
        self.assertEqual(meta["outcome"], "gh_not_found")


class SinkBuildsAnArgvList(unittest.TestCase):
    """The positive path: a list, gh first, one token per argument."""

    def test_declared_verb_and_args_become_one_argv_element_each(self):
        FakeProc.mode = "ok"
        with mock.patch.object(sidecar, "POLICY", policy()), \
                mock.patch.object(sidecar.subprocess, "Popen", FakeProc):
            code, body, meta = sidecar.run_gh(
                "pr list", "acme/app", ["--state", "open", "--limit", "20"], b"payload",
                credential=CRED)

        self.assertEqual(code, 200)
        self.assertEqual(body, b"ok")
        self.assertEqual(meta["output_bytes"], 2)
        proc = FakeProc.instances[-1]
        argv = proc.argv
        self.assertIsInstance(argv, list, "argv list, never a shell line")
        self.assertTrue(os.path.isabs(argv[0]), f"gh is spawned by absolute path: {argv[0]}")
        self.assertEqual(argv[0], sidecar.GH_BIN, "the binary is resolved once at startup")
        self.assertEqual(argv[1:3], ["pr", "list"], "the verb is split into subcommands")
        self.assertEqual(argv[3:5], ["--repo", "acme/app"])
        self.assertEqual(argv[5:], ["--state", "open", "--limit", "20"],
                         "every argument is exactly one argv element")
        # The feed runs on its own thread, so give it a bounded moment: the
        # assertion is that stdin REACHES the child, not that it arrives before
        # this line executes.
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and proc.stdin.data != b"payload":
            time.sleep(0.01)
        self.assertEqual(proc.stdin.data, b"payload", "stdin is fed to the child")

    def test_no_repo_means_no_repo_flag(self):
        FakeProc.mode = "ok"
        with mock.patch.object(sidecar, "POLICY", policy(repos=[])), \
                mock.patch.object(sidecar.subprocess, "Popen", FakeProc):
            code, _body, _meta = sidecar.run_gh("api", None, ["repos/acme/app/pulls"], b"",
                                                credential=CRED)
        self.assertEqual(code, 200)
        argv = FakeProc.instances[-1].argv
        self.assertNotIn("--repo", argv)
        self.assertEqual(argv[1:], ["api", "repos/acme/app/pulls"])

    def test_a_leading_slash_api_path_is_refused_with_the_accepted_spelling(self):
        # `--input` reads a FILE for the same verb, so the absolute-path shape is
        # refused for every verb; `gh api` accepts the path without the slash.
        with no_spawn(self), mock.patch.object(sidecar, "POLICY", policy(repos=[])):
            code, body, _meta = sidecar.run_gh("api", None, ["/rate_limit"], b"",
                                               credential=CRED)
        self.assertEqual(code, 400)
        self.assertIn(b"repos/owner/name", body, "the refusal names the accepted spelling")

    def test_the_workspace_is_the_cwd_when_declared(self):
        FakeProc.mode = "ok"
        with mock.patch.object(sidecar, "POLICY", policy(workspace="C:/work")), \
                mock.patch.object(sidecar.subprocess, "Popen", FakeProc):
            self.assertEqual(sidecar.run_gh("pr list", "acme/app", [], b"",
                                            credential=CRED)[0], 200)
        self.assertEqual(FakeProc.instances[-1].cwd, "C:/work")


class TheChildEnvironmentIsMinimal(unittest.TestCase):
    """The token reaches gh; the sidecar's other secrets and the user's own gh
    login do NOT."""

    def test_the_token_is_present_and_the_sidecar_secrets_are_not(self):
        with mock.patch.dict(os.environ, {"SIDECAR_FACADE_TOKEN": "facade-x",
                                          "SIDECAR_SECRET_GITHUB_TOKEN": "secret-x"}), \
                mock.patch.object(sidecar, "POLICY", policy()):
            env = sidecar.child_env("token-value")
        self.assertEqual(env["GH_TOKEN"], "token-value")
        self.assertNotIn("SIDECAR_FACADE_TOKEN", env, "the facade token must not reach gh")
        self.assertNotIn("SIDECAR_SECRET_GITHUB_TOKEN", env,
                         "the value arrives as GH_TOKEN, not under the supervisor's name")

    def test_the_config_directory_is_plugin_private(self):
        env = sidecar.child_env("t")
        config = Path(env["GH_CONFIG_DIR"])
        self.assertIn("gh-gateway", str(config),
                      "the child must not read the user's hosts.yml")
        self.assertNotIn("GitHub CLI", str(config))
        self.assertTrue(config.is_dir(), "the directory is created before the first call")

    def test_two_plugin_copies_do_not_share_a_config_directory(self):
        # Two sessions against different repositories install two plugin copies
        # that share the mount `gh`; keying the directory by mount would let their
        # gh processes write one config file concurrently.
        with mock.patch.object(sidecar, "PLUGIN", "gh-acme"):
            one = sidecar.gh_config_dir()
        with mock.patch.object(sidecar, "PLUGIN", "gh-other"):
            two = sidecar.gh_config_dir()
        self.assertNotEqual(one, two)
        self.assertIn("gh-acme", one)
        self.assertIn("gh-other", two)

    def test_prompts_are_disabled(self):
        env = sidecar.child_env("t")
        self.assertEqual(env["GH_PROMPT_DISABLED"], "1",
                         "an interactive prompt would hang until the timeout")

    def test_a_declared_host_becomes_gh_host(self):
        with mock.patch.object(sidecar, "POLICY", policy(host="ghe.example.test")):
            env = sidecar.child_env("t")
        self.assertEqual(env["GH_HOST"], "ghe.example.test")
        self.assertNotIn("GH_HOST", sidecar.child_env("t"), "github.com is the default")


class PolicyIsValidatedAtLoad(unittest.TestCase):
    """A policy is accepted whole or refused whole: partial acceptance hides a typo."""

    def _validate(self, data) -> tuple[dict, list[str]]:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            return sidecar.validate_policy(data)

    def test_a_good_policy_survives_intact(self):
        got, problems = self._validate({
            "verbs": ["pr list", "api"], "repos": ["acme/app"],
            "max_output_mb": 4, "timeout_s": 30, "concurrent": 3})
        self.assertEqual(problems, [])
        self.assertEqual(got["verbs"], ["pr list", "api"])
        self.assertEqual((got["max_output_mb"], got["timeout_s"], got["concurrent"]),
                         (4, 30, 3))

    def test_one_bad_verb_refuses_the_whole_policy(self):
        got, problems = self._validate({"verbs": ["pr list", "pr list; id"]})
        self.assertTrue(problems)
        self.assertEqual(got["verbs"], [],
                         "ten good verbs and one typo must not become ten verbs")

    def test_an_empty_verb_list_is_refused(self):
        got, problems = self._validate({"verbs": []})
        self.assertTrue(problems)
        self.assertEqual(got["verbs"], [])

    def test_a_bad_repo_refuses_the_policy(self):
        got, problems = self._validate({"verbs": ["pr list"], "repos": ["acme"]})
        self.assertTrue(problems)
        self.assertEqual(got["verbs"], [])

    def test_out_of_range_numbers_refuse_the_policy(self):
        for key, value in (("max_output_mb", 0), ("max_output_mb", "8"),
                           ("timeout_s", 0), ("timeout_s", 10000),
                           ("concurrent", 99), ("concurrent", True)):
            with self.subTest(key=key, value=value):
                got, problems = self._validate({"verbs": ["pr list"], key: value})
                self.assertTrue(problems)
                self.assertEqual(got["verbs"], [])

    def test_a_missing_workspace_is_dropped_but_the_policy_stands(self):
        got, problems = self._validate({"verbs": ["pr list"],
                                        "workspace": "%NO_SUCH_VAR_XYZ%\\nope"})
        self.assertEqual(problems, [])
        self.assertIsNone(got["workspace"], "a stale path falls back to the plugin directory")

    def test_a_missing_file_means_zero_verbs_rather_than_a_crash(self):
        with contextlib.redirect_stderr(io.StringIO()):
            policy_, problems, path = sidecar.load_policy(
                str(Path(tempfile.gettempdir()) / "no-such-policy.json"))
        self.assertEqual(policy_["verbs"], [])
        self.assertTrue(problems, "the reason must travel with the empty policy")
        self.assertTrue(path.endswith("no-such-policy.json"), path)

    def test_a_broken_file_means_zero_verbs(self):
        tmp = Path(tempfile.mkdtemp(prefix="saife-gh-policy-"))
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        broken = tmp / "policy.json"
        broken.write_text("{not json", encoding="utf-8")
        with contextlib.redirect_stderr(io.StringIO()):
            policy_, problems, path = sidecar.load_policy(str(broken))
        self.assertEqual(policy_["verbs"], [])
        self.assertTrue(problems)
        self.assertEqual(path, str(broken))

    def test_an_unknown_key_refuses_the_whole_policy(self):
        # A policy is a security control edited by hand, so a typo is an error.
        # `aegs` for `args` reads like it carries default arguments; ignoring it
        # would leave the operator believing the calls look like the file.
        got, problems = self._validate({"verbs": ["pr list"],
                                        "aegs": ["60", "--json", "reviews"]})
        self.assertTrue(problems)
        self.assertIn("aegs", problems[0])
        self.assertEqual(got["verbs"], [])

    def test_startup_refusal_names_the_file_it_read(self):
        _policy, problems = self._validate({"verbs": [],
                                            "repos": ["acme/app"]})
        why = sidecar.startup_refusal({"verbs": []}, problems, r"C:\x\gh-gateway.json")
        self.assertIsNotNone(why)
        self.assertIn("policy_unusable", why)
        self.assertIn(r"C:\x\gh-gateway.json", why,
                      "the operator must learn WHICH file was read")
        self.assertIn("verbs", why, "and the first reason")
        self.assertIsNone(sidecar.startup_refusal({"verbs": ["pr list"]}, [], "p",
                                                  "token-value", "GITHUB_TOKEN"),
                          "a usable policy with a credential serves")

        missing = sidecar.startup_refusal({"verbs": ["pr list"]}, [], "p", "", "ACME_TOKEN")
        self.assertIsNotNone(missing)
        self.assertIn("credential_missing", missing)
        self.assertIn("saife secret set gh-gateway ACME_TOKEN", missing,
                      "the refusal must name the secret AND the command")


class GhBinaryIsResolvedAtStartup(unittest.TestCase):
    """L-M (the ssh-gateway finding, applied here): a bare name is a cwd search."""

    def _root(self, with_gh: bool) -> Path:
        root = Path(tempfile.mkdtemp(prefix="saife-ghroot-"))
        self.addCleanup(lambda: shutil.rmtree(root, ignore_errors=True))
        if with_gh:
            exe = root / "GitHub CLI" / "gh.exe"
            exe.parent.mkdir(parents=True)
            exe.write_bytes(b"")
        return root

    def test_the_installed_cli_is_preferred(self):
        root = self._root(with_gh=True)
        resolved = sidecar.resolve_gh_binary(str(root))
        self.assertEqual(resolved, str(root / "GitHub CLI" / "gh.exe"))
        self.assertTrue(os.path.isabs(resolved))

    def test_a_host_without_the_installer_falls_back_to_path(self):
        root = self._root(with_gh=False)
        with mock.patch.object(sidecar.shutil, "which", lambda _name: "C:/tools/gh.exe"):
            self.assertEqual(sidecar.resolve_gh_binary(str(root)), "C:/tools/gh.exe")

    def test_nothing_resolves_to_none_rather_than_a_guess(self):
        root = self._root(with_gh=False)
        with mock.patch.object(sidecar.shutil, "which", lambda _name: None):
            self.assertIsNone(sidecar.resolve_gh_binary(str(root)))

    def test_main_refuses_to_start_without_a_gh_binary(self):
        err = io.StringIO()
        with mock.patch.object(sidecar, "GH_BIN", None), contextlib.redirect_stderr(err):
            self.assertEqual(sidecar.main(), 2, "a sidecar that cannot spawn gh must not serve")
        self.assertIn("gh_executable_not_found", err.getvalue(),
                      "the refusal must be a NAMED startup error")

    def test_main_refuses_to_serve_a_policy_with_no_verb(self):
        # A healthy plugin that answers 403 to everything is the failure mode the
        # health gate exists to catch: refuse the session and say why.
        err = io.StringIO()
        with mock.patch.object(sidecar, "POLICY", policy(verbs=[])), \
                mock.patch.object(sidecar, "POLICY_PROBLEMS", ["verbs must be ..."]), \
                mock.patch.object(sidecar, "POLICY_PATH", r"C:\x\gh-gateway.json"), \
                mock.patch.object(sidecar, "PORT", 5999), \
                contextlib.redirect_stderr(err):
            self.assertEqual(sidecar.main(), 2)
        message = err.getvalue()
        self.assertIn("policy_unusable", message)
        self.assertIn(r"C:\x\gh-gateway.json", message)

    def test_the_spawn_uses_the_resolved_absolute_binary(self):
        absolute = "C:/Program Files/GitHub CLI/gh.exe"
        FakeProc.mode = "ok"
        with mock.patch.object(sidecar, "POLICY", policy()), \
                mock.patch.object(sidecar, "GH_BIN", absolute), \
                mock.patch.object(sidecar.subprocess, "Popen", FakeProc):
            self.assertEqual(sidecar.run_gh("pr list", "acme/app", [], b"",
                                            credential=CRED)[0], 200)
        self.assertEqual(FakeProc.instances[-1].argv[0], absolute)


# ---- HTTP-level behaviour -------------------------------------------------
# A REAL ThreadingHTTPServer with subprocess.Popen replaced by a controllable
# fake: concurrency, output bounding, kill paths and the audit record are
# exercised through the same code the supervisor talks to.


class FakeStdout:
    def __init__(self, proc):
        self._proc = proc

    def read(self, n: int) -> bytes:
        mode = self._proc.mode
        if mode == "ok":
            if self._proc.payload:
                out, self._proc.payload = self._proc.payload[:n], self._proc.payload[n:]
                return out
            return b""
        if mode == "block":
            while not self._proc.killed:
                self._proc.killed_event.wait(0.02)
            return b""
        if mode == "flood":
            if self._proc.killed:
                return b""
            time.sleep(0.001)
            return b"x" * n
        return b""


class FakeProc:
    instances: "list[FakeProc]" = []
    mode = "ok"

    class _Stdin:
        def __init__(self):
            self.data = b""

        def write(self, b):
            self.data += b

        def close(self):
            pass

        def flush(self):
            pass

    def __init__(self, argv, stdin=None, stdout=None, stderr=None, cwd=None, env=None,
                 **_kw):
        self.argv = list(argv)
        self.stdin = self._Stdin() if stdin is not None else None
        self.stderr = stderr
        self.stdout = FakeStdout(self)
        self.cwd = cwd
        self.env = env or {}
        self.payload = b"ok"
        self.killed = False
        self.killed_event = threading.Event()
        self.returncode = 0
        if self.mode == "auth":
            # gh with a rejected token: non-zero exit, the reason on stderr, and
            # no stdout the caller could mistake for an answer.
            self.returncode = 4
            self.stderr.write(b"gh: Bad credentials (HTTP 401)\r\n")
            self.stderr.flush()
        if self.mode == "scope":
            # gh authenticated and GitHub refused the WRITE: exit 1 and a GraphQL
            # error, with no 401 anywhere in it.
            self.returncode = 1
            self.stderr.write(b"failed to create review: GraphQL: Resource not "
                              b"accessible by personal access token "
                              b"(addPullRequestReview)\r\n")
            self.stderr.flush()
        FakeProc.instances.append(self)

    def kill(self):
        self.killed = True
        self.killed_event.set()
        self.returncode = -9

    def wait(self, timeout=None):
        return self.returncode


class HttpFixture:
    def __init__(self, policy_overrides: dict | None = None, mode: str = "ok",
                 max_concurrent: int = 2, credential: str = CRED):
        self._policy = policy(**(policy_overrides or {}))
        self._mode = mode
        self._max = max_concurrent
        self._credential = credential
        self.audit: "list[dict]" = []
        self.base = ""

    def __enter__(self):
        FakeProc.instances = []
        FakeProc.mode = self._mode
        self._patches = [
            mock.patch.object(sidecar, "TOKEN", "test-token"),
            mock.patch.object(sidecar, "POLICY", self._policy),
            mock.patch.object(sidecar, "CREDENTIAL", self._credential),
            mock.patch.object(sidecar, "GH_BIN", "C:/Program Files/GitHub CLI/gh.exe"),
            mock.patch.object(sidecar, "EXEC_PERMITS",
                              threading.BoundedSemaphore(self._max)),
            mock.patch.object(sidecar.subprocess, "Popen", FakeProc),
            mock.patch.object(sidecar, "audit",
                             lambda fields: self.audit.append({"op": "EXEC", "mount": "gh",
                                                               **fields})),
        ]
        for p in self._patches:
            p.start()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), sidecar.Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        for p in reversed(self._patches):
            p.stop()
        FakeProc.mode = "ok"  # never leak a blocking/flooding fake into the next test

    def post(self, body: dict, timeout: float = 15):
        req = urllib.request.Request(
            self.base + "/exec", method="POST", data=json.dumps(body).encode(),
            headers={"X-Facade-Token": "test-token"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def post_and_hang_up(self, body: dict) -> None:
        s = socket.create_connection(("127.0.0.1", self.server.server_address[1]),
                                     timeout=5)
        payload = json.dumps(body).encode()
        s.sendall(f"POST /exec HTTP/1.0\r\nHost: gh\r\nX-Facade-Token: test-token\r\n"
                  f"Content-Length: {len(payload)}\r\n\r\n".encode() + payload)
        s.close()


def status_code_of(resp: bytes) -> int:
    """The status line's code, failing loudly when the connection was dropped."""
    line = resp.split(b"\r\n", 1)[0] if resp else b""
    parts = line.split()
    assert parts and parts[0].startswith(b"HTTP/"), (
        f"no HTTP status line - the connection was dropped: {resp[:120]!r}")
    return int(parts[1])


def raw_post(fx: "HttpFixture", headers: str, body: bytes = b"",
             timeout: float = 5) -> bytes:
    """One raw request on a socket whose write side stays OPEN until the reply."""
    sock = socket.create_connection(("127.0.0.1", fx.server.server_address[1]),
                                    timeout=timeout)
    try:
        sock.sendall(headers.encode("ascii") + body)
        sock.settimeout(timeout)
        chunks = []
        while True:
            try:
                data = sock.recv(4096)
            except socket.timeout as exc:
                raise AssertionError(
                    f"the sidecar did not answer within {timeout}s - it is waiting on a "
                    "body the client never offered to close"
                ) from exc
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)
    finally:
        sock.close()


class ExecPath(unittest.TestCase):
    def test_success_replies_the_bytes_and_audits_the_call(self):
        with HttpFixture() as fx:
            code, body = fx.post({"verb": "pr list", "repo": "acme/app",
                                  "args": ["--state", "open"], "stdin": "hi"})
            self.assertEqual((code, body), (200, b"ok"))
            self.assertTrue(fx.audit, "every /exec must leave an audit record")
            rec = fx.audit[-1]
            self.assertEqual(rec["op"], "EXEC")
            self.assertEqual(rec["verb"], "pr list")
            self.assertEqual(rec["repo"], "acme/app")
            self.assertEqual(rec["status"], 200)
            self.assertEqual(rec["output_bytes"], 2)
            self.assertEqual(rec["stdin_bytes"], 2)
            self.assertIn("args_sha256", rec, "args by digest, never verbatim")
            self.assertNotIn("--state", json.dumps(rec),
                             "the audit must not carry the raw arguments")

    def test_a_rejected_token_is_a_named_502_with_the_remedy(self):
        with HttpFixture(mode="auth") as fx:
            code, body = fx.post({"verb": "pr list", "repo": "acme/app"})
        self.assertEqual(code, 502)
        self.assertIn(b"credential_rejected", body)
        self.assertIn(b"saife secret set gh-gateway GITHUB_TOKEN", body,
                      "the operator must be told how to fix it")
        self.assertIn(b"Bad credentials", body, "gh's own error is surfaced")

    def test_a_token_without_the_needed_scope_is_a_named_502(self):
        # gh authenticates, GitHub refuses the WRITE, and the message is a GraphQL
        # error rather than a 401 - the fix is a permission, not a new token.
        with HttpFixture({"verbs": ["pr review"]}, mode="scope") as fx:
            code, body = fx.post({"verb": "pr review", "repo": "acme/app",
                                  "args": ["60", "--comment", "--body-file", "-"]})
        self.assertEqual(code, 502)
        self.assertIn(b"token_scope_insufficient", body)
        self.assertIn(b"Pull requests: Read and write", body,
                      "the refusal must name the permission to grant")
        self.assertIn(b"Resource not accessible", body, "gh's own error is surfaced")
        self.assertEqual(fx.audit[-1]["outcome"], "token_scope_insufficient")

    def test_a_verb_outside_the_policy_is_403_and_audited(self):
        with HttpFixture() as fx:
            self.assertEqual(fx.post({"verb": "repo delete", "repo": "acme/app"})[0], 403)
            rec = fx.audit[-1]
            self.assertEqual(rec["status"], 403)
            self.assertIn("verb_not_declared", rec["outcome"])
            self.assertEqual(FakeProc.instances, [], "a refusal costs zero processes")

    def test_a_repo_override_argument_is_refused_end_to_end(self):
        with HttpFixture() as fx:
            code, body = fx.post({"verb": "pr list", "repo": "acme/app",
                                  "args": ["-R", "other/private"]})
        self.assertEqual(code, 400)
        self.assertIn(b"override the call target", body)
        self.assertEqual(FakeProc.instances, [])

    def test_exec_slots_are_bounded_and_busy_is_a_named_503(self):
        with HttpFixture(mode="block", max_concurrent=2) as fx:
            results = []
            lock = threading.Lock()

            def call():
                r = fx.post({"verb": "pr list", "repo": "acme/app"}, timeout=20)
                with lock:
                    results.append(r[0])

            threads = [threading.Thread(target=call) for _ in range(4)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(30)
            self.assertEqual(len(FakeProc.instances), 2,
                             "only the permitted slots may spawn gh")
            self.assertEqual(results.count(503), 2, f"exactly the over-cap calls refuse: {results}")
            self.assertEqual(results.count(504), 2, f"the two holders time out: {results}")

    def test_output_cap_kills_the_child_instead_of_buffering_it(self):
        with HttpFixture({"max_output_mb": 1}, mode="flood") as fx:
            code, body = fx.post({"verb": "pr list", "repo": "acme/app"}, timeout=30)
            self.assertEqual(code, 502)
            self.assertIn(b"output exceeds max_output_mb", body)
            self.assertTrue(FakeProc.instances[0].killed,
                            "the child must be killed at the cap")

    def test_timeout_kills_the_child(self):
        with HttpFixture({"timeout_s": 1}, mode="block") as fx:
            started = time.monotonic()
            code, _body = fx.post({"verb": "pr list", "repo": "acme/app"}, timeout=30)
            self.assertEqual(code, 504)
            self.assertLess(time.monotonic() - started, 10)
            self.assertTrue(FakeProc.instances[0].killed, "a timed-out gh must not run on")

    def test_a_hung_up_client_kills_the_child(self):
        with HttpFixture({"timeout_s": 60}, mode="block") as fx:
            fx.post_and_hang_up({"verb": "pr list", "repo": "acme/app"})
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and not (
                    FakeProc.instances and FakeProc.instances[0].killed):
                time.sleep(0.02)
            self.assertTrue(FakeProc.instances, "the call must have reached the spawn")
            self.assertTrue(FakeProc.instances[0].killed,
                            "when the caller is gone the gh child must be killed")

    def test_status_reports_the_credential_and_the_verb_count(self):
        with HttpFixture() as fx:
            with urllib.request.urlopen(fx.base + "/status", timeout=5) as r:
                payload = json.loads(r.read())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["mount"], "gh")
        self.assertEqual(payload["verbs"], len(VERBS))
        self.assertTrue(payload["credential"])
        self.assertIn("credential_name", payload,
                      "the name is not a secret and tells an agent what to ask for")

    def test_verbs_is_token_gated_and_names_no_host_path(self):
        with HttpFixture() as fx:
            with self.assertRaises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(fx.base + "/verbs", timeout=5)
            self.assertEqual(caught.exception.code, 401,
                             "a caller without the facade token gets 401")
        with HttpFixture() as fx:
            req = urllib.request.Request(fx.base + "/verbs",
                                         headers={"X-Facade-Token": "test-token"})
            with urllib.request.urlopen(req, timeout=5) as r:
                payload = json.loads(r.read())
        self.assertEqual(payload["verbs"], VERBS)
        self.assertNotIn("workspace", payload, "a host path is not the workload's business")

    def test_a_standalone_call_without_the_token_is_401(self):
        with HttpFixture() as fx:
            req = urllib.request.Request(fx.base + "/exec", method="POST",
                                         data=json.dumps({"verb": "pr list"}).encode())
            with self.assertRaises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(req, timeout=5)
        self.assertEqual(caught.exception.code, 401)

    def test_a_missing_credential_is_a_503_end_to_end(self):
        with HttpFixture(credential="") as fx:
            code, body = fx.post({"verb": "pr list", "repo": "acme/app"})
        self.assertEqual(code, 503)
        self.assertIn(b"credential_missing", body)
        self.assertEqual(FakeProc.instances, [])


class MalformedFramingIsContained(unittest.TestCase):
    """The contracts the ssh-gateway hardening established, re-pinned here: a
    malformed frame gets a bounded, named refusal and never spawns anything."""

    def _post_raw(self, fx, extra_headers: str, body: bytes = b"") -> bytes:
        head = ("POST /exec HTTP/1.0\r\nHost: gh\r\nX-Facade-Token: test-token\r\n"
                f"{extra_headers}\r\n")
        return raw_post(fx, head, body)

    def _assert_contained(self, fx, resp: bytes) -> None:
        code = status_code_of(resp)
        self.assertGreaterEqual(code, 400, f"a malformed frame must be refused: {resp[:200]!r}")
        self.assertLess(code, 600, f"expected an HTTP error reply: {resp[:200]!r}")
        self.assertEqual(FakeProc.instances, [], "no gh may be spawned for a malformed frame")
        self.assertEqual(fx.audit, [], "no EXEC record: the request never became a call")

    def test_negative_content_length_is_refused_not_read_to_eof(self):
        with HttpFixture() as fx:
            self._assert_contained(fx, self._post_raw(fx, "Content-Length: -1\r\n"))

    def test_non_numeric_content_length_gets_a_clean_reply(self):
        with HttpFixture() as fx:
            self._assert_contained(fx, self._post_raw(fx, "Content-Length: abc\r\n"))

    def test_chunked_transfer_encoding_is_rejected_by_name(self):
        payload = json.dumps({"verb": "pr list"}).encode()
        body = f"{len(payload):x}\r\n".encode("ascii") + payload + b"\r\n0\r\n\r\n"
        with HttpFixture() as fx:
            resp = self._post_raw(fx, "Transfer-Encoding: chunked\r\n", body)
            self._assert_contained(fx, resp)
            self.assertIn(b"transfer-encoding", resp.lower())


class NothingSensitiveIsRendered(unittest.TestCase):
    def test_the_audit_never_carries_the_token(self):
        with HttpFixture() as fx:
            fx.post({"verb": "pr list", "repo": "acme/app", "args": ["--state", "open"]})
        rendered = json.dumps(fx.audit)
        self.assertNotIn(CRED, rendered)
        self.assertNotIn("ghp_", rendered, "no token prefix may reach the log")

    def test_the_refused_verb_message_names_the_verb_only(self):
        with HttpFixture() as fx:
            body = fx.post({"verb": "repo delete", "repo": "acme/app"})[1]
        self.assertIn(b"repo delete", body)
        self.assertNotIn(CRED.encode(), body)




class TheCredentialComesFromThePolicy(unittest.TestCase):
    """One plugin directory, several policies, several tokens.

    The supervisor resolves the names a MANIFEST declares, so a policy that names
    `ACME_TOKEN` can only be served by the sidecar reading the store itself. These
    pin the order: the supervisor's value first, then the store, then nothing.
    """

    def _validate(self, data):
        import contextlib
        import io as _io
        err = _io.StringIO()
        with contextlib.redirect_stderr(err):
            return sidecar.validate_policy(data)

    def test_a_policy_may_name_its_credential(self):
        policy, problems = self._validate({"verbs": ["pr list"],
                                           "credential": "ACME_TOKEN"})
        self.assertEqual(problems, [])
        # The validated policy must CARRY the name: a key that is checked and then
        # dropped on the way out is a setting that silently does nothing.
        self.assertEqual(policy["credential"], "ACME_TOKEN")

    def test_a_credential_name_must_be_an_env_var_suffix(self):
        for bad in ("acme_token", "ACME-TOKEN", "1TOKEN", "", "ACME TOKEN", "A" * 65):
            with self.subTest(bad=bad):
                _policy, problems = self._validate({"verbs": ["pr list"], "credential": bad})
                self.assertTrue(problems, f"must refuse {bad!r}")

    def test_the_default_is_the_name_the_manifest_declares(self):
        name, value, source = sidecar.resolve_credential(
            {}, environ={}, reader=lambda _t: None)
        self.assertEqual((name, value, source), ("GITHUB_TOKEN", "", None))

    def test_the_supervisor_value_wins_and_the_store_is_not_consulted(self):
        calls = []

        def reader(target):
            calls.append(target)
            return "from-store"

        name, value, source = sidecar.resolve_credential(
            {"credential": "ACME_TOKEN"},
            environ={"SIDECAR_SECRET_ACME_TOKEN": "from-env"},
            reader=reader)
        self.assertEqual((name, value, source), ("ACME_TOKEN", "from-env", "env"))
        self.assertEqual(calls, [], "one resolution path, not two")

    def test_the_store_is_read_at_the_plugin_namespace(self):
        seen = []

        def reader(target):
            seen.append(target)
            return "from-store"

        name, value, source = sidecar.resolve_credential(
            {"credential": "ACME_TOKEN"}, environ={}, reader=reader)
        self.assertEqual((name, value, source), ("ACME_TOKEN", "from-store", "credman"))
        self.assertEqual(seen, [f"saife/{sidecar.PLUGIN}/ACME_TOKEN"])

    def test_a_vault_that_fails_is_no_value_rather_than_a_crash(self):
        def reader(_target):
            raise OSError("access denied")

        name, value, source = sidecar.resolve_credential(
            {"credential": "ACME_TOKEN"}, environ={}, reader=reader)
        self.assertEqual((name, value, source), ("ACME_TOKEN", "", None))





if __name__ == "__main__":
    unittest.main(verbosity=2)
