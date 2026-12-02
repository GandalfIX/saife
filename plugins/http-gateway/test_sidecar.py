#!/usr/bin/env python3
"""Policy tests for the http-gateway sidecar.

Run from the repository root:

    python -m unittest discover -s plugins/http-gateway -p "test_*.py" -v

Only the pure functions are covered: route validation, path policy, route
selection and credential field building. The server itself is exercised by the
Rust live legs (`plugin::sidecar::tests`, `net::proxy::tests`).
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sidecar  # noqa: E402


def routes_text(routes: dict) -> str:
    return json.dumps({"routes": routes})


class RouteValidation(unittest.TestCase):
    def test_a_minimal_route_loads(self):
        routes, problems = sidecar.load_routes(
            routes_text({"jira": {"origin": "https://acme.atlassian.net"}}), "web"
        )
        self.assertEqual(problems, [])
        self.assertEqual(routes["jira"]["origin"], "https://acme.atlassian.net")
        self.assertEqual(routes["jira"]["methods"], ["GET"])
        self.assertTrue(routes["jira"]["enabled"])

    def test_a_broken_route_is_dropped_and_named(self):
        routes, problems = sidecar.load_routes(
            routes_text(
                {
                    "good": {"origin": "https://good.example"},
                    "bad": {"origin": "ftp://bad.example"},
                }
            ),
            "web",
        )
        self.assertIn("good", routes)
        self.assertNotIn("bad", routes)
        self.assertEqual(len(problems), 1)
        self.assertIn("bad", problems[0])

    def test_plain_http_needs_an_explicit_insecure(self):
        routes, problems = sidecar.load_routes(
            routes_text({"lab": {"origin": "http://192.168.1.20:8000"}}), "web"
        )
        self.assertEqual(routes, {})
        self.assertIn("insecure", problems[0])

        routes, problems = sidecar.load_routes(
            routes_text(
                {"lab": {"origin": "http://192.168.1.20:8000", "insecure": True}}
            ),
            "web",
        )
        self.assertEqual(problems, [])
        self.assertEqual(routes["lab"]["port"], 8000)

    def test_an_origin_cannot_carry_userinfo_a_path_a_query_or_a_fragment(self):
        for origin in (
            "https://user:pass@acme.atlassian.net",
            "https://acme.atlassian.net/rest",
            "https://acme.atlassian.net/?a=b",
            "https://acme.atlassian.net/#frag",
        ):
            routes, problems = sidecar.load_routes(
                routes_text({"r": {"origin": origin}}), "web"
            )
            self.assertEqual(routes, {}, origin)
            self.assertEqual(len(problems), 1, origin)

    def test_an_unknown_method_or_a_bad_secret_name_is_refused(self):
        for route in (
            {"origin": "https://x.example", "methods": ["TRACE"]},
            {"origin": "https://x.example", "auth": {"type": "bearer", "secret": "lower"}},
            {"origin": "https://x.example", "auth": {"type": "basic", "secret": "TOKEN"}},
            {
                "origin": "https://x.example",
                "auth": {"type": "header", "name": "Host", "secret": "TOKEN"},
            },
            {"origin": "https://x.example", "timeout_s": 0},
        ):
            routes, problems = sidecar.load_routes(routes_text({"r": route}), "web")
            self.assertEqual(routes, {}, route)
            self.assertEqual(len(problems), 1, route)

    def test_a_route_whose_secret_is_absent_is_disabled_not_permitted(self):
        routes, _ = sidecar.load_routes(
            routes_text(
                {
                    "jira": {
                        "origin": "https://acme.atlassian.net",
                        "auth": {"type": "bearer", "secret": "JIRA_API_TOKEN"},
                    }
                }
            ),
            "web",
            secret_lookup=lambda kind, name: None,
        )
        self.assertFalse(routes["jira"]["enabled"])
        self.assertIsNone(routes["jira"]["secret"])


class PathPolicy(unittest.TestCase):
    route = {
        "path_allow": ["/rest/api/3/"],
        "path_deny": ["/rest/api/3/user"],
    }

    def test_allow_is_a_prefix_and_an_empty_allow_list_is_everything(self):
        self.assertIsNone(sidecar.path_refusal(self.route, "/rest/api/3/issue/ABC-1"))
        self.assertEqual(
            sidecar.path_refusal(self.route, "/rest/api/2/issue/ABC-1"), "path_not_allowed"
        )
        self.assertIsNone(sidecar.path_refusal({"path_allow": [], "path_deny": []}, "/anything"))

    def test_deny_wins_over_allow(self):
        self.assertEqual(
            sidecar.path_refusal(self.route, "/rest/api/3/user/search"), "path_not_allowed"
        )

    def test_traversal_is_refused_in_both_spellings(self):
        for path in (
            "/rest/api/3/../../admin",
            "/rest/api/3/%2e%2e/%2e%2e/admin",
            "/rest/api/3/./issue",
            "/rest/api/3/issue\\..\\admin",
            "/rest/api/3/issue\x00",
        ):
            self.assertEqual(sidecar.path_refusal({"path_allow": [], "path_deny": []}, path), "path_invalid", path)


class Routing(unittest.TestCase):
    def test_the_first_segment_names_the_route_and_the_rest_stays_a_path(self):
        self.assertEqual(
            sidecar.split_route_path("/jira/rest/api/3/issue/ABC-1"),
            ("jira", "/rest/api/3/issue/ABC-1"),
        )
        self.assertEqual(sidecar.split_route_path("/jira"), ("jira", "/"))
        self.assertEqual(sidecar.split_route_path("/jira/"), ("jira", "/"))
        self.assertEqual(sidecar.split_route_path("/"), ("", ""))
        self.assertEqual(sidecar.split_route_path("/status"), ("status", "/"))

    def test_a_route_name_is_one_lowercase_label(self):
        for name in ("Jira", "../jira", "a/b", "", "a" * 40):
            routes, problems = sidecar.load_routes(
                routes_text({name: {"origin": "https://x.example"}}), "web"
            )
            self.assertEqual(routes, {}, name)
            self.assertEqual(len(problems), 1, name)


class CredentialField(unittest.TestCase):
    def route(self, auth, secret="s3cr3t"):
        return {"auth": auth, "secret": secret}

    def test_bearer_and_basic_and_custom_header(self):
        self.assertEqual(
            sidecar.auth_headers(self.route({"type": "bearer"})),
            [("Authorization", "Bearer s3cr3t")],
        )
        basic = sidecar.auth_headers(
            self.route({"type": "basic", "user": "bot@example.test"})
        )
        self.assertEqual(basic[0][0], "Authorization")
        self.assertTrue(basic[0][1].startswith("Basic "))
        self.assertEqual(
            sidecar.auth_headers(
                self.route({"type": "header", "name": "X-Api-Key"})
            ),
            [("X-Api-Key", "s3cr3t")],
        )

    def test_no_auth_type_and_no_secret_produce_nothing(self):
        self.assertEqual(sidecar.auth_headers(self.route({"type": "none"}, secret=None)), [])
        self.assertEqual(sidecar.auth_headers(self.route({"type": "bearer"}, secret=None)), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
