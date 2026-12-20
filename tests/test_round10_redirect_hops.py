"""Round 10: redirect-hop adjudication in the profile engine.

Before this round the default transport (urllib) followed redirects
blindly: a 302 to a login page surfaced as that page's 200 (false
suspected, or false clean on isolation cells), a hop to a
marker-bearing page confirmed with no chain in evidence, and
credentials could be re-sent cross-origin. Now hops are followed
manually: same-origin only, capped, loop-detected; cross-origin is
blocked and reads not-tested; 302 -> /login with no marker is a
denial. Weak-fire / fixed-silent proof on the round-8 fake app.
"""
import copy
import json
import unittest

from bolaproof import app_profile
from tests.test_round8_app_profile import BASE, PROFILE, FakeApp, _ctx


def _single_cell_profile():
    profile = copy.deepcopy(PROFILE)
    profile["cells"] = [c for c in profile["cells"]
                        if c["name"] == "address-read"]
    return profile


class RedirectApp:
    """Wraps FakeApp; non-owner address reads redirect per mode."""

    def __init__(self, mode, weak=True):
        self.app = FakeApp(weak=weak)
        self.mode = mode
        self.urls = []
        self.seen_headers = []

    def _role(self, headers):
        token = (headers or {}).get("Authorization", "") \
            .replace("Bearer ", "")
        email = self.app.tokens.get(token, "")
        for role in ("owner", "attacker", "bystander"):
            if role in email:
                return role
        return "anonymous"

    def __call__(self, method, url, headers, body):
        self.urls.append(url)
        self.seen_headers.append((url, dict(headers or {})))
        path = url[len(BASE):]
        role = self._role(headers)
        if path == "/login":
            return 200, {}, json.dumps({"page": "login"})
        if self.mode == "login-redirect" and role in (
                "attacker", "bystander") \
                and path.startswith("/api/Addresss/") \
                and method == "GET":
            return 302, {"Location": "/login"}, ""
        if self.mode == "leak-via-hop" and role in (
                "attacker", "bystander") \
                and path.startswith("/api/Addresss/") \
                and "via=hop" not in path and method == "GET":
            return 302, {"Location": path + "?via=hop"}, ""
        if self.mode == "cross-origin" and role in (
                "attacker", "bystander") \
                and path.startswith("/api/Addresss/") \
                and method == "GET":
            return 302, {"Location": "https://evil.example/steal"}, ""
        if self.mode == "loop" and role in ("attacker", "bystander"):
            if path.startswith("/api/Addresss/") and method == "GET":
                return 302, {"Location": "/loop-a"}, ""
            if path == "/loop-a":
                return 302, {"Location": "/loop-b"}, ""
            if path == "/loop-b":
                return 302, {"Location": "/loop-a"}, ""
        if self.mode == "hop-limit" and role in (
                "attacker", "bystander"):
            if path.startswith("/api/Addresss/") and method == "GET":
                return 302, {"Location": "/hop/1"}, ""
            if path.startswith("/hop/"):
                n = int(path.rsplit("/", 1)[1])
                return 302, {"Location": f"/hop/{n + 1}"}, ""
        if self.mode == "login-hop" and path == "/rest/user/login" \
                and method == "POST":
            return 307, {"Location": "/rest/user/login2",
                         "Set-Cookie": "session=hop-cookie; Path=/"}, ""
        if self.mode == "login-hop" and path == "/rest/user/login2":
            return self.app(method, BASE + "/rest/user/login",
                            headers, body)
        if self.mode == "login-cross-origin" \
                and path == "/rest/user/login" and method == "POST":
            return 302, {"Location": "https://evil.example/login"}, ""
        if self.mode == "session-expired" and role in (
                "attacker", "bystander"):
            # Setup whoami already passed; sessions die afterwards.
            self.whoami_seen = getattr(self, "whoami_seen", 0)
            if path == "/rest/user/whoami":
                self.whoami_seen += 1
                if self.whoami_seen > 2:
                    return 302, {"Location": "/login"}, ""
            if path.startswith("/api/Addresss/") and method == "GET":
                return 302, {"Location": "/login"}, ""
        if self.mode == "hop-body-leak" and role in (
                "attacker", "bystander") \
                and path.startswith("/api/Addresss/") \
                and method == "GET":
            canary = next(iter(self.app.addresses.values()))["fullName"]
            return 302, {"Location": "/login"}, \
                json.dumps({"debug": canary})
        # FakeApp routes on bare paths; query strings are ours.
        return self.app(method, BASE + path.split("?")[0], headers, body)


def _run(app):
    return app_profile.run_profile(
        _single_cell_profile(), _ctx(), sandbox=True, transport=app)


class RedirectHopTests(unittest.TestCase):
    def test_login_redirect_is_denial_not_success(self):
        # Fixed app shape: non-owners bounced to /login (200 page).
        # Blind following read this as success-without-marker.
        result = _run(RedirectApp("login-redirect", weak=False))
        cell = result["cells"][0]
        self.assertEqual(cell["state"], "clean")
        self.assertEqual(cell["reason"], "two-nonowners-agree-denied")
        self.assertIn("redirect hop", cell["evidence"])

    def test_leak_via_same_origin_hop_confirms_with_chain(self):
        result = _run(RedirectApp("leak-via-hop", weak=True))
        cell = result["cells"][0]
        self.assertEqual(cell["state"], "confirmed")
        self.assertIn("via redirect hop", cell["evidence"])
        chains = [r.get("redirect_chain") for r in result["requests"]
                  if r.get("redirect_chain")]
        self.assertTrue(chains)

    def test_cross_origin_hop_blocked_never_followed(self):
        app = RedirectApp("cross-origin", weak=True)
        result = _run(app)
        cell = result["cells"][0]
        self.assertEqual(cell["state"], "not-tested")
        self.assertEqual(cell["reason"], "redirect-cross-origin")
        self.assertFalse(any("evil.example" in u for u in app.urls))

    def test_redirect_loop_blocked_and_bounded(self):
        app = RedirectApp("loop", weak=True)
        result = _run(app)
        cell = result["cells"][0]
        self.assertEqual(cell["state"], "not-tested")
        self.assertEqual(cell["reason"], "redirect-loop")
        self.assertIn("loop", cell["evidence"])
        self.assertLess(len(app.urls), 60)

    def test_hop_limit_blocked(self):
        result = _run(RedirectApp("hop-limit", weak=True))
        cell = result["cells"][0]
        self.assertEqual(cell["state"], "not-tested")
        self.assertIn("hop limit", cell["evidence"])

    def test_login_hop_preserves_body_and_cookie(self):
        # 307 login hop: body must survive (login succeeds) and the
        # hop's Set-Cookie must reach later requests for that role.
        app = RedirectApp("login-hop", weak=True)
        result = _run(app)
        self.assertEqual(result["setup_error"], "")
        self.assertEqual(result["cells"][0]["state"], "confirmed")
        whoami = [h for u, h in app.seen_headers
                  if u.endswith("/rest/user/whoami")]
        self.assertTrue(whoami)
        self.assertTrue(all(
            h.get("Cookie") == "session=hop-cookie" for h in whoami))

    def test_cross_origin_login_hop_refused_at_setup(self):
        app = RedirectApp("login-cross-origin", weak=True)
        result = _run(app)
        self.assertIn("login", result["setup_error"])
        self.assertEqual(result["cells"][0]["state"], "not-tested")
        self.assertFalse(any("evil.example" in u for u in app.urls))

    def test_method_rewrite_semantics(self):
        # 302 on POST drops the body (browser semantics); 307 keeps it.
        seen = []

        def transport(method, url, headers, body):
            path = url[len(BASE):]
            seen.append((method, path, body))
            if path == "/submit302":
                return 302, {"Location": "/echo"}, ""
            if path == "/submit307":
                return 307, {"Location": "/echo"}, ""
            return 200, {}, json.dumps({"ok": True})

        runner = app_profile._Runner(_single_cell_profile(),
                                     transport=transport)
        runner.request("owner", "POST", "/submit302",
                       body={"canary": "x"})
        runner.request("owner", "POST", "/submit307",
                       body={"canary": "x"})
        echoes = [(m, b) for m, p, b in seen if p == "/echo"]
        self.assertEqual(echoes, [("GET", None),
                                  ("POST", {"canary": "x"})])


    def test_expired_session_login_hop_is_not_clean(self):
        # Claude round 10: same 302 -> /login, dead session. Without
        # the liveness canary this read clean; now not-tested.
        result = _run(RedirectApp("session-expired", weak=False))
        cell = result["cells"][0]
        self.assertEqual(cell["state"], "not-tested")
        self.assertEqual(cell["reason"], "session-state-ambiguous")

    def test_marker_in_redirect_body_is_a_leak(self):
        result = _run(RedirectApp("hop-body-leak", weak=True))
        cell = result["cells"][0]
        self.assertEqual(cell["state"], "confirmed")
        self.assertTrue(any(r.get("marker_in_hop")
                            for r in result["requests"]))

    def test_origin_tricks_blocked(self):
        for location in ("//evil.example/steal",
                         "http://127.0.0.1@evil.example/steal",
                         "http://localhost:3000/steal"):
            seen = []

            def transport(method, url, headers, body,
                          location=location):
                seen.append(url)
                if url.endswith("/obj"):
                    return 302, {"Location": location}, ""
                return 200, {}, "{}"

            runner = app_profile._Runner(_single_cell_profile(),
                                         transport=transport)
            runner.tokens["attacker"] = "secret-token"
            status, _t, _p, entry = runner.request(
                "attacker", "GET", "/obj")
            self.assertEqual(status, 302, location)
            self.assertIn("cross-origin", entry["redirect_blocked"])
            self.assertEqual(len(seen), 1, location)

    def test_method_status_matrix(self):
        # Fetch-spec rewriting pinned per method x status (Claude r10).
        cases = [("PUT", 301, "PUT"), ("PUT", 302, "PUT"),
                 ("PUT", 303, "GET"), ("PUT", 307, "PUT"),
                 ("DELETE", 302, "DELETE"), ("DELETE", 303, "GET"),
                 ("POST", 301, "GET"), ("POST", 308, "POST")]
        for method, code, expected in cases:
            seen = []

            def transport(m, url, headers, body, code=code):
                seen.append((m, body))
                if url.endswith("/submit"):
                    return code, {"Location": "/echo"}, ""
                return 200, {}, "{}"

            runner = app_profile._Runner(_single_cell_profile(),
                                         transport=transport)
            runner.request("owner", method, "/submit",
                           body={"canary": "x"})
            self.assertEqual(seen[1][0], expected, (method, code))
            if expected == "GET":
                self.assertIsNone(seen[1][1], (method, code))
            else:
                self.assertEqual(seen[1][1], {"canary": "x"},
                                 (method, code))

    def test_write_hop_aborts_verdict(self):
        profile = copy.deepcopy(PROFILE)
        profile["cells"] = [c for c in profile["cells"]
                            if c["name"] == "address-write"]
        app = RedirectApp("plain", weak=True)
        real_call = app.__call__

        def transport(method, url, headers, body):
            path = url[len(BASE):]
            if method == "PUT" and path.startswith("/api/Addresss/"):
                return 307, {"Location": "/api/Addresss/999"}, ""
            return real_call(method, url, headers, body)

        result = app_profile.run_profile(
            profile, _ctx(), sandbox=True, transport=transport)
        cell = result["cells"][0]
        self.assertEqual(cell["state"], "not-tested")
        self.assertIn("redirect hop", cell["evidence"])

    def test_cross_origin_honeypot_receives_nothing(self):
        # Real loopback listeners + default transport: the fixture
        # redirects cross-origin (different port) to a honeypot;
        # it must receive zero requests (Claude round 10 proof).
        import http.server
        import threading

        hits = []

        class Honeypot(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append((self.path, dict(self.headers)))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *a):
                pass

        honeypot = http.server.HTTPServer(("127.0.0.1", 0), Honeypot)
        honeypot_port = honeypot.server_address[1]
        threading.Thread(target=honeypot.serve_forever,
                         daemon=True).start()

        class Fixture(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/redir":
                    self.send_response(302)
                    self.send_header(
                        "Location",
                        f"http://127.0.0.1:{honeypot_port}/steal")
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"{}")

            def log_message(self, *a):
                pass

        fixture = http.server.HTTPServer(("127.0.0.1", 0), Fixture)
        threading.Thread(target=fixture.serve_forever,
                         daemon=True).start()
        try:
            profile = _single_cell_profile()
            profile["base_url"] = \
                f"http://127.0.0.1:{fixture.server_address[1]}"
            runner = app_profile._Runner(profile)  # default transport
            runner.tokens["attacker"] = "secret-token"
            status, _t, _p, entry = runner.request(
                "attacker", "GET", "/redir")
            self.assertEqual(status, 302)
            self.assertIn("cross-origin", entry["redirect_blocked"])
            self.assertEqual(hits, [])
        finally:
            fixture.shutdown()
            honeypot.shutdown()


if __name__ == "__main__":
    unittest.main()
