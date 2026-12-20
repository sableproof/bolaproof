"""Round 8: declarative app-profile BOLA confirmation.

Fake transport shaped like a real Express app (email login, nested
authentication.token, data envelopes) — weak variant leaks owner
objects to the attacker, fixed variant blocks. Every state must be
earned by control + marker/state evidence, never status alone.
"""
import json
import unittest

from bolaproof import app_profile, idor

BASE = "http://127.0.0.1:3000"

PROFILE = {
    "name": "fake-juice-like",
    "base_url": BASE,
    "auth": {
        "register": {"path": "/api/Users",
                     "body": {"email": "{{email}}", "password": "{{password}}"}},
        "login": {"path": "/rest/user/login",
                  "body": {"email": "{{email}}", "password": "{{password}}"},
                  "token_path": "authentication.token",
                  "capture": {"basket_id": "authentication.bid"}},
        "whoami": {"path": "/rest/user/whoami",
                   "capture": {"user_id": "user.id"}},
    },
    "seeds": [
        {"name": "address", "method": "POST", "path": "/api/Addresss",
         "body": {"fullName": "{{canary}}", "city": "Cairo"},
         "capture": {"address_id": "data.id"}},
    ],
    "cells": [
        {"name": "basket-read", "method": "GET",
         "path": "/rest/basket/{{owner_basket_id}}",
         "marker": {"path": "data.UserId", "value": "{{owner_user_id}}"}},
        {"name": "address-read", "method": "GET",
         "path": "/api/Addresss/{{address_id}}",
         "marker": {"substring": "{{canary}}"}},
        {"name": "address-write", "method": "PUT",
         "path": "/api/Addresss/{{address_id}}",
         "write": {"read_path": "/api/Addresss/{{address_id}}",
                   "state_path": "data.fullName",
                   "body": {"fullName": "{{canary}}", "city": "Cairo"}}},
        {"name": "wallet-isolation", "method": "GET",
         "path": "/rest/wallet/balance", "kind": "isolation",
         "marker": {"substring": "13.37"}},
    ],
}


class FakeApp:
    """Weak: any authed user reads/writes any object. Fixed: owner only."""

    def __init__(self, weak=True, flaky=False):
        self.weak = weak
        self.flaky = flaky
        self.users = {}          # email -> {id, password, basket}
        self.tokens = {}         # token -> email
        self.addresses = {}      # id -> {fullName, owner}
        self.next_id = 100
        self.basket_reads = 0

    def __call__(self, method, url, headers, body):
        path = url[len(BASE):]
        body = body or {}
        email = self.tokens.get(
            (headers or {}).get("Authorization", "").replace("Bearer ", ""))

        def reply(status, payload):
            return status, {}, json.dumps(payload)

        if path == "/api/Users" and method == "POST":
            self.next_id += 1
            self.users[body["email"]] = {
                "id": self.next_id, "password": body["password"],
                "basket": self.next_id + 500}
            return reply(201, {"data": {"id": self.next_id}})
        if path == "/rest/user/login" and method == "POST":
            user = self.users.get(body.get("email"))
            if not user or user["password"] != body.get("password"):
                return reply(401, {"error": "invalid"})
            token = f"tok-{user['id']}-secret"
            self.tokens[token] = body["email"]
            return reply(200, {"authentication": {
                "token": token, "bid": user["basket"],
                "umail": body["email"]}})
        if not email:
            return reply(401, {"error": "unauthenticated"})
        me = self.users[email]
        if path == "/rest/user/whoami":
            return reply(200, {"user": {"id": me["id"], "email": email}})
        if path.startswith("/rest/basket/") and method == "GET":
            self.basket_reads += 1
            basket_id = int(path.rsplit("/", 1)[1])
            owner = next((u for u in self.users.values()
                          if u["basket"] == basket_id), None)
            if owner is None:
                return reply(404, {"error": "not found"})
            if self.flaky and owner["id"] != me["id"] \
                    and self.basket_reads == 2:
                return reply(403, {"error": "forbidden"})
            if not self.weak and owner["id"] != me["id"]:
                return reply(403, {"error": "forbidden"})
            return reply(200, {"data": {"id": basket_id,
                                        "UserId": owner["id"]}})
        if path == "/api/Addresss" and method == "POST":
            self.next_id += 1
            self.addresses[self.next_id] = {
                "fullName": body["fullName"], "owner": email}
            return reply(201, {"data": {"id": self.next_id,
                                        "fullName": body["fullName"]}})
        if path.startswith("/api/Addresss/"):
            addr_id = int(path.rsplit("/", 1)[1])
            addr = self.addresses.get(addr_id)
            if not addr:
                return reply(404, {"error": "not found"})
            if method == "GET":
                if not self.weak and addr["owner"] != email:
                    return reply(403, {"error": "forbidden"})
                return reply(200, {"data": {"id": addr_id,
                                            "fullName": addr["fullName"]}})
            if method == "PUT":
                if not self.weak and addr["owner"] != email:
                    return reply(403, {"error": "forbidden"})
                addr["fullName"] = body["fullName"]
                return reply(200, {"data": {"id": addr_id,
                                            "fullName": addr["fullName"]}})
        if path == "/rest/wallet/balance":
            owner_email = next(e for e in self.users
                               if "owner" in e)
            balance = 13.37 if email == owner_email else 0
            return reply(200, {"data": {"balance": balance}})
        return reply(404, {"error": "no route"})


def _ctx():
    link = idor.ProjectLink(staging_url=BASE)
    return idor.prove_ownership(link, allow_loopback_lab=True)


def _run(app, sandbox=True, profile=None):
    return app_profile.run_profile(
        profile or PROFILE, _ctx(), sandbox=sandbox, transport=app)


class AppProfileTests(unittest.TestCase):
    def test_weak_app_confirms_read_and_write_cells(self):
        result = _run(FakeApp(weak=True))
        states = {c["name"]: c["state"] for c in result["cells"]}
        self.assertEqual(states["basket-read"], "confirmed")
        self.assertEqual(states["address-read"], "confirmed")
        self.assertEqual(states["address-write"], "confirmed")
        self.assertEqual(states["wallet-isolation"], "clean")
        self.assertEqual(result["summary"]["confirmed"], 3)
        self.assertEqual(result["summary"]["total"], 4)

    def test_fixed_app_is_clean_everywhere(self):
        result = _run(FakeApp(weak=False))
        states = {c["name"]: c["state"] for c in result["cells"]}
        self.assertEqual(set(states.values()), {"clean"})

    def test_each_cell_repeated_twice(self):
        result = _run(FakeApp(weak=True))
        for cell in result["cells"]:
            self.assertEqual(len(cell["runs"]), 2, cell["name"])

    def test_flaky_repeats_demote_to_suspected(self):
        result = _run(FakeApp(weak=True, flaky=True))
        basket = next(c for c in result["cells"]
                      if c["name"] == "basket-read")
        self.assertEqual(basket["state"], "suspected")

    def test_write_cell_refused_outside_sandbox(self):
        profile = json.loads(json.dumps(PROFILE))
        del profile["auth"]["register"]
        app = FakeApp(weak=True)
        # No accounts exist on the fake app, so login must fail.
        result = app_profile.run_profile(
            profile, _ctx(), sandbox=False, transport=app)
        # No accounts exist -> setup fails honestly, nothing confirmed.
        self.assertTrue(result["setup_error"])
        self.assertEqual(result["summary"]["confirmed"], 0)

    def test_registration_refused_outside_sandbox(self):
        result = _run(FakeApp(weak=True), sandbox=False)
        self.assertIn("sandbox", result["setup_error"])
        self.assertEqual(result["summary"]["not-tested"], 4)

    def test_sandbox_requires_loopback(self):
        profile = json.loads(json.dumps(PROFILE))
        profile["base_url"] = "https://example.com"
        ctx = idor.prove_ownership(
            idor.ProjectLink(staging_url=BASE), allow_loopback_lab=True)
        with self.assertRaises(Exception):
            app_profile.run_profile(profile, ctx, sandbox=True,
                                    transport=FakeApp())

    def test_secrets_never_in_evidence(self):
        result = _run(FakeApp(weak=True))
        blob = json.dumps(result)
        self.assertNotIn("tok-", blob)
        self.assertNotIn("password", blob.lower().replace(
            "passwords", ""))
        for entry in result["requests"]:
            self.assertNotIn("body", entry)
            self.assertIn("body_sha256", entry)

    def test_missing_seed_capture_is_not_tested_with_reason(self):
        profile = json.loads(json.dumps(PROFILE))
        profile["seeds"][0]["capture"] = {"address_id": "data.nope"}
        result = _run(FakeApp(weak=True), profile=profile)
        address = next(c for c in result["cells"]
                       if c["name"] == "address-read")
        self.assertEqual(address["state"], "not-tested")
        self.assertIn("missing variables", address["evidence"])

    def test_control_failure_is_not_tested_not_clean(self):
        profile = json.loads(json.dumps(PROFILE))
        profile["cells"] = [{
            "name": "ghost", "method": "GET", "path": "/rest/basket/999999",
            "marker": {"path": "data.UserId", "value": "{{owner_user_id}}"}}]
        result = _run(FakeApp(weak=True), profile=profile)
        self.assertEqual(result["cells"][0]["state"], "not-tested")

    def test_profile_validation_names_missing_fields(self):
        with self.assertRaises(app_profile.ProfileError):
            app_profile.validate_profile({"name": "x"})
        bad = json.loads(json.dumps(PROFILE))
        del bad["cells"][2]["write"]
        with self.assertRaises(app_profile.ProfileError):
            app_profile.validate_profile(bad)

    def test_evidence_hash_present_and_stable_shape(self):
        result = _run(FakeApp(weak=True))
        self.assertEqual(len(result["evidence_sha256"]), 64)


class SabotageTests(unittest.TestCase):
    """Claude round 8: broken profiles must never read as clean."""

    def test_public_marker_is_public_exposure_not_bola(self):
        app = FakeApp(weak=True)
        def transport(method, url, headers, body):
            if not (headers or {}).get("Authorization") \
                    and "/rest/basket/" in url:
                return 200, {}, json.dumps(
                    {"data": {"UserId": list(app.users.values())[0]["id"]}})
            return app(method, url, headers, body)
        result = app_profile.run_profile(
            PROFILE, _ctx(), sandbox=True, transport=transport)
        basket = next(c for c in result["cells"]
                      if c["name"] == "basket-read")
        self.assertEqual(basket["state"], "public-exposure")

    def test_attacker_positive_control_required_for_clean(self):
        profile = json.loads(json.dumps(PROFILE))
        profile["cells"] = [{
            "name": "basket-read", "method": "GET",
            "path": "/rest/basket/{{owner_basket_id}}",
            "marker": {"path": "data.UserId",
                       "value": "{{owner_user_id}}"},
            "attacker_control": {
                "path": "/rest/basket/424242",
                "marker": {"path": "data.UserId",
                           "value": "{{attacker_user_id}}"}},
        }]
        result = _run(FakeApp(weak=False), profile=profile)
        self.assertEqual(result["cells"][0]["state"], "not-tested")
        self.assertIn("positive control", result["cells"][0]["evidence"])

    def test_attacker_positive_control_passes_on_own_object(self):
        profile = json.loads(json.dumps(PROFILE))
        profile["cells"][0]["attacker_control"] = {
            "path": "/rest/basket/{{attacker_basket_id}}",
            "marker": {"path": "data.UserId",
                       "value": "{{attacker_user_id}}"},
        }
        result = _run(FakeApp(weak=False), profile=profile)
        basket = next(c for c in result["cells"]
                      if c["name"] == "basket-read")
        self.assertEqual(basket["state"], "clean")

    def test_identity_collision_refuses(self):
        app = FakeApp(weak=True)
        def transport(method, url, headers, body):
            status, h, text = app(method, url, headers, body)
            if url.endswith("/rest/user/whoami"):
                return 200, {}, json.dumps({"user": {"id": 7}})
            return status, h, text
        result = app_profile.run_profile(
            PROFILE, _ctx(), sandbox=True, transport=transport)
        self.assertIn("identity collision", result["setup_error"])
        self.assertEqual(result["summary"]["confirmed"], 0)
        self.assertEqual(result["summary"]["clean"], 0)

    def test_hostile_profile_absolute_url_rejected(self):
        profile = json.loads(json.dumps(PROFILE))
        profile["cells"][0]["path"] = "https://evil.example/rest/basket/1"
        with self.assertRaises(app_profile.ProfileError):
            app_profile.validate_profile(profile)
        profile = json.loads(json.dumps(PROFILE))
        profile["seeds"][0]["path"] = "//evil.example/api/Addresss"
        with self.assertRaises(app_profile.ProfileError):
            app_profile.validate_profile(profile)

    def test_garbage_token_never_clean(self):
        app = FakeApp(weak=False)
        def transport(method, url, headers, body):
            status, h, text = app(method, url, headers, body)
            if url.endswith("/rest/user/login") and \
                    body and "attacker" in body.get("email", ""):
                payload = json.loads(text)
                payload["authentication"]["token"] = "garbage"
                return status, h, json.dumps(payload)
            return status, h, text
        result = app_profile.run_profile(
            PROFILE, _ctx(), sandbox=True, transport=transport)
        self.assertTrue(result["setup_error"])
        self.assertEqual(result["summary"]["clean"], 0)


class CookieJarTests(unittest.TestCase):
    def test_whoami_cookie_carried_per_role(self):
        app = FakeApp(weak=True)
        seen = {}
        def transport(method, url, headers, body):
            status, h, text = app(method, url, headers, body)
            if url.endswith("/rest/user/login"):
                email = body["email"]
                h = {"Set-Cookie": f"token=cookie-for-{email}; Path=/"}
                return status, h, text
            if url.endswith("/rest/user/whoami"):
                seen[headers.get("Authorization", "")] = \
                    headers.get("Cookie", "")
            return status, h, text
        result = app_profile.run_profile(
            PROFILE, _ctx(), sandbox=True, transport=transport)
        self.assertEqual(result["setup_error"], "")
        cookies = set(seen.values())
        self.assertEqual(len(cookies), 3)  # owner/attacker/bystander isolated
        self.assertTrue(all(c.startswith("token=cookie-for-")
                            for c in cookies))
        blob = json.dumps(result)
        self.assertNotIn("cookie-for-", blob)  # never in evidence


class BystanderTests(unittest.TestCase):
    """Round 9: two unrelated non-owners must agree.

    Attacker-only leak = possible explicit share; bystander-only
    leak = possible attacker-specific block. Both are suspected,
    never confirmed/clean on one account's evidence."""

    def _role_transport(self, app, block_role=None, path_part="/rest/basket/"):
        """Wrap app, 403-ing one named role on matching paths."""
        tokens = {}  # token -> role, learned at login
        def transport(method, url, headers, body):
            auth = (headers or {}).get("Authorization", "")
            role = tokens.get(auth.replace("Bearer ", ""))
            if role == block_role and path_part in url:
                return 403, {}, json.dumps({"error": "forbidden"})
            status, h, text = app(method, url, headers, body)
            if url.endswith("/rest/user/login") and status == 200:
                email = (body or {}).get("email", "")
                for name in ("owner", "attacker", "bystander"):
                    if f"-{name}-" in email:
                        tokens[json.loads(text)["authentication"]
                               ["token"]] = name
            return status, h, text
        return transport

    def _basket_state(self, result):
        return next(c for c in result["cells"]
                    if c["name"] == "basket-read")

    def test_attacker_only_leak_is_suspected_not_confirmed(self):
        app = FakeApp(weak=True)
        result = app_profile.run_profile(
            PROFILE, _ctx(), sandbox=True,
            transport=self._role_transport(app, block_role="bystander"))
        basket = self._basket_state(result)
        self.assertEqual(basket["state"], "suspected")
        self.assertIn("explicit share", basket["evidence"])

    def test_bystander_only_leak_is_suspected_not_clean(self):
        app = FakeApp(weak=True)
        result = app_profile.run_profile(
            PROFILE, _ctx(), sandbox=True,
            transport=self._role_transport(app, block_role="attacker"))
        basket = self._basket_state(result)
        self.assertEqual(basket["state"], "suspected")
        self.assertIn("disagree", basket["evidence"])

    def test_both_non_owners_leak_confirms_with_evidence(self):
        result = _run(FakeApp(weak=True))
        basket = self._basket_state(result)
        self.assertEqual(basket["state"], "confirmed")
        self.assertIn("attacker AND bystander", basket["evidence"])

    def test_clean_requires_both_non_owners_denied(self):
        result = _run(FakeApp(weak=False))
        basket = self._basket_state(result)
        self.assertEqual(basket["state"], "clean")
        self.assertIn("both non-owners", basket["evidence"])

    def test_write_disagreement_is_suspected_and_state_restored(self):
        app = FakeApp(weak=True)
        result = app_profile.run_profile(
            PROFILE, _ctx(), sandbox=True,
            transport=self._role_transport(
                app, block_role="bystander", path_part="/api/Addresss/"))
        write = next(c for c in result["cells"]
                     if c["name"] == "address-write")
        # Bystander PUT blocked, attacker PUT changed state: suspected.
        # (Bystander GET on read_path is also blocked, but owner
        # re-reads decide state, so adjudication still works.)
        self.assertEqual(write["state"], "suspected")
        self.assertIn("disagree", write["evidence"])
        for addr in app.addresses.values():
            self.assertNotIn("bolaproof-attack-", addr["fullName"])
            self.assertNotIn("bolaproof-bystander-", addr["fullName"])

    def test_suspected_reason_codes_are_machine_readable(self):
        app = FakeApp(weak=True)
        result = app_profile.run_profile(
            PROFILE, _ctx(), sandbox=True,
            transport=self._role_transport(app, block_role="bystander"))
        basket = self._basket_state(result)
        self.assertEqual(basket["reason"],
                         "attacker-only-leak-possible-share")
        clean = _run(FakeApp(weak=False))
        self.assertEqual(self._basket_state(clean)["reason"],
                         "two-nonowners-agree-denied")

    def test_delete_write_cell_refused_order_effects(self):
        profile = json.loads(json.dumps(PROFILE))
        profile["cells"] = [{
            "name": "address-delete", "method": "DELETE",
            "path": "/api/Addresss/{{address_id}}",
            "write": {"read_path": "/api/Addresss/{{address_id}}",
                      "state_path": "data.fullName",
                      "body": {"fullName": "{{canary}}"}}}] 
        result = _run(FakeApp(weak=True), profile=profile)
        cell = result["cells"][0]
        self.assertEqual(cell["state"], "not-tested")
        self.assertIn("order effects", cell["evidence"])

    def test_bystander_identity_collision_refuses(self):
        app = FakeApp(weak=True)
        seen = []
        def transport(method, url, headers, body):
            status, h, text = app(method, url, headers, body)
            if url.endswith("/rest/user/whoami"):
                seen.append(1)
                if len(seen) >= 2:  # attacker and bystander same id
                    return 200, {}, json.dumps({"user": {"id": 7}})
            return status, h, text
        result = app_profile.run_profile(
            PROFILE, _ctx(), sandbox=True, transport=transport)
        self.assertIn("identity collision", result["setup_error"])
        self.assertEqual(result["summary"]["confirmed"], 0)
        self.assertEqual(result["summary"]["clean"], 0)


if __name__ == "__main__":
    unittest.main()
