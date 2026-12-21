"""Round 11: ownership-transfer write adjudication.

Found Dec 21 running the Juice Shop three-build matrix legs B/C:
stock address-write read suspected ("success status but state
unchanged") while leg C (unscoped address GET) read confirmed.
Mechanism in Juice Shop 20.5.0: PUT /api/Addresss/:id runs
appendUserId() then a generic finale update by id, so a non-owner
write stamps the writer as owner; the owner-scoped re-read then
denies the real owner. The engine now checks the writer's own
re-read for the unique attempt canary when the owner re-read is
denied. A denied write leaves the canary nowhere, so this cannot
manufacture a confirmation — pinned by the sabotage variants.
"""
import copy
import unittest

from tests.test_round8_app_profile import PROFILE, FakeApp, _run


class TransferApp(FakeApp):
    """GET owner-scoped; PUT by id stamps writer as owner (Juice
    Shop appendUserId + finale shape)."""

    def __init__(self, drop_body=False, deny_write=False):
        super().__init__(weak=False)
        self.drop_body = drop_body
        self.deny_write = deny_write

    def __call__(self, method, url, headers, body):
        path = url[len("http://127.0.0.1:3000"):]
        if path.startswith("/api/Addresss/") and method == "PUT":
            import json
            email = self.tokens.get(
                (headers or {}).get("Authorization", "")
                .replace("Bearer ", ""))
            if not email:
                return 401, {}, json.dumps({"error": "unauthenticated"})
            addr_id = int(path.rsplit("/", 1)[1])
            addr = self.addresses.get(addr_id)
            if not addr:
                return 404, {}, json.dumps({"error": "not found"})
            if self.deny_write and addr["owner"] != email:
                return 403, {}, json.dumps({"error": "forbidden"})
            if not self.drop_body:
                addr["fullName"] = (body or {})["fullName"]
            addr["owner"] = email  # ownership transfer stamp
            return 200, {}, json.dumps(
                {"data": {"id": addr_id, "fullName": addr["fullName"]}})
        return super().__call__(method, url, headers, body)


def _write_cell(result):
    return next(c for c in result["cells"]
                if c["name"] == "address-write")


class OwnershipTransferTests(unittest.TestCase):
    def test_transfer_write_confirms_via_writer_reread(self):
        cell = _write_cell(_run(TransferApp()))
        self.assertEqual(cell["state"], "confirmed")
        self.assertEqual(
            cell["reason"],
            "two-nonowners-agree-ownership-transfer")
        self.assertIn("ownership transfer", cell["evidence"])

    def test_denied_write_stays_clean_no_false_confirm(self):
        cell = _write_cell(_run(TransferApp(deny_write=True)))
        self.assertEqual(cell["state"], "clean")

    def test_transfer_without_canary_never_confirms(self):
        # Sabotage: ownership moves but the canary body is dropped;
        # writer re-read shows the old value, so no confirmation.
        cell = _write_cell(_run(TransferApp(drop_body=True)))
        self.assertNotEqual(cell["state"], "confirmed")

    def test_read_cell_unaffected_by_transfer_shape(self):
        result = _run(TransferApp())
        states = {c["name"]: c["state"] for c in result["cells"]}
        self.assertEqual(states["address-read"], "clean")

    def test_dead_owner_session_never_confirms_transfer(self):
        # Claude round 11 sabotage: owner session dies mid-run, so
        # the denied owner re-read proves nothing about transfer.
        class DeadOwnerApp(TransferApp):
            def __call__(self, method, url, headers, body):
                path = url[len("http://127.0.0.1:3000"):]
                email = self.tokens.get(
                    (headers or {}).get("Authorization", "")
                    .replace("Bearer ", ""))
                if path == "/rest/user/whoami" and email \
                        and "owner" in email and self.addresses:
                    import json
                    return 401, {}, json.dumps({"error": "expired"})
                return super().__call__(method, url, headers, body)
        cell = _write_cell(_run(DeadOwnerApp()))
        self.assertNotEqual(cell["state"], "confirmed")

    def test_profile_fixture_is_the_round8_one(self):
        # Guard: this suite adjudicates the same profile shape the
        # Juice Shop matrix uses (PUT + read_path + state_path).
        profile = copy.deepcopy(PROFILE)
        write = next(c for c in profile["cells"]
                     if c["name"] == "address-write")
        self.assertEqual(write["write"]["state_path"], "data.fullName")


if __name__ == "__main__":
    unittest.main()
