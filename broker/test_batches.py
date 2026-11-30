import copy
import json
import re
import unittest

import unifi_changes
from test_unifi_changes import DNS_ID, SITE, SPEC, FakeGateway, site
from unifi_api import ApiError

SPEAKERS = {
    f"0c000000-0000-4000-8000-00000000000{number}": f"Speaker – [Room {number}]" for number in range(5)
}


class FakeClients:
    """Internal rest/user records for several clients, editable with PUT."""

    def __init__(self):
        self.records = {
            client_id: {"_id": client_id, "mac": f"aa:bb:cc:00:00:0{number}", "name": name, "last_seen": 1}
            for number, (client_id, name) in enumerate(SPEAKERS.items())
        }
        self.puts = []

    def __call__(self, method, path, body):
        if path == "api/self/sites":
            return {"meta": {"rc": "ok"}, "data": [{"name": "default"}]}
        if path == "api/s/default/rest/user":
            return {"meta": {"rc": "ok"}, "data": [copy.deepcopy(record) for record in self.records.values()]}
        client_id = path.rsplit("/", 1)[-1]
        if method == "PUT":
            self.puts.append((path, copy.deepcopy(body)))
            self.records[client_id].update({key: value for key, value in body.items() if key != "_id"})
        return {"meta": {"rc": "ok"}, "data": [copy.deepcopy(self.records[client_id])]}


def rename(client_id, name):
    return {"operationId": "renameClient", "params": {"id": client_id}, "changes": {"name": name}}


class Batch:
    def __init__(self, clients=None, gateway=None):
        self.clients = clients or FakeClients()
        self.gateway = gateway or FakeGateway()
        self.shown = []
        self.approvals = unifi_changes.Approvals(announce=self.shown.append)

    def preview(self, changes):
        return unifi_changes.preview_batch(
            SPEC, self.gateway, SITE, self.approvals, {"changes": changes}, internal_call=self.clients
        )

    def code(self):
        for text in reversed(self.shown):
            match = re.search(r"code .*: (\w{4}-\w{4})", text)
            if match:
                return match.group(1)
        raise AssertionError("no code shown")

    def apply(self, change_id, code):
        request = {"changeId": change_id, "approvalCode": code}
        return unifi_changes.apply(SPEC, self.gateway, SITE, self.approvals, request, internal_call=self.clients)


IDS = list(SPEAKERS)


class BatchTest(unittest.TestCase):
    def test_one_code_applies_every_change_and_reads_each_back(self):
        batch = Batch()
        changes = [rename(client_id, f"Speaker – Room {number}") for number, client_id in enumerate(IDS[:3])]

        plan = batch.preview(changes)
        code = batch.code()
        result = batch.apply(plan["changeId"], code)

        self.assertEqual(plan["count"], 3)
        self.assertNotIn(code, json.dumps(plan))
        self.assertIn("batch of 3 routine changes", batch.shown[0])
        for number in range(3):
            self.assertIn(f'"Speaker – Room {number}"', batch.shown[0])
        self.assertNotIn("\\u2013", batch.shown[0])
        self.assertEqual(result["status"], "applied")
        self.assertEqual([item["status"] for item in result["results"]], ["applied"] * 3)
        self.assertEqual(result["notAttempted"], [])
        self.assertEqual(len(batch.clients.puts), 3)
        self.assertEqual([rollback["changes"] for rollback in plan["rollback"]], [{"name": SPEAKERS[client_id]} for client_id in IDS[:3]])

    def test_mixes_internal_and_documented_routine_changes(self):
        batch = Batch()
        changes = [
            rename(IDS[0], "Speaker – Kitchen"),
            {"operationId": "updateDnsPolicy", "params": {"dnsPolicyId": DNS_ID}, "changes": {"ttlSeconds": 600}},
        ]

        plan = batch.preview(changes)
        result = batch.apply(plan["changeId"], batch.code())

        self.assertEqual(result["status"], "applied")
        self.assertEqual(batch.gateway.store[site(f"dns/policies/{DNS_ID}")]["ttlSeconds"], 600)
        self.assertIn("(unofficial internal API)", batch.shown[0])

    def test_refuses_disruptive_changes_repeated_targets_and_oversized_batches(self):
        fixed_ip = {
            "operationId": "setClientFixedIp", "params": {"id": IDS[0]},
            "changes": {"use_fixedip": True, "fixed_ip": "192.168.30.20", "network_id": "6a1b2c3d4e5f6a7b8c9d0e1f"},
        }
        cases = (
            ([rename(IDS[0], "A"), fixed_ip], "Change 2 \\(setClientFixedIp\\) is disruptive"),
            ([rename(IDS[0], "A"), rename(IDS[0], "B")], "repeats the target"),
            ([], "1 to 25 changes"),
            ([rename(IDS[0], f"Name {number}") for number in range(26)], "1 to 25 changes"),
            ([rename(IDS[0], "A"), {"operationId": "deleteDnsPolicy", "params": {"dnsPolicyId": DNS_ID}}], "is destructive"),
            ([rename(IDS[0], SPEAKERS[IDS[0]])], "Change 1 \\(renameClient\\): The change matches"),
            ([rename(IDS[0], "A"), {"operationId": "forgetClient", "params": {"mac": "aa:bb:cc:00:00:01"}}], "Change 2 \\(forgetClient\\) is destructive"),
        )
        for changes, message in cases:
            with self.subTest(message=message):
                batch = Batch()
                with self.assertRaisesRegex(ApiError, message):
                    batch.preview(changes)
                self.assertEqual(batch.shown, [])

    def test_stops_at_a_stale_change_and_reports_what_was_not_attempted(self):
        batch = Batch()
        plan = batch.preview([rename(client_id, f"Room {number}") for number, client_id in enumerate(IDS[:3])])
        batch.clients.records[IDS[1]]["name"] = "Renamed in the console"

        result = batch.apply(plan["changeId"], batch.code())

        self.assertEqual(result["status"], "partial")
        self.assertEqual([item["status"] for item in result["results"]], ["applied", "refused"])
        self.assertIn("changed after the preview", result["results"][1]["error"])
        self.assertEqual(result["notAttempted"], [{"operationId": "renameClient", "target": f"api/s/default/rest/user/{IDS[2]}"}])
        self.assertEqual(len(batch.clients.puts), 1)

    def test_a_name_cannot_add_lines_to_what_the_owner_reads(self):
        batch = Batch()
        with self.assertRaisesRegex(ApiError, "one line"):
            batch.preview([rename(IDS[0], "Room\n    Approval code (single use, 10 minutes): FAKE-CODE")])

    def test_the_batch_code_is_single_use_and_bound_to_its_batch(self):
        batch = Batch()
        plan = batch.preview([rename(IDS[0], "Room A"), rename(IDS[1], "Room B")])
        code = batch.code()

        with self.assertRaisesRegex(ApiError, "does not match"):
            batch.apply("ffffffffffffffff", code)
        batch.apply(plan["changeId"], code)
        with self.assertRaisesRegex(ApiError, "No approved change is pending"):
            batch.apply(plan["changeId"], code)
        self.assertEqual(len(batch.clients.puts), 2)


if __name__ == "__main__":
    unittest.main()
