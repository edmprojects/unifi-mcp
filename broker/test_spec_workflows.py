"""Every documented operation, exercised with bodies and responses built from the spec.

`sample` builds a minimal valid value for any request or response schema
(first variant, required fields), so each read and each create, update,
delete cycle runs through the real engine without hand-written fixtures.
"""

import json
from pathlib import Path
import re
import unittest
import uuid

import unifi_api
import unifi_changes
from test_unifi_changes import SITE, Session

SPEC = unifi_api.ApiSpec.load(Path(__file__).resolve().parent.parent / "spec" / "network-11.0.104.openapi.json")
SECRET = "planted-secret-value"
UNDOCUMENTED = "planted-undocumented-field"


def sample(schema, required_only=True, seen=()):
    """A minimal value the schema accepts, following the first variant."""
    if "$ref" in schema:
        name = schema["$ref"].rsplit("/", 1)[-1]
        if seen.count(name) > 1:
            return None
        return sample(SPEC.schemas[name], required_only, seen + (name,))
    discriminator = schema.get("discriminator")
    if discriminator and discriminator.get("mapping"):
        tag, target = sorted(discriminator["mapping"].items())[0]
        value = sample({"$ref": target}, required_only, seen)
        if isinstance(value, dict):
            value[discriminator["propertyName"]] = tag
        return value
    if "allOf" in schema or "properties" in schema or schema.get("type") == "object":
        properties = unifi_changes.collect_properties(SPEC, schema)
        names = unifi_changes.collect_required(SPEC, schema) if required_only else set(properties)
        return {name: sample(properties[name], required_only, seen) for name in sorted(names) if name in properties}
    if "enum" in schema:
        return schema["enum"][0]
    kind = schema.get("type")
    if kind == "string":
        if schema.get("format") == "uuid":
            return str(uuid.uuid4())
        if schema.get("format") == "date-time":
            return "2026-11-29T12:00:00Z"
        return "x" * max(1, schema.get("minLength", 1))
    if kind == "integer":
        return max(schema.get("minimum", 1), 1) if schema.get("maximum", 1) >= 1 else schema.get("minimum", 0)
    if kind == "number":
        return float(schema.get("minimum", 1))
    if kind == "boolean":
        return False
    if kind == "array":
        count = schema.get("minItems", 0)
        return [sample(schema.get("items", {}), required_only, seen) for _ in range(count)]
    return None


def plant(value):
    """Add an undocumented field and every credential name to each object."""
    if isinstance(value, dict):
        planted = {name: plant(item) for name, item in value.items()}
        planted[UNDOCUMENTED] = SECRET
        for credential in ("passphrase", "presharedKeys", "code"):
            planted.setdefault(credential, SECRET)
        return planted
    if isinstance(value, list):
        return [plant(item) for item in value]
    return value


class EveryReadTest(unittest.TestCase):
    def test_every_read_returns_only_documented_non_credential_fields(self):
        for operation_id in unifi_api.read_operations(SPEC):
            with self.subTest(operation_id):
                operation = SPEC.operations[operation_id]
                params = {}
                for parameter in operation["parameters"]:
                    if parameter["name"] != "siteId" and parameter.get("required"):
                        params[parameter["name"]] = 1 if parameter["schema"].get("type") == "integer" else str(uuid.uuid4())
                response = plant(sample(operation["response"], required_only=False))
                calls = []

                result = unifi_api.read(SPEC, lambda *call: calls.append(call) or response, SITE, operation_id, params)

                text = json.dumps(result)
                self.assertNotIn(UNDOCUMENTED, text)
                self.assertNotIn('"passphrase"', text)
                self.assertNotIn('"presharedKeys"', text)
                if operation_id in ("getVouchers", "getVoucher"):
                    self.assertNotIn(SECRET, text)
                self.assertEqual(calls[0][0], "GET")
                self.assertTrue(result["result"], "documented fields should survive")


CRUD = {
    # create: (update, delete, id parameter)
    "createAclRule": ("updateAclRule", "deleteAclRule", "aclRuleId"),
    "createDnsPolicy": ("updateDnsPolicy", "deleteDnsPolicy", "dnsPolicyId"),
    "createFirewallPolicy": ("updateFirewallPolicy", "deleteFirewallPolicy", "firewallPolicyId"),
    "createFirewallZone": ("updateFirewallZone", "deleteFirewallZone", "firewallZoneId"),
    "createNetwork": ("updateNetwork", "deleteNetwork", "networkId"),
    "createTrafficMatchingList": ("updateTrafficMatchingList", "deleteTrafficMatchingList", "trafficMatchingListId"),
    "createWifiBroadcast": ("updateWifiBroadcast", "deleteWifiBroadcast", "wifiBroadcastId"),
}


class CrudWorkflowTest(unittest.TestCase):
    def test_create_update_delete_through_approvals_for_every_resource(self):
        for create_id, (update_id, delete_id, id_name) in CRUD.items():
            with self.subTest(create_id):
                session = Session()
                body = sample(SPEC.operations[create_id]["request"])
                if unifi_changes.touched_credentials(body):
                    self.skipTest(f"{create_id}'s first variant needs a credential")
                if create_id == "createNetwork":
                    session.gateway.store[site_path(f"networks/{{id}}/references")] = {}

                created = session.apply(session.preview(create_id, {}, body)["changeId"])
                new_id = created["createdId"]
                self.assertTrue(created["verified"], created)
                if create_id == "createNetwork":
                    session.gateway.store[site_path(f"networks/{new_id}/references")] = {"referenceResources": []}

                field = "name" if "name" in body else "enabled"
                change = {field: "renamed" if field == "name" else not body[field]}
                update = session.preview(update_id, {id_name: new_id}, change)
                updated = session.apply(update["changeId"])
                self.assertEqual([item["path"] for item in update["diff"]], [field])
                self.assertEqual(updated["status"], "applied", updated)

                removal = session.preview(delete_id, {id_name: new_id})
                removed = session.apply(removal["changeId"])
                self.assertEqual(removal["impact"]["category"], "destructive")
                self.assertEqual(removed["status"], "applied", removed)
                self.assertEqual(
                    [call[0] for call in session.gateway.writes()], ["POST", "PUT", "DELETE"]
                )

    def test_every_write_is_covered_by_a_workflow_test(self):
        covered = set(CRUD) | {update for update, _, _ in CRUD.values()} | {delete for _, delete, _ in CRUD.values()}
        source = (Path(__file__).parent / "test_unifi_changes.py").read_text() + Path(__file__).read_text()
        writes = {name for name, operation in SPEC.operations.items() if operation["method"] != "GET"}
        uncovered = {name for name in writes - covered if f'"{name}"' not in source}

        self.assertEqual(uncovered, set())


class RemainingWritesTest(unittest.TestCase):
    def test_acl_ordering_and_voucher_delete_and_adoption_preview_with_rollback(self):
        session = Session()
        session.gateway.store[site_path("acl-rules/ordering")] = {"orderedAclRuleIds": [str(uuid.uuid4())]}
        voucher_id = str(uuid.uuid4())
        session.gateway.store[site_path(f"hotspot/vouchers/{voucher_id}")] = {"id": voucher_id, "name": "Guests", "code": "4821-7730"}

        ordering = session.preview("updateAclRuleOrdering", {}, {"orderedAclRuleIds": []})
        voucher = session.preview("deleteVoucher", {"voucherId": voucher_id})
        adoption = session.preview("adoptDevice", {}, {"macAddress": "00:00:5e:00:53:01", "ignoreDeviceLimit": False})

        self.assertEqual(ordering["rollback"]["changes"], {"orderedAclRuleIds": ordering["diff"][0]["before"]})
        self.assertIs(voucher["rollback"]["reversible"], False)
        self.assertNotIn("4821-7730", json.dumps(voucher))
        self.assertEqual(adoption["rollback"]["operationId"], "removeDevice")


def site_path(path):
    return f"sites/{SITE}/{path}"


if __name__ == "__main__":
    unittest.main()
