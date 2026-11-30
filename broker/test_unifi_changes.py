import copy
import json
from pathlib import Path
import re
import unittest
import uuid

import unifi_api
import unifi_changes
from unifi_api import ApiError

SPEC = unifi_api.ApiSpec.load(Path(__file__).resolve().parent.parent / "spec" / "network-11.0.104.openapi.json")
SITE = "51e00000-0000-3000-8000-000000000001"
DNS_ID = "1b9c7a10-0000-4000-8000-000000000001"
NETWORK_ID = "0e700000-0000-4000-8000-000000000030"
WIFI_ID = "8d000000-0000-4000-8000-000000000004"
POLICY_ID = "6f000000-0000-4000-8000-000000000013"
DEVICE_ID = "c0000000-0000-3000-8000-000000000006"
CLIENT_ID = "35000000-0000-3000-8000-000000000002"
ZONE_A = "a3000000-0000-4000-8000-000000000005"
ZONE_B = "45000000-0000-4000-8000-000000000003"


def site(path):
    return f"sites/{SITE}/{path}"


def records():
    """Gateway-shaped state for each kind of target the tests write."""
    return {
        site(f"dns/policies/{DNS_ID}"): {
            "id": DNS_ID, "type": "A_RECORD", "enabled": True, "domain": "nas.home.arpa",
            "ipv4Address": "192.168.1.20", "ttlSeconds": 300, "metadata": {"origin": "USER_DEFINED"},
        },
        site(f"networks/{NETWORK_ID}"): {
            "id": NETWORK_ID, "management": "GATEWAY", "name": "IoT", "enabled": True, "vlanId": 30,
            "default": False, "cellularBackupEnabled": False, "internetAccessEnabled": True,
            "isolationEnabled": False, "mdnsForwardingEnabled": False, "zoneId": ZONE_A,
            "ipv4Configuration": {"autoScaleEnabled": False, "hostIpAddress": "192.168.30.1", "prefixLength": 24},
            "metadata": {"origin": "USER_DEFINED"},
        },
        site(f"networks/{NETWORK_ID}/references"): {
            "referenceResources": [{"resourceType": "WIFI_BROADCAST", "referenceCount": 1, "references": [{"referenceId": WIFI_ID}]}],
        },
        site(f"wifi/broadcasts/{WIFI_ID}"): {
            "id": WIFI_ID, "type": "STANDARD", "name": "Home IoT", "enabled": True,
            "network": {"type": "SPECIFIC", "networkId": NETWORK_ID},
            "securityConfiguration": {"type": "WPA2_PERSONAL", "passphrase": "hunter2-hunter2", "pmfMode": "OPTIONAL"},
            "broadcastingFrequenciesGHz": [2.4], "hideName": False, "clientIsolationEnabled": False,
            "multicastToUnicastConversionEnabled": False, "uapsdEnabled": False, "advertiseDeviceName": False,
            "arpProxyEnabled": False, "bssTransitionEnabled": True, "channel2gLockedTo6": False,
            "dtimPeriod2gLockedTo3": False, "metadata": {"origin": "USER_DEFINED"},
        },
        site(f"firewall/policies/{POLICY_ID}"): {
            "id": POLICY_ID, "name": "Block IoT gateway web admin", "description": None, "enabled": True,
            "index": 10000, "action": {"type": "BLOCK"},
            "source": {"zoneId": ZONE_A, "trafficFilter": {"type": "NETWORK", "networkFilter": {"networkIds": [NETWORK_ID], "matchOpposite": False}}},
            "destination": {"zoneId": ZONE_B},
            "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"}, "loggingEnabled": False,
            "reportFlowEnabled": True, "metadata": {"origin": "USER_DEFINED"},
        },
        site("firewall/policies/ordering"): {"orderedFirewallPolicyIds": {"beforeSystemDefined": [POLICY_ID], "afterSystemDefined": []}},
        site("hotspot/vouchers"): {
            "offset": 0, "limit": 25, "count": 1, "totalCount": 1,
            "data": [{"id": "9d1f0c2e-0000-4000-8000-000000000001", "name": "Guests", "code": "4821-7730"}],
        },
        site(f"devices/{DEVICE_ID}"): {"id": DEVICE_ID, "name": "Gateway", "state": "ONLINE"},
        site(f"clients/{CLIENT_ID}"): {"id": CLIENT_ID, "name": "Guest phone", "type": "WIRELESS"},
    }


class FakeGateway:
    """In-memory API: PUT replaces, PATCH merges, POST creates or acts, DELETE removes."""

    def __init__(self, after_write=None):
        self.store = records()
        self.calls = []
        self.after_write = after_write

    def __call__(self, method, path, body):
        self.calls.append((method, path, copy.deepcopy(body)))
        key = path.split("?", 1)[0]
        if method == "GET":
            if key not in self.store:
                raise ApiError("Gateway returned HTTP 404.", status=404)
            return copy.deepcopy(self.store[key])
        if method in ("PUT", "PATCH"):
            existing = self.store[key]
            if method == "PUT":
                kept = {name: existing[name] for name in ("id", "metadata", "index") if name in existing}
                self.store[key] = {**copy.deepcopy(body), **kept}
            else:
                self.store[key] = {**existing, **copy.deepcopy(body)}
            self.finish(key)
            return copy.deepcopy(self.store[key])
        if method == "DELETE":
            if key.endswith("hotspot/vouchers"):
                return {"vouchersDeleted": 2}
            self.store.pop(key)
            return {}
        if key.endswith("/actions"):
            return {}
        if key.endswith("hotspot/vouchers"):
            return {"vouchers": [{"id": str(uuid.uuid4()), "name": body["name"], "code": "4821-7730"} for _ in range(body.get("count", 1))]}
        created = {**copy.deepcopy(body), "id": str(uuid.uuid4())}
        self.store[f"{key}/{created['id']}"] = created
        return copy.deepcopy(created)

    def finish(self, key):
        if self.after_write:
            self.after_write(self.store[key])

    def writes(self):
        return [call for call in self.calls if call[0] != "GET"]


class Session:
    """Preview and apply through the engine, reading codes from what the owner is shown."""

    def __init__(self, gateway=None, clock=None):
        self.gateway = gateway or FakeGateway()
        self.terminal = []
        kwargs = {"clock": clock} if clock else {}
        self.approvals = unifi_changes.Approvals(announce=self.terminal.append, **kwargs)

    def preview(self, operation_id, params=None, changes=None):
        request = {"operationId": operation_id, "params": params or {}, "changes": changes}
        return unifi_changes.preview(SPEC, self.gateway, SITE, self.approvals, request)

    def code(self):
        for line in reversed(self.terminal):
            match = re.search(r"code .*: (\w{4}-\w{4})", line)
            if match:
                return match.group(1)
        raise AssertionError("no code shown")

    def apply(self, change_id, code=None):
        request = {"changeId": change_id, "approvalCode": code or self.code()}
        return unifi_changes.apply(SPEC, self.gateway, SITE, self.approvals, request)


class CatalogTest(unittest.TestCase):
    def test_every_documented_write_has_a_reviewed_impact(self):
        writes = {name for name, operation in SPEC.operations.items() if operation["method"] != "GET"}

        self.assertEqual(set(unifi_changes.IMPACT), writes)
        self.assertEqual(len(writes), 32)


class ApprovalTest(unittest.TestCase):
    def test_refuses_apply_without_a_preview(self):
        session = Session()

        with self.assertRaisesRegex(ApiError, "No approved change is pending"):
            session.apply("0123456789abcdef", "ABCD-EFGH")
        self.assertEqual(session.gateway.writes(), [])

    def test_never_returns_the_code_and_refuses_wrong_codes_then_discards(self):
        session = Session()
        plan = session.preview("updateDnsPolicy", {"dnsPolicyId": DNS_ID}, {"ttlSeconds": 600})
        code = session.code()

        self.assertNotIn(code, json.dumps(plan))
        for _ in range(2):
            with self.assertRaisesRegex(ApiError, "does not match"):
                session.apply(plan["changeId"], "AAAA-AAAA")
        with self.assertRaisesRegex(ApiError, "Too many"):
            session.apply(plan["changeId"], "AAAA-AAAA")
        with self.assertRaisesRegex(ApiError, "No approved change is pending"):
            session.apply(plan["changeId"], code)
        self.assertEqual(session.gateway.writes(), [])

    def test_binds_the_code_to_its_change(self):
        session = Session()
        session.preview("updateDnsPolicy", {"dnsPolicyId": DNS_ID}, {"ttlSeconds": 600})

        with self.assertRaisesRegex(ApiError, "does not match"):
            session.apply("ffffffffffffffff")
        self.assertEqual(session.gateway.writes(), [])

    def test_refuses_reuse(self):
        session = Session()
        plan = session.preview("updateDnsPolicy", {"dnsPolicyId": DNS_ID}, {"ttlSeconds": 600})
        code = session.code()
        session.apply(plan["changeId"], code)

        with self.assertRaisesRegex(ApiError, "No approved change is pending"):
            session.apply(plan["changeId"], code)
        self.assertEqual(len(session.gateway.writes()), 1)

    def test_refuses_a_stale_preview(self):
        session = Session()
        plan = session.preview("updateDnsPolicy", {"dnsPolicyId": DNS_ID}, {"ttlSeconds": 600})
        session.gateway.store[site(f"dns/policies/{DNS_ID}")]["enabled"] = False

        with self.assertRaisesRegex(ApiError, "changed after the preview"):
            session.apply(plan["changeId"])
        self.assertEqual(session.gateway.writes(), [])

    def test_refuses_an_expired_preview(self):
        now = [0.0]
        session = Session(clock=lambda: now[0])
        plan = session.preview("updateDnsPolicy", {"dnsPolicyId": DNS_ID}, {"ttlSeconds": 600})
        now[0] += unifi_changes.APPROVAL_TTL_SECONDS + 1

        with self.assertRaisesRegex(ApiError, "expired"):
            session.apply(plan["changeId"])
        self.assertEqual(session.gateway.writes(), [])


class ValidationTest(unittest.TestCase):
    def test_refuses_bodies_the_spec_does_not_allow(self):
        cases = (
            ("createDnsPolicy", {}, {"type": "A_RECORD", "enabled": True, "domain": "x", "ipv4Address": "1.2.3.4"}, "ttlSeconds: required"),
            ("createDnsPolicy", {}, {"type": "A_RECORD", "enabled": "yes", "domain": "x", "ipv4Address": "1.2.3.4", "ttlSeconds": 60}, "enabled: must be true or false"),
            ("createDnsPolicy", {}, {"type": "NS_RECORD", "enabled": True}, "type: must be one of"),
            ("updateDnsPolicy", {"dnsPolicyId": DNS_ID}, {"undocumented": 1}, "undocumented: not a documented field"),
            ("createVouchers", {}, {"name": "Guests", "timeLimitMinutes": 60, "count": 1001}, "count: at most 1000"),
        )
        for operation_id, params, changes, message in cases:
            with self.subTest(operation_id=operation_id, message=message):
                with self.assertRaisesRegex(ApiError, re.escape(message)):
                    Session().preview(operation_id, params, changes)

    def test_refuses_credential_fields_and_no_op_updates(self):
        with self.assertRaisesRegex(ApiError, "securityConfiguration.passphrase"):
            Session().preview("updateWifiBroadcast", {"wifiBroadcastId": WIFI_ID}, {"securityConfiguration": {"passphrase": "new"}})
        with self.assertRaisesRegex(ApiError, "matches the current configuration"):
            Session().preview("updateDnsPolicy", {"dnsPolicyId": DNS_ID}, {"ttlSeconds": 300})
        with self.assertRaisesRegex(ApiError, "not a supported write"):
            Session().preview("getDnsPolicyPage")


class DnsWorkflowTest(unittest.TestCase):
    def test_update_previews_the_diff_and_rollback_then_reads_back(self):
        session = Session()

        plan = session.preview("updateDnsPolicy", {"dnsPolicyId": DNS_ID}, {"ttlSeconds": 600})
        result = session.apply(plan["changeId"])

        self.assertEqual(plan["diff"], [{"path": "ttlSeconds", "before": 300, "after": 600}])
        self.assertEqual(plan["rollback"]["changes"], {"ttlSeconds": 300})
        [(method, path, body)] = session.gateway.writes()
        self.assertEqual((method, path), ("PUT", site(f"dns/policies/{DNS_ID}")))
        self.assertEqual(body["domain"], "nas.home.arpa")
        self.assertNotIn("id", body)
        self.assertEqual(result["status"], "applied")
        self.assertEqual(result["unexpectedChanges"], [])

    def test_create_reports_the_new_id_and_delete_verifies_it_is_gone(self):
        session = Session()
        plan = session.preview("createDnsPolicy", {}, {"type": "A_RECORD", "enabled": True, "domain": "test.home.arpa", "ipv4Address": "192.168.1.99", "ttlSeconds": 60})
        created = session.apply(plan["changeId"])

        self.assertEqual(plan["rollback"]["operationId"], "deleteDnsPolicy")
        self.assertTrue(created["verified"])
        removal = session.preview("deleteDnsPolicy", {"dnsPolicyId": created["createdId"]})
        deleted = session.apply(removal["changeId"])

        self.assertEqual(removal["impact"]["category"], "destructive")
        self.assertEqual(removal["rollback"]["operationId"], "createDnsPolicy")
        self.assertEqual(removal["rollback"]["changes"]["domain"], "test.home.arpa")
        self.assertEqual(deleted["status"], "applied")
        self.assertEqual(deleted["readBack"], "The target no longer exists.")

    def test_reports_fields_the_gateway_changed_beyond_the_request(self):
        session = Session(FakeGateway(after_write=lambda record: record.update(enabled=False)))
        plan = session.preview("updateDnsPolicy", {"dnsPolicyId": DNS_ID}, {"ttlSeconds": 600})

        result = session.apply(plan["changeId"])

        self.assertEqual(result["status"], "not_verified")
        self.assertEqual(result["unexpectedChanges"], ["enabled"])


class NetworkAndWifiWorkflowTest(unittest.TestCase):
    def test_network_changes_show_what_refers_to_the_network(self):
        plan = Session().preview("deleteNetwork", {"networkId": NETWORK_ID, "force": False})

        self.assertEqual(plan["target"], site(f"networks/{NETWORK_ID}?force=false"))
        self.assertEqual(plan["impact"]["networkReferences"]["referenceResources"][0]["resourceType"], "WIFI_BROADCAST")

    def test_wifi_update_resends_the_passphrase_without_ever_showing_it(self):
        session = Session()

        plan = session.preview("updateWifiBroadcast", {"wifiBroadcastId": WIFI_ID}, {"hideName": True})
        result = session.apply(plan["changeId"])

        self.assertNotIn("hunter2", json.dumps(plan))
        self.assertNotIn("hunter2", json.dumps(result))
        self.assertNotIn("hunter2", "\n".join(session.terminal))
        self.assertEqual(plan["diff"], [{"path": "hideName", "before": False, "after": True}])
        [(_, _, body)] = session.gateway.writes()
        self.assertEqual(body["securityConfiguration"]["passphrase"], "hunter2-hunter2")
        self.assertEqual(result["status"], "applied")


class FirewallWorkflowTest(unittest.TestCase):
    def test_description_update_preserves_every_traffic_field(self):
        session = Session()
        before = records()[site(f"firewall/policies/{POLICY_ID}")]

        plan = session.preview("updateFirewallPolicy", {"firewallPolicyId": POLICY_ID}, {"description": "Blocks IoT from the admin UI"})
        result = session.apply(plan["changeId"])

        self.assertEqual(plan["diff"], [{"path": "description", "before": None, "after": "Blocks IoT from the admin UI"}])
        self.assertEqual(plan["impact"]["category"], "routine")
        [(_, _, body)] = session.gateway.writes()
        for field in ("action", "source", "destination", "enabled", "ipProtocolScope", "loggingEnabled", "reportFlowEnabled"):
            self.assertEqual(body[field], before[field], field)
        self.assertEqual(result["changed"], plan["diff"])

    def test_resends_values_the_gateway_stores_outside_the_published_spec(self):
        # Network 11.0.104 stores "TCP"; its own installed spec lists only "tcp".
        gateway = FakeGateway()
        policy = gateway.store[site(f"firewall/policies/{POLICY_ID}")]
        policy["ipProtocolScope"] = {"ipVersion": "IPV4_AND_IPV6", "protocolFilter": {"type": "NAMED_PROTOCOL", "matchOpposite": False, "protocol": {"name": "TCP"}}}
        session = Session(gateway)

        plan = session.preview("updateFirewallPolicy", {"firewallPolicyId": POLICY_ID}, {"description": "x"})
        session.apply(plan["changeId"])

        [(_, _, body)] = session.gateway.writes()
        self.assertEqual(body["ipProtocolScope"]["protocolFilter"]["protocol"], {"name": "TCP"})
        self.assertEqual(len(plan["specDrift"]), 1)
        self.assertIn("ipProtocolScope.protocolFilter.protocol.name", plan["specDrift"][0])
        with self.assertRaisesRegex(ApiError, "protocol.name: must be one of"):
            Session(gateway).preview(
                "updateFirewallPolicy", {"firewallPolicyId": POLICY_ID},
                {"ipProtocolScope": {"protocolFilter": {"protocol": {"name": "XYZ"}}}},
            )

    def test_patch_diffs_only_the_fields_it_sends(self):
        session = Session()

        plan = session.preview("patchFirewallPolicy", {"firewallPolicyId": POLICY_ID}, {"loggingEnabled": True})
        result = session.apply(plan["changeId"])

        self.assertEqual(plan["diff"], [{"path": "loggingEnabled", "before": False, "after": True}])
        self.assertEqual(session.gateway.writes()[0][2], {"loggingEnabled": True})
        self.assertEqual(result["status"], "applied")

    def test_ordering_update_is_scoped_to_its_zone_pair(self):
        session = Session()
        params = {"sourceFirewallZoneId": ZONE_A, "destinationFirewallZoneId": ZONE_B}

        plan = session.preview("updateFirewallPolicyOrdering", params, {"orderedFirewallPolicyIds": {"beforeSystemDefined": [], "afterSystemDefined": [POLICY_ID]}})

        self.assertIn(f"sourceFirewallZoneId={ZONE_A}", plan["target"])
        self.assertEqual(plan["impact"]["category"], "disruptive")
        self.assertEqual(len(plan["diff"]), 2)

    def test_a_traffic_change_stays_disruptive_even_with_a_new_description(self):
        plan = Session().preview(
            "updateFirewallPolicy", {"firewallPolicyId": POLICY_ID}, {"description": "x", "action": {"type": "ALLOW", "allowReturnTraffic": False}}
        )

        self.assertEqual(plan["impact"]["category"], "disruptive")


class HotspotAndDeviceWorkflowTest(unittest.TestCase):
    def test_voucher_codes_go_only_to_the_owner(self):
        session = Session()

        plan = session.preview("createVouchers", {}, {"name": "Guests", "timeLimitMinutes": 60, "count": 2})
        result = session.apply(plan["changeId"])

        self.assertNotIn("4821-7730", json.dumps(result))
        self.assertIn("4821-7730", "\n".join(session.terminal))
        self.assertEqual(len(result["createdIds"]), 2)
        self.assertEqual(plan["rollback"]["operationId"], "deleteVoucher")

    def test_irreversible_deletes_say_so(self):
        for operation_id, params in (("deleteVouchers", {"filter": "name.eq('Guests')"}), ("removeDevice", {"deviceId": DEVICE_ID})):
            with self.subTest(operation_id=operation_id):
                plan = Session().preview(operation_id, params)
                self.assertIs(plan["rollback"]["reversible"], False)
                self.assertNotIn("4821-7730", json.dumps(plan))

    def test_restart_and_power_cycle_succeed_on_an_empty_response(self):
        session = Session()
        restart = session.preview("executeAdoptedDeviceAction", {"deviceId": DEVICE_ID}, {"action": "RESTART"})
        result = session.apply(restart["changeId"])

        self.assertEqual(result["status"], "applied")
        self.assertIs(restart["rollback"]["reversible"], False)
        cycle = session.preview("executePortAction", {"deviceId": DEVICE_ID, "portIdx": 3}, {"action": "POWER_CYCLE"})
        self.assertEqual(cycle["target"], site(f"devices/{DEVICE_ID}/interfaces/ports/3/actions"))

    def test_guest_authorization_rolls_back_with_its_inverse(self):
        plan = Session().preview("executeConnectedClientAction", {"clientId": CLIENT_ID}, {"action": "AUTHORIZE_GUEST_ACCESS", "timeLimitMinutes": 60})

        self.assertEqual(plan["rollback"]["changes"], {"action": "UNAUTHORIZE_GUEST_ACCESS"})


if __name__ == "__main__":
    unittest.main()
