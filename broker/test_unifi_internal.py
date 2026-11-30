import copy
import json
import re
import unittest

import unifi_changes
import unifi_internal
from unifi_api import ApiError

CLIENT_ID = "5f3c2b1a0d9e8f7a6b5c4d3e"
NETWORK_ID = "6a1b2c3d4e5f6a7b8c9d0e1f"
DEVICE_ID = "7b2c3d4e5f6a7b8c9d0e1f2a"
DEVICE_MAC = "00:00:5e:00:53:01"


def ok(*records):
    return {"meta": {"rc": "ok"}, "data": list(records)}


class FakeInternal:
    """The internal API: v1 meta/data replies, rest records editable with PUT."""

    def __init__(self):
        self.client = {
            "_id": CLIENT_ID, "mac": "aa:bb:cc:00:00:01", "name": "Den TV", "hostname": "den-tv",
            "use_fixedip": False, "blocked": False, "last_seen": 1000, "x_secret": "planted-secret",
        }
        self.device = {
            "_id": DEVICE_ID, "mac": DEVICE_MAC, "name": "Hallway AP", "led_override": "default", "locating": False,
            "radio_table": [
                {"radio": "ng", "channel": 6, "tx_power_mode": "auto", "x_passphrase": "planted-secret"},
                {"radio": "na", "channel": 36, "ht": 80, "tx_power_mode": "auto", "min_rssi_enabled": False},
            ],
            "config_network": {"type": "dhcp", "x_password": "planted-secret"},
        }
        self.calls = []
        self.after_put = None

    def __call__(self, method, path, body):
        self.calls.append((method, path, copy.deepcopy(body)))
        if path == "api/self/sites":
            return ok({"name": "default", "desc": "Default", "x_key": "planted-secret"})
        if path == f"api/s/default/rest/user/{CLIENT_ID}":
            if method == "PUT":
                self.client.update({key: value for key, value in body.items() if key != "_id"})
                if self.after_put:
                    self.after_put(self.client)
            return ok(copy.deepcopy(self.client))
        if path == f"api/s/default/rest/device/{DEVICE_ID}":
            if method == "PUT":
                self.device.update({key: value for key, value in body.items() if key != "_id"})
            return ok(copy.deepcopy(self.device))
        if path == "api/s/default/stat/device":
            return ok(copy.deepcopy(self.device))
        if path == "api/s/default/cmd/stamgr":
            command = body["cmd"]
            if command in ("block-sta", "unblock-sta"):
                self.client["blocked"] = command == "block-sta"
            elif command == "forget-sta":
                self.forgotten = True
            return ok()
        if path == "api/s/default/rest/user":
            return ok() if getattr(self, "forgotten", False) else ok(copy.deepcopy(self.client))
        if path == "api/s/default/cmd/devmgr/upgrade":
            return ok()
        if path == "api/s/default/cmd/devmgr":
            self.device["locating"] = body["cmd"] == "set-locate"
            return ok()
        if path.startswith("v2/api/site/default/system-log/"):
            return {
                "page_number": 0, "total_element_count": 1, "total_page_count": 1,
                "data": [{
                    "id": "e1", "key": "CLIENT_DISCONNECTED", "category": "CLIENT", "severity": "LOW",
                    "timestamp": 1795999000000, "title_raw": "{CLIENT} disconnected",
                    "parameters": {
                        "CLIENT": {"id": "aa:bb:cc:00:00:01", "name": "Den TV", "ip": "192.168.30.20",
                                   "device_fingerprint_id": 7, "x_password": "planted-secret"},
                        "WLAN": {"id": "w1", "name": "Home IoT"},
                        "UNLISTED_PARAMETER": {"name": "planted-secret"},
                    },
                    "unlisted_field": "planted-secret",
                }],
            }
        if path == "api/s/default/stat/sta":
            return ok({"mac": "aa:bb:cc:00:00:01", "name": "Den TV", "ip": "192.168.30.20", "signal": -61,
                       "essid": "Home IoT", "tx_bytes": 10, "x_passphrase": "planted-secret", "fingerprint_override": True})
        if path == "api/s/default/stat/rogueap":
            return ok({"bssid": "00:11:22:33:44:55", "essid": "Neighbor", "channel": 36, "rssi": 20,
                       "x_key": "planted-secret"})
        if path == "api/s/default/list/portforward":
            return ok({"_id": "pf1", "name": "NAS", "enabled": True, "dst_port": "443", "fwd": "192.168.1.20",
                       "fwd_port": "443", "proto": "tcp", "x_note": "planted-secret"})
        if path == "api/s/default/list/portconf":
            return ok({"_id": "pc1", "name": "IoT only", "forward": "native", "native_networkconf_id": "n30",
                       "poe_mode": "auto", "x_secret": "planted-secret"})
        if path.startswith("v2/api/site/default/traffic?"):
            app = {"application": 94, "category": 4, "bytes_received": 900, "bytes_transmitted": 100,
                   "total_bytes": 1000, "x_secret": "planted-secret"}
            return {
                "total_usage_by_app": [{**app, "client_count": 1}],
                "client_usage_by_app": [{
                    "client": {"mac": "aa:bb:cc:00:00:01", "name": "Den TV", "is_wired": False,
                               "fingerprint": {"dev_id": 5}, "icon_filename": "tv.png", "wlanconf_id": "w1",
                               "x_passphrase": "planted-secret"},
                    "usage_by_app": [{**app, "activity_seconds": 60}],
                }],
                "unlisted_field": "planted-secret",
            }
        if path.startswith("v2/"):
            return [{"key": "EVT_1", "message": "planted-secret", "nested": {"x_password": "planted-secret"}}]
        return ok(copy.deepcopy(self.client))

    def writes(self):
        return [call for call in self.calls if call[0] in ("PUT", "POST") and "stat/" not in call[1] and "v2/" not in call[1]]


class Session:
    def __init__(self, internal=None, clock=None):
        self.internal = internal or FakeInternal()
        self.shown = []
        kwargs = {"clock": clock} if clock else {}
        self.approvals = unifi_changes.Approvals(announce=self.shown.append, **kwargs)

    def preview(self, operation_id, params, changes):
        return unifi_internal.preview(self.internal, self.approvals, {"operationId": operation_id, "params": params, "changes": changes})

    def code(self):
        return re.search(r"code .*: (\w{4}-\w{4})", self.shown[-1]).group(1)

    def apply(self, change_id, code=None):
        request = {"changeId": change_id, "approvalCode": code or self.code()}
        return unifi_changes.apply(None, None, None, self.approvals, request, internal_call=self.internal)


class ReadTest(unittest.TestCase):
    def test_reads_return_only_allowlisted_fields(self):
        internal = FakeInternal()

        clients = unifi_internal.read(internal, "knownClients")
        devices = unifi_internal.read(internal, "devices")

        self.assertEqual(clients["items"][0]["name"], "Den TV")
        self.assertNotIn("planted-secret", json.dumps([clients, devices]))
        self.assertEqual(devices["items"][0]["radio_table"], [
            {"radio": "ng", "channel": 6, "tx_power_mode": "auto"},
            {"radio": "na", "channel": 36, "ht": 80, "tx_power_mode": "auto", "min_rssi_enabled": False},
        ])
        self.assertNotIn("config_network", devices["items"][0])
        self.assertEqual(internal.calls[1], ("GET", "api/s/default/rest/user", None))

    def test_each_read_keeps_only_its_listed_fields(self):
        internal = FakeInternal()
        expected = {
            "activeClients": {"mac", "name", "ip", "signal", "essid", "tx_bytes"},
            "rogueAps": {"bssid", "essid", "channel", "rssi"},
            "portForwards": {"_id", "name", "enabled", "dst_port", "fwd", "fwd_port", "proto"},
            "portProfiles": {"_id", "name", "forward", "native_networkconf_id", "poe_mode"},
        }
        for name, fields in expected.items():
            with self.subTest(name):
                result = unifi_internal.read(internal, name)
                self.assertEqual(set(result["items"][0]), fields)
                self.assertNotIn("planted-secret", json.dumps(result))

    def test_system_log_builds_its_window_and_keeps_listed_event_fields(self):
        internal = FakeInternal()

        result = unifi_internal.read(internal, "systemLog", {"hours": 2, "limit": 10}, now=1000.0)

        method, path, body = internal.calls[-1]
        self.assertEqual((method, path), ("POST", "v2/api/site/default/system-log/all"))
        self.assertEqual(body, {"pageNumber": 0, "pageSize": 10, "timestampFrom": 1000000 - 2 * 3600 * 1000, "timestampTo": 1000000})
        [page] = result["items"]
        [event] = page["data"]
        self.assertEqual(event["parameters"], {
            "CLIENT": {"id": "aa:bb:cc:00:00:01", "name": "Den TV", "ip": "192.168.30.20"},
            "WLAN": {"id": "w1", "name": "Home IoT"},
        })
        self.assertEqual(page["total_element_count"], 1)
        self.assertNotIn("planted-secret", json.dumps(result))

    def test_read_params_are_validated(self):
        cases = (
            ("systemLog", {"class": "client-alert"}, "not class"),
            ("systemLog", {"hours": 169}, "hours must be"),
            ("systemLog", {"limit": 0}, "limit must be"),
            ("systemLog", {"limit": True}, "limit must be"),
            ("systemLog", {"since": 1}, "not since"),
            ("devices", {"limit": 5}, "takes no params"),
        )
        for name, params, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ApiError, message):
                    unifi_internal.read(FakeInternal(), name, params)

    def test_every_read_is_named_with_a_path_and_allowlist(self):
        for name, (method, path, body, rule, summary) in unifi_internal.READS.items():
            self.assertIn(method, ("GET", "POST"), name)
            self.assertTrue(path.startswith(("api/s/{site}/", "v2/api/site/{site}/")), name)
            self.assertIsInstance(rule, dict, name)
            self.assertTrue(summary, name)
            self.assertFalse([field for field in rule if field.startswith("x_")], name)

    def test_refused_and_unknown_reads_raise(self):
        def refused(method, path, body):
            if path == "api/self/sites":
                return ok({"name": "default"})
            return {"meta": {"rc": "error", "msg": "api.err.NoPermission"}, "data": []}

        with self.assertRaisesRegex(ApiError, "api.err.NoPermission"):
            unifi_internal.read(refused, "health")
        with self.assertRaisesRegex(ApiError, "Unknown internal read"):
            unifi_internal.read(FakeInternal(), "backups")

    def test_shapes_report_field_names_and_never_values(self):
        report = unifi_internal.shapes(FakeInternal())

        self.assertIn("[].data[].parameters.CLIENT.x_password", report["systemLog"]["fields"])
        self.assertIn("[].nested.x_password", report["dashboard"]["fields"])
        self.assertIn("[].radio_table[].x_passphrase", report["devices"]["fields"])
        self.assertIn("[]._id", report["knownClients"]["fields"])
        self.assertIn("[].client_usage_by_app[].client.fingerprint.dev_id", report["traffic"]["fields"])
        self.assertNotIn("planted-secret", json.dumps(report))

    def test_traffic_keeps_usage_by_app_and_drops_fingerprints_and_secrets(self):
        internal = FakeInternal()

        result = unifi_internal.read(internal, "traffic", now=1_800_000_000)

        end = 1_800_000_000_000
        self.assertEqual(internal.calls[-1][1], f"v2/api/site/default/traffic?start={end - 24 * 3600 * 1000}&end={end}&includeUnidentified=true")
        [traffic] = result["items"]
        self.assertEqual(traffic["total_usage_by_app"], [{"application": 94, "category": 4, "bytes_received": 900,
                                                          "bytes_transmitted": 100, "total_bytes": 1000, "client_count": 1}])
        [client] = traffic["client_usage_by_app"]
        self.assertEqual(client["client"], {"mac": "aa:bb:cc:00:00:01", "name": "Den TV", "is_wired": False})
        self.assertEqual(client["usage_by_app"][0]["activity_seconds"], 60)
        self.assertNotIn("planted-secret", json.dumps(result))

    def test_traffic_takes_a_window_of_up_to_the_24_hours_the_gateway_keeps(self):
        internal = FakeInternal()
        unifi_internal.read(internal, "traffic", {"hours": 6}, now=1_800_000_000)
        self.assertIn(f"start={1_800_000_000_000 - 6 * 3600 * 1000}&", internal.calls[-1][1])
        for params, message in (({"hours": 25}, "from 1 to 24"), ({"hours": True}, "whole number"),
                                ({"hours": 24, "limit": 5}, "only hours")):
            with self.assertRaisesRegex(ApiError, message):
                unifi_internal.read(FakeInternal(), "traffic", params)

    def test_health_check_reports_status_per_read(self):
        def partly_broken(method, path, body):
            if path == "api/self/sites":
                return ok({"name": "default"})
            if path.endswith("stat/health"):
                raise ApiError("Gateway returned HTTP 404.", 404)
            return ok()

        results = unifi_internal.health_check(partly_broken)

        self.assertEqual(results["health"], "Gateway returned HTTP 404.")
        self.assertEqual(results["routes"], "ok")


class WriteTest(unittest.TestCase):
    def test_rename_previews_only_the_name_and_reads_it_back(self):
        session = Session()

        plan = session.preview("renameClient", {"id": CLIENT_ID}, {"name": "Living room TV"})
        code = session.code()
        result = session.apply(plan["changeId"], code)

        self.assertEqual(plan["diff"], [{"path": "name", "before": "Den TV", "after": "Living room TV"}])
        self.assertEqual(plan["body"], {"_id": CLIENT_ID, "name": "Living room TV"})
        self.assertEqual(plan["rollback"]["changes"], {"name": "Den TV"})
        self.assertNotIn(code, json.dumps(plan))
        self.assertNotIn("planted-secret", json.dumps(plan))
        self.assertEqual(result["status"], "applied")
        self.assertEqual(session.internal.writes(), [("PUT", f"api/s/default/rest/user/{CLIENT_ID}", {"_id": CLIENT_ID, "name": "Living room TV"})])

    def test_volatile_fields_do_not_make_a_preview_stale_but_edits_do(self):
        session = Session()
        plan = session.preview("renameClient", {"id": CLIENT_ID}, {"name": "Living room TV"})
        session.internal.client["last_seen"] = 2000
        self.assertEqual(session.apply(plan["changeId"])["status"], "applied")

        session = Session()
        plan = session.preview("renameClient", {"id": CLIENT_ID}, {"name": "Living room TV"})
        session.internal.client["name"] = "Renamed in the console"
        with self.assertRaisesRegex(ApiError, "changed after the preview"):
            session.apply(plan["changeId"])
        self.assertEqual(session.internal.writes(), [])

    def test_unapproved_and_reused_internal_writes_are_refused(self):
        session = Session()
        with self.assertRaisesRegex(ApiError, "No approved change is pending"):
            session.apply("0123456789abcdef", "ABCD-EFGH")
        plan = session.preview("setDeviceLed", {"id": DEVICE_ID}, {"led_override": "off"})
        code = session.code()
        session.apply(plan["changeId"], code)
        with self.assertRaisesRegex(ApiError, "No approved change is pending"):
            session.apply(plan["changeId"], code)
        self.assertEqual(len(session.internal.writes()), 1)

    def test_fields_and_values_are_checked(self):
        cases = (
            ("renameClient", {"id": CLIENT_ID}, {"name": "x", "blocked": True}, "Not a field"),
            ("renameClient", {"id": CLIENT_ID}, {"name": ""}, "name: must be text"),
            ("renameClient", {"id": "not-an-id"}, {"name": "x"}, "internal record ID"),
            ("renameClient", {"id": "0DCC9B9E-77E1-4AEC-A07E-BB2F9B5286C4"}, {"name": "x"}, "internal record ID"),
            ("setClientFixedIp", {"id": CLIENT_ID}, {"use_fixedip": True, "fixed_ip": "192.168.30.300", "network_id": NETWORK_ID}, "IPv4"),
            ("setClientFixedIp", {"id": CLIENT_ID}, {"use_fixedip": True}, "needs fixed_ip and network_id"),
            ("setDeviceLed", {"id": DEVICE_ID}, {"led_override": "blink"}, "must be one of"),
            ("renameClient", {"id": CLIENT_ID}, {"name": "Den TV"}, "matches the current"),
        )
        for name, params, changes, message in cases:
            with self.subTest(name=name, message=message):
                with self.assertRaisesRegex(ApiError, message):
                    Session().preview(name, params, changes)

    def test_fixed_ip_reservation_and_its_rollback(self):
        session = Session()

        plan = session.preview("setClientFixedIp", {"id": CLIENT_ID}, {"use_fixedip": True, "fixed_ip": "192.168.30.20", "network_id": NETWORK_ID})
        result = session.apply(plan["changeId"])

        self.assertEqual(plan["impact"]["category"], "disruptive")
        self.assertEqual(plan["rollback"]["changes"], {"use_fixedip": False})
        self.assertEqual(sorted(item["path"] for item in result["changed"]), ["fixed_ip", "network_id", "use_fixedip"])
        self.assertEqual(result["status"], "applied")

    def test_note_sets_noted_and_rename_of_an_unnamed_client_is_not_reversible(self):
        session = Session()
        plan = session.preview("setClientNote", {"id": CLIENT_ID}, {"note": "Living room"})
        self.assertEqual(plan["body"], {"_id": CLIENT_ID, "note": "Living room", "noted": True})

        internal = FakeInternal()
        del internal.client["name"]
        plan = Session(internal).preview("renameClient", {"id": CLIENT_ID}, {"name": "Living room TV"})
        self.assertIs(plan["rollback"]["reversible"], False)

    def test_reports_fields_the_gateway_changed_beyond_the_request(self):
        internal = FakeInternal()
        internal.after_put = lambda client: client.update(blocked=True)
        session = Session(internal)
        plan = session.preview("renameClient", {"id": CLIENT_ID}, {"name": "Living room TV"})

        result = session.apply(plan["changeId"])

        self.assertEqual(result["status"], "not_verified")
        self.assertEqual(result["unexpectedChanges"], ["blocked"])

    def test_locate_is_an_action_with_its_inverse_as_rollback(self):
        session = Session()

        plan = session.preview("locateDevice", {"mac": DEVICE_MAC.upper()}, {"enabled": True})
        result = session.apply(plan["changeId"])

        self.assertEqual(plan["body"], {"cmd": "set-locate", "mac": DEVICE_MAC})
        self.assertEqual(plan["rollback"]["changes"], {"enabled": False})
        self.assertEqual(result["status"], "applied")
        self.assertTrue(session.internal.device["locating"])

    def test_accepts_the_uuid_ids_network_11_uses(self):
        # Seen live: Network 11.0.104's rest/user records have UUID IDs, not 24-hex ones.
        uuid_id = "0c000000-0000-4000-8000-000000000004"
        internal = FakeInternal()
        internal.client["_id"] = uuid_id
        original = internal.__call__

        def by_uuid(method, path, body):
            return original(method, path.replace(uuid_id, CLIENT_ID), body)

        plan = Session(by_uuid).preview("renameClient", {"id": uuid_id}, {"name": "Speaker – Living Room"})

        self.assertEqual(plan["target"], f"api/s/default/rest/user/{uuid_id}")
        self.assertEqual(plan["body"], {"_id": uuid_id, "name": "Speaker – Living Room"})

    def test_every_internal_write_is_named(self):
        self.assertEqual(set(unifi_internal.ALL_WRITES), {
            "renameClient", "setClientNote", "setClientFixedIp", "renameDevice", "setDeviceLed", "setDeviceRadio",
            "locateDevice", "blockClient", "unblockClient", "reconnectClient", "forgetClient", "upgradeDevice",
        })


CLIENT_MAC = "aa:bb:cc:00:00:01"


class ActionTest(unittest.TestCase):
    def test_block_then_unblock_verifies_the_blocked_flag(self):
        session = Session()

        block = session.preview("blockClient", {"mac": CLIENT_MAC}, {})
        blocked = session.apply(block["changeId"])
        unblock = session.preview("unblockClient", {"mac": CLIENT_MAC}, {})
        unblocked = session.apply(unblock["changeId"])

        self.assertEqual(block["impact"]["category"], "disruptive")
        self.assertEqual(block["body"], {"cmd": "block-sta", "mac": CLIENT_MAC})
        self.assertEqual(block["rollback"]["operationId"], "unblockClient")
        self.assertEqual((blocked["status"], blocked["readBack"]), ("applied", "After: blocked=True."))
        self.assertEqual(unblock["impact"]["category"], "routine")
        self.assertEqual(unblocked["status"], "applied")
        self.assertFalse(session.internal.client["blocked"])

    def test_refuses_actions_that_would_change_nothing_or_take_changes(self):
        cases = (
            ("unblockClient", {"mac": CLIENT_MAC}, {}, "not blocked"),
            ("blockClient", {"mac": CLIENT_MAC}, {"blocked": True}, "takes no changes"),
            ("blockClient", {"mac": "not-a-mac"}, {}, "takes params: mac"),
            ("blockClient", {"mac": "aa:bb:cc:99:99:99"}, {}, "No client with MAC"),
            ("upgradeDevice", {"mac": DEVICE_MAC}, {}, "no firmware upgrade available"),
        )
        for name, params, changes, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ApiError, message):
                    Session().preview(name, params, changes)

    def test_a_client_changed_after_preview_makes_the_action_stale(self):
        session = Session()
        plan = session.preview("blockClient", {"mac": CLIENT_MAC}, {})
        session.internal.client["blocked"] = True

        with self.assertRaisesRegex(ApiError, "client changed after the preview"):
            session.apply(plan["changeId"])

    def test_forget_is_destructive_irreversible_and_verified_gone(self):
        session = Session()
        session.internal.client["note"] = "Living room"

        plan = session.preview("forgetClient", {"mac": CLIENT_MAC}, {})
        result = session.apply(plan["changeId"])

        self.assertEqual(plan["impact"]["category"], "destructive")
        self.assertIs(plan["rollback"]["reversible"], False)
        self.assertEqual(plan["current"]["note"], "Living room")
        self.assertEqual(plan["body"], {"cmd": "forget-sta", "macs": [CLIENT_MAC]})
        self.assertEqual((result["status"], result["readBack"]), ("applied", "After: exists=False."))

    def test_reconnect_and_upgrade_send_their_commands(self):
        session = Session()
        session.internal.device.update(upgradable=True, upgrade_to_firmware="6.9.0", version="6.8.2")

        reconnect = session.preview("reconnectClient", {"mac": CLIENT_MAC}, {})
        reconnected = session.apply(reconnect["changeId"])
        upgrade = session.preview("upgradeDevice", {"mac": DEVICE_MAC}, {})
        upgraded = session.apply(upgrade["changeId"])

        self.assertEqual(reconnect["body"], {"cmd": "kick-sta", "mac": CLIENT_MAC})
        self.assertEqual(reconnected["status"], "applied")
        self.assertEqual(upgrade["target"], "api/s/default/cmd/devmgr/upgrade")
        self.assertEqual(upgrade["diff"], [{"path": "version", "before": "6.8.2", "after": "6.9.0"}])
        self.assertIs(upgrade["rollback"]["reversible"], False)
        self.assertEqual(upgraded["status"], "applied")


class RadioTest(unittest.TestCase):
    def test_changes_one_radio_and_resends_the_rest_of_the_table(self):
        session = Session()

        plan = session.preview("setDeviceRadio", {"id": DEVICE_ID}, {"radio": "na", "tx_power_mode": "medium"})
        result = session.apply(plan["changeId"])

        self.assertEqual(plan["impact"]["category"], "disruptive")
        self.assertEqual(plan["diff"], [{"path": "radio_table[na].tx_power_mode", "before": "auto", "after": "medium"}])
        self.assertEqual(plan["rollback"]["changes"], {"radio": "na", "tx_power_mode": "auto"})
        self.assertNotIn("planted-secret", json.dumps(plan))
        [(_, _, body)] = [call for call in session.internal.calls if call[0] == "PUT"]
        self.assertEqual(body["radio_table"][0]["x_passphrase"], "planted-secret")  # Resent as read.
        self.assertEqual(body["radio_table"][1], {"radio": "na", "channel": 36, "ht": 80, "tx_power_mode": "medium", "min_rssi_enabled": False})
        self.assertEqual(result["status"], "applied")

    def test_radio_changes_are_validated(self):
        cases = (
            ({"radio": "6e", "channel": 37}, "No single radio '6e'"),
            ({"radio": "na"}, "Change at least one"),
            ({"radio": "na", "channel": 999}, "channel number"),
            ({"radio": "na", "ht": 60}, "must be 20, 40"),
            ({"radio": "na", "tx_power_mode": "max"}, "must be one of"),
            ({"radio": "na", "channel": 36}, "matches the current"),
        )
        for changes, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ApiError, message):
                    Session().preview("setDeviceRadio", {"id": DEVICE_ID}, changes)

    def test_a_radio_change_since_preview_is_stale(self):
        session = Session()
        plan = session.preview("setDeviceRadio", {"id": DEVICE_ID}, {"radio": "na", "channel": 44})
        session.internal.device["radio_table"][1]["channel"] = 149

        with self.assertRaisesRegex(ApiError, "radios changed after the preview"):
            session.apply(plan["changeId"])


if __name__ == "__main__":
    unittest.main()
