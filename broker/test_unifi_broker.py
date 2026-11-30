from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

import unifi_api
import unifi_broker
import unifi_changes

IOT_NETWORK_ID = "0e700000-0000-4000-8000-000000000030"
SPEC_PATH = Path(__file__).resolve().parent.parent / "spec" / "network-11.0.104.openapi.json"
SITE_ID = "51e00000-0000-3000-8000-000000000001"
PIN = "sha256//" + "A" * 43 + "="
ADDRESS = unifi_broker.GatewayAddress("192.0.2.1", PIN)


class AllowedFieldsTest(unittest.TestCase):
    def test_wifi_broadcasts_keep_only_listed_fields(self):
        record = {
            "id": "w1",
            "name": "Home IoT",
            "unlistedField": "dropped",
            "securityConfiguration": {
                "type": "WPA2_PERSONAL",
                "passphrase": "hunter2",
                "presharedKeys": [{"passphrase": "x"}],
            },
            "network": {"type": "SPECIFIC", "networkId": "n1", "extra": 1},
            "broadcastingDeviceFilter": None,
        }

        self.assertEqual(
            unifi_broker.allowed_fields(record, unifi_broker.LIST_OPERATIONS["wifi-broadcasts"][1]),
            {
                "id": "w1",
                "name": "Home IoT",
                "securityConfiguration": {"type": "WPA2_PERSONAL"},
                "network": {"type": "SPECIFIC", "networkId": "n1"},
                "broadcastingDeviceFilter": None,
            },
        )

    def test_firewall_policies_keep_network_selectors_only(self):
        policy = {
            "source": {
                "zoneId": "z1",
                "trafficFilter": {
                    "type": "NETWORK",
                    "networkFilter": {"networkIds": [IOT_NETWORK_ID], "matchOpposite": False},
                },
            },
            "destination": {"trafficFilter": {"type": "PORT", "portFilter": {"type": "PORTS", "ports": [443]}}},
        }
        kept = unifi_broker.allowed_fields(policy, unifi_broker.LIST_OPERATIONS["firewall-policies"][1])

        self.assertEqual(
            kept["source"]["trafficFilter"]["networkFilter"],
            {"networkIds": [IOT_NETWORK_ID], "matchOpposite": False},
        )
        self.assertEqual(kept["destination"]["trafficFilter"], {"type": "PORT"})

    def test_drops_values_whose_shape_does_not_match_the_rule(self):
        allowlist = {"name": True, "features": True, "action": {"type": True}}
        record = {"name": {"nested": "secret"}, "features": ["gateway", {"x": 1}], "action": "BLOCK"}

        self.assertEqual(unifi_broker.allowed_fields(record, allowlist), {})

    def test_every_list_operation_has_an_allowlist(self):
        for operation, (path, allowlist) in unifi_broker.LIST_OPERATIONS.items():
            self.assertTrue(path and allowlist, operation)


class ReadTest(unittest.TestCase):
    def test_list_operations_read_one_site_endpoint_through_the_allowlist(self):
        gateway = mock.Mock()
        gateway.list.return_value = [{"id": "z", "name": "IoT", "networkIds": []}]

        result = unifi_broker.read(gateway, "firewall-zones")

        gateway.list.assert_called_once_with("firewall/zones")
        self.assertEqual(result, [{"id": "z", "name": "IoT"}])

    def test_curated_operations_keep_their_names(self):
        self.assertIn("clients", unifi_broker.OPERATIONS)
        self.assertIn("internal-health", unifi_broker.OPERATIONS)


class GatewayRequestTest(unittest.TestCase):
    def run_request(self, *args):
        with mock.patch.object(unifi_broker.subprocess, "run") as run:
            run.return_value = mock.Mock(returncode=0, stdout='{"data": [], "totalCount": 0}\n200')
            unifi_broker.gateway_request(ADDRESS, "secret-api-key", *args)
        return run.call_args

    def test_requests_go_to_the_configured_gateway_with_its_pinned_key(self):
        argv = self.run_request("sites").args[0]

        self.assertEqual(argv[argv.index("--pinnedpubkey") + 1], PIN)
        self.assertEqual(argv[-1], "https://192.0.2.1/proxy/network/integration/v1/sites")

    def test_ipv6_hosts_are_bracketed(self):
        address = unifi_broker.GatewayAddress("2001:db8::1", PIN)

        self.assertEqual(address.base(), "https://[2001:db8::1]/proxy/network/integration/v1/")
        self.assertEqual(address.base(internal=True), "https://[2001:db8::1]/proxy/network/")

    def test_reads_never_choose_an_http_method_or_send_a_body(self):
        argv = self.run_request("sites").args[0]

        self.assertFalse({"-X", "--request", "--data", "--data-binary", "-d"} & set(argv))
        self.assertNotIn("secret-api-key", " ".join(argv))

    def test_the_write_sends_put_with_the_key_only_on_stdin(self):
        call = self.run_request("sites/s/firewall/policies/p", "PUT", {"description": "x"})
        argv = call.args[0]

        self.assertEqual(argv[argv.index("--request") + 1], "PUT")
        self.assertEqual(json.loads(argv[argv.index("--data-binary") + 1]), {"description": "x"})
        self.assertNotIn("secret-api-key", " ".join(argv))
        self.assertEqual(call.kwargs["input"], "X-API-Key: secret-api-key\n")


class ParseRequestTest(unittest.TestCase):
    def test_accepts_reader_operations_and_json_requests_only(self):
        self.assertEqual(unifi_broker.parse_request(b"clients\n"), {"operation": "clients"})
        read = b'{"operation": "read-api", "operationId": "getInfo", "params": {}}\n'
        self.assertEqual(unifi_broker.parse_request(read)["operationId"], "getInfo")
        retired = b'{"operation": "preview-policy-description", "description": "x"}\n'
        for line in (b"devices-delete\n", b'{"operation": "clients"}\n', b'{"operation": "put"}\n', retired):
            with self.assertRaisesRegex(unifi_broker.UniFiError, "^Unknown operation.$"):
                unifi_broker.parse_request(line)


class SpecDispatchTest(unittest.TestCase):
    def gateway(self, response=None, error=None):
        spec = unifi_api.ApiSpec.load(SPEC_PATH)
        gateway = unifi_broker.Gateway(ADDRESS, "secret-api-key", f"sites/{SITE_ID}", spec)
        calls = []

        def fake_request(address, key, path, method="GET", body=None):
            calls.append((method, path, body))
            if error:
                raise error
            return response

        return gateway, calls, mock.patch.object(unifi_broker, "gateway_request", side_effect=fake_request)

    def test_routes_full_api_reads_through_the_spec_with_the_site_supplied(self):
        gateway, calls, patch = self.gateway({"applicationVersion": "11.0.104", "secret": "x"})
        with patch:
            result = unifi_broker.dispatch(
                gateway, None, {"operation": "read-api", "operationId": "getInfo", "params": {}}
            )

        self.assertEqual(calls, [("GET", "info", None)])
        self.assertEqual(result, {"operationId": "getInfo", "result": {"applicationVersion": "11.0.104"}})

    def test_gateway_errors_keep_their_http_status(self):
        gateway, _, patch = self.gateway(error=unifi_broker.UniFiError("Gateway returned HTTP 404.", 404))
        with patch, self.assertRaises(unifi_api.ApiError) as raised:
            gateway.call("GET", f"sites/{SITE_ID}/dns/policies/x")

        self.assertEqual(raised.exception.status, 404)

    def test_writes_reach_the_gateway_only_through_an_approved_change(self):
        gateway, calls, patch = self.gateway({})
        approvals = unifi_changes.Approvals(announce=lambda _: None)
        with patch, self.assertRaisesRegex(unifi_api.ApiError, "No approved change is pending"):
            unifi_broker.dispatch(gateway, approvals, {"operation": "apply-change", "changeId": "0" * 16, "approvalCode": "ABCD-EFGH"})

        self.assertEqual(calls, [])

class InternalRoutingTest(unittest.TestCase):
    def test_internal_requests_use_the_internal_base_and_route_to_unifi_internal(self):
        gateway = unifi_broker.Gateway(ADDRESS, "secret-api-key", f"sites/{SITE_ID}")
        calls = []

        def fake_request(address, key, path, method="GET", body=None, internal=False):
            calls.append(address.base(internal) + path)
            return {"meta": {"rc": "ok"}, "data": [{"name": "default"}] if path == "api/self/sites" else []}

        with mock.patch.object(unifi_broker, "gateway_request", side_effect=fake_request):
            result = unifi_broker.dispatch(gateway, None, {"operation": "read-internal", "name": "routes"})

        self.assertEqual(calls, [
            "https://192.0.2.1/proxy/network/api/self/sites",
            "https://192.0.2.1/proxy/network/api/s/default/rest/routing",
        ])
        self.assertEqual(result, {"read": "routes", "count": 0, "items": []})

    def test_internal_health_is_a_plain_read(self):
        self.assertEqual(unifi_broker.parse_request(b"internal-health\n"), {"operation": "internal-health"})
        self.assertIn("read-internal", unifi_broker.JSON_OPERATIONS)


class EmptyBodyTest(unittest.TestCase):
    def test_actions_and_deletes_answer_with_an_empty_body(self):
        with mock.patch.object(unifi_broker.subprocess, "run") as run:
            run.return_value = mock.Mock(returncode=0, stdout="\n200")
            self.assertEqual(unifi_broker.gateway_request(ADDRESS, "k", "sites/s/devices/d/actions", "POST", {"action": "RESTART"}), {})


class ParallelConnectionTest(unittest.TestCase):
    """Regression: nine simultaneous connections from six parallel tool calls."""

    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(dir="/private/tmp"))
        self.socket_path = self.directory / "broker.sock"

    def tearDown(self):
        for entry in self.directory.iterdir():
            entry.unlink()
        self.directory.rmdir()

    def query(self, operation):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(10)
            connection.connect(str(self.socket_path))
            connection.sendall(f"{operation}\n".encode())
            return json.load(connection.makefile("r"))

    def test_answers_every_parallel_connection_while_gateway_reads_are_slow(self):
        def slow_read(gateway, operation):
            time.sleep(0.2)  # One live gateway read takes about this long.
            return [operation]

        server = unifi_broker.open_server(self.socket_path, 0o600)
        with server, mock.patch.object(unifi_broker, "read", side_effect=slow_read):
            threading.Thread(
                target=unifi_broker.answer_forever,
                args=(server, "key", None, unifi_changes.Approvals(announce=lambda _: None)),
                daemon=True,
            ).start()
            with ThreadPoolExecutor(max_workers=12) as pool:
                replies = list(pool.map(self.query, ["networks"] * 12))

        self.assertEqual(replies, [{"result": ["networks"]}] * 12)


class StaleSocketTest(unittest.TestCase):
    def setUp(self):
        # Short path: macOS limits Unix socket paths to 104 bytes.
        self.directory = Path(tempfile.mkdtemp(dir="/private/tmp"))
        self.socket_path = self.directory / "broker.sock"

    def tearDown(self):
        for entry in self.directory.iterdir():
            entry.unlink()
        self.directory.rmdir()

    def test_removes_a_socket_nothing_listens_on(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as dead:
            dead.bind(str(self.socket_path))

        unifi_broker.clear_stale_socket(self.socket_path)

        self.assertFalse(self.socket_path.exists())

    def test_refuses_to_replace_a_live_broker(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as live:
            live.bind(str(self.socket_path))
            live.listen(1)

            with self.assertRaisesRegex(unifi_broker.UniFiError, "already running"):
                unifi_broker.clear_stale_socket(self.socket_path)

        self.assertTrue(stat.S_ISSOCK(os.lstat(self.socket_path).st_mode))

    def test_refuses_to_replace_an_unexpected_file(self):
        self.socket_path.write_text("not a socket")

        with self.assertRaisesRegex(unifi_broker.UniFiError, "not a socket"):
            unifi_broker.clear_stale_socket(self.socket_path)

        self.assertEqual(self.socket_path.read_text(), "not a socket")

    def test_missing_socket_is_fine(self):
        unifi_broker.clear_stale_socket(self.socket_path)

    def test_serve_cleanup_leaves_a_replaced_socket_alone(self):
        self.socket_path.write_text("someone else's")

        unifi_broker.remove_own_socket(str(self.socket_path), bound_inode=-1)

        self.assertTrue(self.socket_path.exists())


if __name__ == "__main__":
    unittest.main()
