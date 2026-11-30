import json
from pathlib import Path
import unittest

import unifi_api

SPEC_PATH = Path(__file__).resolve().parent.parent / "spec" / "network-11.0.104.openapi.json"
SPEC = unifi_api.ApiSpec.load(SPEC_PATH)
SITE_ID = "51e00000-0000-3000-8000-000000000001"
WIFI_ID = "8d000000-0000-4000-8000-000000000004"


def wifi_details_with_secrets():
    """A WPA2-Personal broadcast with every credential the spec can carry."""
    return {
        "type": "STANDARD",
        "id": WIFI_ID,
        "name": "Home IoT",
        "enabled": True,
        "undocumentedFirmwareField": "dropped",
        "network": {"type": "SPECIFIC", "networkId": "0e700000-0000-4000-8000-000000000030"},
        "securityConfiguration": {
            "type": "WPA2_PERSONAL",
            "passphrase": "hunter2-hunter2",
            "presharedKeys": [{"network": {"type": "NATIVE"}, "passphrase": "ppsk-secret"}],
            "groupRekeyIntervalSeconds": 3600,
        },
    }


class SpecTest(unittest.TestCase):
    def test_loads_every_documented_operation(self):
        self.assertEqual(SPEC.version, "11.0.104")
        self.assertEqual(len(SPEC.operations), 73)
        self.assertEqual(len(unifi_api.read_operations(SPEC)), 41)

    def test_every_credential_like_field_is_classified(self):
        unclassified = SPEC.credential_like_fields() - unifi_api.EXCLUDED_FIELDS - unifi_api.REVIEWED_FIELDS

        self.assertEqual(unclassified, set(), "classify new fields in EXCLUDED_FIELDS or REVIEWED_FIELDS")

    def test_classifications_name_fields_the_spec_still_has(self):
        declared = {
            (name, prop)
            for name, schema in SPEC.schemas.items()
            for part in schema.get("allOf", [schema])
            for prop in (part.get("properties") or {})
        }

        self.assertEqual((unifi_api.EXCLUDED_FIELDS | unifi_api.REVIEWED_FIELDS) - declared, set())

    def test_every_read_has_a_derivable_allowlist(self):
        for operation_id in unifi_api.read_operations(SPEC):
            self.assertIsInstance(SPEC.response_rule(operation_id), dict, operation_id)


class AllowlistTest(unittest.TestCase):
    def read(self, operation_id, response, params=None):
        return unifi_api.read(SPEC, lambda *_: response, SITE_ID, operation_id, params or {})["result"]

    def test_wifi_details_drop_passphrases_and_undocumented_fields(self):
        result = self.read("getWifiBroadcastDetails", wifi_details_with_secrets(), {"wifiBroadcastId": WIFI_ID})

        text = json.dumps(result)
        self.assertNotIn("hunter2", text)
        self.assertNotIn("ppsk-secret", text)
        self.assertNotIn("presharedKeys", text)
        self.assertNotIn("undocumentedFirmwareField", text)
        self.assertEqual(
            result["securityConfiguration"],
            {"type": "WPA2_PERSONAL", "groupRekeyIntervalSeconds": 3600},
        )
        self.assertEqual(result["network"]["networkId"], "0e700000-0000-4000-8000-000000000030")

    def test_voucher_codes_never_leave_the_broker(self):
        voucher = {"id": "v1", "name": "Guest", "code": "1234567890", "authorizedGuestCount": 0}
        page = {"offset": 0, "limit": 25, "count": 1, "totalCount": 1, "data": [voucher]}

        self.assertNotIn("code", self.read("getVouchers", page)["data"][0])
        self.assertNotIn(
            "1234567890",
            json.dumps(self.read("getVoucher", voucher, {"voucherId": "6f000000-0000-4000-8000-000000000013"})),
        )

    def test_keeps_documented_fields_named_like_credentials_that_are_not_secret(self):
        page = {"offset": 0, "limit": 25, "count": 1, "totalCount": 1, "data": [{"code": "US", "name": "United States"}]}

        self.assertEqual(self.read("getCountries", page)["data"], [{"code": "US", "name": "United States"}])

    def test_drops_values_whose_structure_does_not_match_the_spec(self):
        # Structure is enforced (an object where the spec has a list is dropped);
        # scalar types are not, since a mistyped scalar cannot carry hidden fields.
        page = {"offset": 0, "limit": 25, "count": 1, "totalCount": {"nested": "x"}, "data": {"not": "a list"}}

        self.assertEqual(self.read("getCountries", page), {"offset": 0, "limit": 25, "count": 1})


class BuildPathTest(unittest.TestCase):
    def path(self, operation_id, params):
        return unifi_api.build_path(SPEC, operation_id, params, SITE_ID)

    def test_supplies_the_site_and_encodes_query_parameters(self):
        self.assertEqual(
            self.path("getDnsPolicyPage", {"limit": 50, "filter": "domain.eq('a b')"}),
            f"sites/{SITE_ID}/dns/policies?limit=50&filter=domain.eq%28%27a%20b%27%29",
        )
        self.assertEqual(self.path("getInfo", {}), "info")

    def test_refuses_another_site_unknown_or_missing_parameters(self):
        for params, message in (
            ({"siteId": SITE_ID}, "Unsupported parameters"),
            ({"verbose": True}, "Unsupported parameters"),
            ({}, "requires wifiBroadcastId"),
        ):
            with self.assertRaisesRegex(unifi_api.ApiError, message):
                self.path("getWifiBroadcastDetails", params)

    def test_refuses_malformed_values(self):
        for operation_id, params in (
            ("getWifiBroadcastDetails", {"wifiBroadcastId": "../../networks"}),
            ("getDnsPolicyPage", {"limit": 201}),
            ("getDnsPolicyPage", {"offset": -1}),
            ("getDnsPolicyPage", {"limit": True}),
            ("getDnsPolicyPage", {"filter": "a\nb"}),
            ("getDnsPolicyPage", {"filter": "x" * 1001}),
        ):
            with self.assertRaises(unifi_api.ApiError, msg=f"{operation_id} {params}"):
                self.path(operation_id, params)

    def test_reads_refuse_write_operations(self):
        with self.assertRaisesRegex(unifi_api.ApiError, "not a documented read"):
            unifi_api.read(SPEC, lambda *_: {}, SITE_ID, "deleteDnsPolicy", {"dnsPolicyId": SITE_ID})
        with self.assertRaisesRegex(unifi_api.ApiError, "not a documented read"):
            unifi_api.read(SPEC, lambda *_: {}, SITE_ID, "noSuchOperation", {})


if __name__ == "__main__":
    unittest.main()
