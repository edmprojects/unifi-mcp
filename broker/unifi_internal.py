"""Named operations on the Network application's internal (unofficial) API.

The web app's own API at /proxy/network/ covers what the documented API lacks:
client names, notes and fixed IPs, live client stats, device radio and port
tables, and more. It has no spec and can change with any update, so:

- every read is named here, with a hand-written field allowlist. Internal
  records carry credentials (x_passphrase, x_password, x_secret) and nothing
  documents which fields exist, so only listed fields leave the broker;
- every write is named here with a fixed set of fields, and goes through the
  same preview, owner approval code, and read-back as unifi_changes;
- `shapes` reports only the field names an endpoint returns, never values, so
  new allowlists are written against real data rather than guessed.

Paths follow the Art of WiFi UniFi API client (src/Client.php). Requests with
a body are POSTs, as that client sends them.

Standard library only: this file runs as the broker user from a root-owned copy.
"""

import copy
import ipaddress
import re
import time

import unifi_api
from unifi_api import ApiError
import unifi_changes

SITE = "{site}"
# Internal record IDs: 24-hex database IDs in older Network versions, UUIDs on
# Network 11.0.104 (seen live in rest/user).
OBJECT_ID = re.compile(r"^([0-9a-f]{24}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$")
MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
MAX_TEXT = 128
MAX_NOTE = 1024
MAX_SHAPE_PATHS = 400

# --- Field allowlists (unifi_api.allowed rules) -----------------------------

KNOWN_CLIENT = {
    "_id": True, "mac": True, "name": True, "hostname": True, "note": True, "noted": True,
    "use_fixedip": True, "fixed_ip": True, "network_id": True, "blocked": True, "oui": True,
    "is_wired": True, "first_seen": True, "last_seen": True, "usergroup_id": True,
}
ACTIVE_CLIENT = {
    "_id": True, "user_id": True, "mac": True, "name": True, "hostname": True, "oui": True,
    "ip": True, "network": True, "network_id": True, "is_wired": True, "is_guest": True,
    "essid": True, "ap_mac": True, "sw_mac": True, "sw_port": True, "radio": True, "radio_proto": True,
    "channel": True, "signal": True, "rssi": True, "noise": True, "satisfaction": True,
    "uptime": True, "tx_bytes": True, "rx_bytes": True, "tx_rate": True, "rx_rate": True,
    "use_fixedip": True, "fixed_ip": True, "blocked": True, "last_seen": True,
}
HEALTH = {
    "subsystem": True, "status": True, "num_user": True, "num_guest": True, "num_iot": True,
    "num_ap": True, "num_adopted": True, "num_disconnected": True, "num_pending": True,
    "num_gw": True, "num_sw": True, "wan_ip": True, "gateways": True, "nameservers": True,
    "isp_name": True, "isp_organization": True, "latency": True, "uptime": True, "drops": True,
    "xput_up": True, "xput_down": True, "speedtest_status": True, "speedtest_lastrun": True,
    "speedtest_ping": True, "lan_ip": True, "tx_bytes-r": True, "rx_bytes-r": True,
}
DEVICE = {
    "_id": True, "mac": True, "name": True, "model": True, "type": True, "state": True,
    "adopted": True, "version": True, "upgradable": True, "upgrade_to_firmware": True,
    "uptime": True, "ip": True, "led_override": True, "locating": True, "satisfaction": True,
    "num_sta": True,
    "radio_table": [{
        "name": True, "radio": True, "channel": True, "ht": True, "tx_power_mode": True,
        "tx_power": True, "min_rssi_enabled": True, "min_rssi": True,
    }],
    "radio_table_stats": [{
        "name": True, "radio": True, "channel": True, "tx_power": True, "num_sta": True,
        "satisfaction": True, "cu_total": True,
    }],
    "port_table": [{
        "port_idx": True, "name": True, "up": True, "enable": True, "speed": True,
        "full_duplex": True, "media": True, "poe_enable": True, "poe_mode": True,
        "poe_power": True, "portconf_id": True, "is_uplink": True, "tx_bytes": True, "rx_bytes": True,
    }],
    "uplink": {"type": True, "uplink_mac": True, "uplink_remote_port": True, "speed": True, "up": True},
}
ROGUE_AP = {
    "bssid": True, "essid": True, "channel": True, "freq": True, "band": True, "security": True,
    "signal": True, "rssi": True, "age": True, "is_rogue": True, "ap_mac": True, "oui": True,
    "last_seen": True,
}
PORT_FORWARD = {
    "_id": True, "name": True, "enabled": True, "src": True, "dst_port": True, "fwd": True,
    "fwd_port": True, "proto": True, "pfwd_interface": True, "log": True,
}
ROUTE = {
    "_id": True, "name": True, "enabled": True, "type": True, "gateway_type": True,
    "static-route_network": True, "static-route_nexthop": True, "static-route_distance": True,
    "static-route_type": True, "static-route_interface": True,
}

NAMED = {"id": True, "name": True}
DEVICE_REF = {"id": True, "name": True, "ip": True, "model": True, "model_name": True, "version": True}
LOG_EVENT = {
    "id": True, "key": True, "event": True, "category": True, "subcategory": True, "type": True,
    "severity": True, "status": True, "target": True, "timestamp": True,
    "title_raw": True, "message_raw": True,
    "parameters": {
        "ADMIN": NAMED, "CLIENT": {"id": True, "name": True, "hostname": True, "ip": True},
        "DEVICE": DEVICE_REF, "DEVICE_FROM": DEVICE_REF, "DEVICE_TO": DEVICE_REF,
        "NETWORK": {"id": True, "name": True, "subnet": True, "vlan_id": True, "network_purpose": True},
        "WLAN": NAMED, "IP": NAMED, "CONSOLE_NAME": NAMED, "PLATFORM": NAMED, "AUTH_METHOD": NAMED,
        "CHANNEL": NAMED, "CHANNEL_WIDTH": NAMED, "RADIO_BAND": NAMED, "SIGNAL_STRENGTH": NAMED,
        "PREVIOUS_CHANNEL": NAMED, "PREVIOUS_CHANNEL_WIDTH": NAMED, "PREVIOUS_RADIO_BAND": NAMED,
        "PREVIOUS_SIGNAL_STRENGTH": NAMED, "AVG_INTERFERENCE": NAMED, "AVG_UTILIZATION": NAMED,
        "DURATION": NAMED, "DATA_UP": NAMED, "DATA_DOWN": NAMED, "WIFI_STATS": NAMED,
    },
}
# The v2 system log answers with one page object, not a record list.
SYSTEM_LOG_PAGE = {"page_number": True, "total_element_count": True, "total_page_count": True, "data": [LOG_EVENT]}
PORT_PROFILE = {
    "_id": True, "name": True, "forward": True, "native_networkconf_id": True,
    "tagged_networkconf_ids": True, "excluded_networkconf_ids": True, "op_mode": True,
    "poe_mode": True, "isolation": True, "autoneg": True, "speed": True, "full_duplex": True,
    "stp_port_mode": True, "lldpmed_enabled": True, "port_security_enabled": True,
    "egress_rate_limit_kbps_enabled": True, "egress_rate_limit_kbps": True,
}
# v2 traffic: one object with per-app totals and per-client usage by app.
# category is a documented DPI category ID; application is numbered within it
# (the documented app ID is category * 65536 + application). Client
# fingerprints, icons, and Wi-Fi IDs are left out.
TRAFFIC_APP = {"application": True, "category": True, "bytes_received": True, "bytes_transmitted": True, "total_bytes": True}
TRAFFIC = {
    "total_usage_by_app": [{**TRAFFIC_APP, "client_count": True}],
    "client_usage_by_app": [{
        "client": {"mac": True, "name": True, "hostname": True, "oui": True, "is_wired": True},
        "usage_by_app": [{**TRAFFIC_APP, "activity_seconds": True}],
    }],
}
MAX_LOG_HOURS = 168
MAX_LOG_EVENTS = 100
# Network 11.0.104 keeps 24 hours of traffic: totals grew up to a 24-hour
# window and were identical for 25, 30, 48, 168, and 720 hours.
MAX_TRAFFIC_HOURS = 24

# name: (method, path, body, item rule, summary)
READS = {
    "activeClients": ("GET", f"api/s/{SITE}/stat/sta", None, ACTIVE_CLIENT,
                      "Connected clients with IP, network, AP or switch port, signal, uptime, and traffic."),
    "knownClients": ("GET", f"api/s/{SITE}/rest/user", None, KNOWN_CLIENT,
                     "Every client the gateway remembers, with name, note, fixed IP, and first and last seen."),
    "health": ("GET", f"api/s/{SITE}/stat/health", None, HEALTH,
               "Status of WAN, LAN, WLAN, and VPN: counts, WAN IP, ISP, latency, and throughput."),
    "devices": ("GET", f"api/s/{SITE}/stat/device", None, DEVICE,
                "Devices with firmware and available upgrades, radio settings and stats, and port tables."),
    "rogueAps": ("POST", f"api/s/{SITE}/stat/rogueap", {"within": 24}, ROGUE_AP,
                 "Neighboring access points seen in the last 24 hours."),
    "portForwards": ("GET", f"api/s/{SITE}/list/portforward", None, PORT_FORWARD,
                     "Port forwarding rules: what is reachable from the internet."),
    "routes": ("GET", f"api/s/{SITE}/rest/routing", None, ROUTE, "Static routes."),
    "portProfiles": ("GET", f"api/s/{SITE}/list/portconf", None, PORT_PROFILE,
                     "Switch port profiles: which networks a port carries, PoE, isolation, and speed."),
    "systemLog": ("POST", f"v2/api/site/{SITE}/system-log/all", None, SYSTEM_LOG_PAGE,
                  "Recent system log events, admin (AUDIT) and client and device (CLIENT_DEVICES) alike: what "
                  "happened to which client, device, network, or admin, and when. params: hours (1-168, default 24), "
                  "limit (1-100, default 50)."),
    "traffic": ("GET", f"v2/api/site/{SITE}/traffic?start={{start}}&end={{end}}&includeUnidentified=true", None, TRAFFIC,
                "Traffic by app over a recent window: totals per app, and each client's usage by app (bytes "
                "received, transmitted, and active seconds). params: hours (1-24, default 24); the gateway keeps 24 hours."),
}



# Endpoints whose response fields are not yet known; `shapes` reports their
# field names so allowlists can be written before they become reads. On
# Network 11.0.104 the v1 usage reports (stat/report/*.user, *.site) and DPI
# stats (stat/stadpi, stat/sitedpi) answered with empty lists; v2 traffic
# replaced them.
DISCOVERY = {
    "dashboard": ("GET", f"v2/api/site/{SITE}/aggregated-dashboard?historySeconds=3600", None),
}


# --- Transport --------------------------------------------------------------


def records(reply, path):
    """The record list from an internal reply: v1 wraps it in meta/data, v2 does not."""
    if isinstance(reply, dict) and "meta" in reply:
        meta = reply.get("meta") or {}
        if meta.get("rc") != "ok" or not isinstance(reply.get("data"), list):
            message = meta.get("msg")
            raise ApiError(f"Internal API refused {path}" + (f": {message}" if isinstance(message, str) else "."))
        return reply["data"]
    if isinstance(reply, list):
        return reply
    if isinstance(reply, dict):
        return [reply]
    raise ApiError(f"Internal API returned an unexpected reply for {path}.")


def site_name(call):
    sites = records(call("GET", "api/self/sites", None), "api/self/sites")
    if len(sites) != 1 or not isinstance(sites[0].get("name"), str):
        raise ApiError(f"Expected one internal site, found {len(sites)}.")
    return sites[0]["name"]


def resolve(path, site, **ids):
    return path.replace(SITE, site).format(**ids)


# --- Reads ------------------------------------------------------------------


def read(call, name, params=None, now=None):
    """Run one named internal read and return only its allowlisted fields.

    Only systemLog and traffic take params; every other read refuses them.
    """
    if name not in READS:
        raise ApiError(f"Unknown internal read {name!r}.")
    method, path, body, rule, _ = READS[name]
    params = params or {}
    window = {}
    if name == "systemLog":
        path, body = system_log_request(path, params, now)
    elif name == "traffic":
        window = traffic_window(params, now)
    elif params:
        raise ApiError(f"{name} takes no params.")
    site = site_name(call)
    items = records(call(method, resolve(path, site, **window), body), path)
    kept = [unifi_api.allowed(item, rule) for item in items]
    return {"read": name, "count": len(kept), "items": [item for item in kept if item is not unifi_api.MISSING]}


def system_log_request(path, params, now=None):
    """The time window and page size for a system log read, validated.

    Only the `all` log is read. Per-class logs need class-specific filters to
    return anything, and on Network 11.0.104 client-alert and
    device-alert returned no events while admin-activity used a different
    event shape; `all` carries both admin and client events.
    """
    unknown = sorted(set(params) - {"hours", "limit"})
    if unknown:
        raise ApiError(f"systemLog params are hours and limit; not {', '.join(unknown)}.")
    hours = whole_number("hours", params.get("hours", 24), MAX_LOG_HOURS)
    limit = whole_number("limit", params.get("limit", 50), MAX_LOG_EVENTS)
    end = now_ms(now)
    return path, {"pageNumber": 0, "pageSize": limit, "timestampFrom": end - hours * 3600 * 1000, "timestampTo": end}


def traffic_window(params, now=None):
    """The traffic read's start and end (ms) for the last `hours`."""
    unknown = sorted(set(params) - {"hours"})
    if unknown:
        raise ApiError(f"traffic takes only hours; not {', '.join(unknown)}.")
    hours = whole_number("hours", params.get("hours", 24), MAX_TRAFFIC_HOURS)
    end = now_ms(now)
    return {"start": end - hours * 3600 * 1000, "end": end}


def whole_number(field, value, ceiling):
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= ceiling:
        raise ApiError(f"{field} must be a whole number from 1 to {ceiling}.")
    return value


def now_ms(now=None):
    return int((now if now is not None else time.time()) * 1000)


def shapes(call, now=None):
    """Field names, never values, of every read and discovery endpoint.

    Used to write and check allowlists against what the gateway returns.
    """
    site = site_name(call)
    report = {}
    endpoints = {name: entry[:3] for name, entry in READS.items()}
    endpoints.update(DISCOVERY)
    for name, (method, path, body) in endpoints.items():
        if name == "systemLog":
            path, body = system_log_request(path, {}, now)
        window = traffic_window({}, now) if name == "traffic" else {}
        try:
            reply = call(method, resolve(path, site, **window), body)
        except ApiError as error:
            report[name] = {"error": str(error)}
            continue
        paths = set()
        # Record fields, as allowlists name them: "[]." is one record of the list.
        collect_paths(records(reply, path), "", paths)
        report[name] = {"fields": sorted(paths)[:MAX_SHAPE_PATHS], "truncated": len(paths) > MAX_SHAPE_PATHS}
    return report


def collect_paths(value, prefix, paths):
    if isinstance(value, dict):
        for key, item in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            paths.add(path)
            collect_paths(item, path, paths)
    elif isinstance(value, list):
        for item in value:
            collect_paths(item, f"{prefix}[]", paths)


def health_check(call):
    """Which named reads still answer; statuses only, for the startup log."""
    results = {}
    for name in READS:
        try:
            read(call, name)
            results[name] = "ok"
        except ApiError as error:
            results[name] = str(error)
    return results


# --- Writes -----------------------------------------------------------------


def text(limit, allow_empty=False):
    def check(value):
        if not isinstance(value, str) or len(value) > limit or (not value and not allow_empty):
            raise ApiError(f"must be text of {'0' if allow_empty else '1'} to {limit} characters")
        if any(ord(character) < 32 for character in value):
            raise ApiError("must be one line without control characters")
        return value
    return check


def boolean(value):
    if not isinstance(value, bool):
        raise ApiError("must be true or false")
    return value


def object_id(value):
    if not isinstance(value, str) or not OBJECT_ID.match(value):
        raise ApiError("must be an internal record ID (a UUID or 24 hex characters)")
    return value


def ipv4(value):
    try:
        return str(ipaddress.IPv4Address(value))
    except (ipaddress.AddressValueError, ValueError, TypeError):
        raise ApiError("must be an IPv4 address") from None


def choice(*options):
    def check(value):
        if value not in options:
            raise ApiError(f"must be one of {', '.join(options)}")
        return value
    return check


CLIENT_RECORD = f"api/s/{SITE}/rest/user/{{id}}"
DEVICE_RECORD = f"api/s/{SITE}/rest/device/{{id}}"
# Fields compared after a write: the editable, stable fields of each record.
CLIENT_COMPARED = ("name", "note", "noted", "use_fixedip", "fixed_ip", "network_id", "blocked")
DEVICE_COMPARED = ("name", "led_override", "locating")

# Each write: the record it changes, its accepted fields, and its impact. The
# body is the record's _id plus exactly these fields.
WRITES = {
    "renameClient": {
        "record": CLIENT_RECORD, "rule": KNOWN_CLIENT, "compared": CLIENT_COMPARED,
        "fields": {"name": text(MAX_TEXT)}, "required": ("name",),
        "impact": ("routine", "Renames a client in UniFi; the device itself is not affected."),
    },
    "setClientNote": {
        "record": CLIENT_RECORD, "rule": KNOWN_CLIENT, "compared": CLIENT_COMPARED,
        "fields": {"note": text(MAX_NOTE, allow_empty=True)}, "required": ("note",),
        "impact": ("routine", "Sets or clears a client's note in UniFi."),
    },
    "setClientFixedIp": {
        "record": CLIENT_RECORD, "rule": KNOWN_CLIENT, "compared": CLIENT_COMPARED,
        "fields": {"use_fixedip": boolean, "fixed_ip": ipv4, "network_id": object_id}, "required": ("use_fixedip",),
        "impact": ("disruptive", "Sets or removes a DHCP reservation; the client gets the address at its next lease renewal."),
    },
    "renameDevice": {
        "record": DEVICE_RECORD, "rule": DEVICE, "compared": DEVICE_COMPARED,
        "fields": {"name": text(MAX_TEXT)}, "required": ("name",),
        "impact": ("routine", "Renames a UniFi device; it may reprovision briefly."),
    },
    "setDeviceLed": {
        "record": DEVICE_RECORD, "rule": DEVICE, "compared": DEVICE_COMPARED,
        "fields": {"led_override": choice("default", "on", "off")}, "required": ("led_override",),
        "impact": ("routine", "Sets a device's status LED to on, off, or the site default."),
    },
}
RADIO_SETTINGS = ("channel", "ht", "tx_power_mode", "tx_power")
TX_POWER_MODES = ("auto", "high", "medium", "low", "custom")

# Actions on cmd/ endpoints, each against a client or device found by MAC.
# name: (target, category, summary)
ACTIONS = {
    "locateDevice": ("device", "routine", "Blinks or stops blinking a device's LED to find it."),
    "blockClient": ("client", "disruptive", "Blocks a client from every network; it is disconnected at once."),
    "unblockClient": ("client", "routine", "Lets a blocked client connect again."),
    "reconnectClient": ("client", "disruptive", "Disconnects a wireless client so it rejoins; a brief drop."),
    "forgetClient": ("client", "destructive", "Removes a client's history, including its UniFi name, note, and fixed IP."),
    "upgradeDevice": ("device", "disruptive", "Upgrades a device to its available firmware; it reboots and is offline for minutes."),
}
# Radio settings edit a device record, so they also re-send the rest of its radio table.
SET_RADIO = "setDeviceRadio"
ALL_WRITES = (*WRITES, SET_RADIO, *ACTIONS)


def internal_writes():
    return ALL_WRITES


def checked_changes(spec, changes):
    if not isinstance(changes, dict):
        raise ApiError("changes must be an object.")
    unknown = sorted(set(changes) - set(spec["fields"]))
    if unknown:
        raise ApiError(f"Not a field this operation changes: {', '.join(unknown)}.")
    missing = [name for name in spec["required"] if name not in changes]
    if missing:
        raise ApiError(f"Required: {', '.join(missing)}.")
    checked = {}
    for name, value in changes.items():
        try:
            checked[name] = spec["fields"][name](value)
        except ApiError as error:
            raise ApiError(f"{name}: {error}") from None
    return checked


def read_record(call, site, spec, record_id):
    path = resolve(spec["record"], site, id=record_id)
    found = records(call("GET", path, None), path)
    if len(found) != 1:
        raise ApiError(f"Expected one record at {path}, found {len(found)}.")
    return path, found[0]


def compared(record, spec):
    return {name: record.get(name) for name in spec["compared"]}


def preview(call, approvals, request):
    """Plan one internal write and issue its approval code to the owner."""
    plan, change = plan_change(call, request)
    change_id = approvals.issue(change, unifi_changes.plan_lines(plan) + ["    Unofficial internal API."])
    return {**plan, "changeId": change_id, "approvalExpiresInSeconds": unifi_changes.APPROVAL_TTL_SECONDS}


def plan_change(call, request):
    """The plan and stored change for one internal write; issues nothing."""
    name = request.get("operationId")
    params = request.get("params") or {}
    changes = request.get("changes") or {}
    site = site_name(call)
    if name in ACTIONS:
        return plan_action(call, site, name, params, changes)
    if name == SET_RADIO:
        return plan_radio(call, site, params, changes)
    spec = WRITES.get(name)
    if spec is None:
        raise ApiError(f"Unknown internal write {name!r}.")
    unknown = sorted(set(params) - {"id"})
    if unknown or "id" not in params:
        raise ApiError(f"{name} takes params: id (the record's internal ID, from knownClients or devices).")
    record_id = object_id(params["id"])
    checked = checked_changes(spec, changes)
    if name == "setClientFixedIp" and checked["use_fixedip"] and not {"fixed_ip", "network_id"} <= set(checked):
        raise ApiError("A reservation needs fixed_ip and network_id.")
    if name == "setClientNote":
        checked["noted"] = bool(checked["note"])

    path, current = read_record(call, site, spec, record_id)
    before = compared(current, spec)
    after = {**before, **checked}
    changed = unifi_changes.diff(before, after)
    if not changed:
        raise ApiError("The change matches the current configuration.")
    category, impact = spec["impact"]
    restore = {item["path"]: item["before"] for item in changed}
    plan = {
        "operationId": name, "kind": "update", "method": "PUT", "target": path,
        "impact": {"category": category, "summary": impact, "networkReferences": None},
        "current": unifi_api.allowed(current, spec["rule"]),
        "body": {"_id": record_id, **checked},
        "diff": changed,
        "rollback": rollback_plan(name, record_id, restore),
        "specDrift": [],
    }
    change = {
        "internal": True, "operationId": name, "kind": "update", "method": "PUT", "target": path,
        "body": {"_id": record_id, **checked}, "readPath": path, "before": before,
        "fingerprint": unifi_changes.fingerprint(before), "intended": sorted(item["path"] for item in changed),
    }
    return plan, change


def rollback_plan(name, record_id, restore):
    if name in ("renameClient", "renameDevice") and not restore.get("name"):
        return {
            "reversible": False, "operationId": None,
            "how": "The record had no custom name, and this operation cannot clear one; clear it in the console if needed.",
        }
    return {
        "reversible": True,
        "how": f"Preview {name} with the same params and these changes, then approve it.",
        "operationId": name, "params": {"id": record_id}, "changes": rollback_changes(name, restore),
    }


def rollback_changes(name, restore):
    if name == "setClientNote":
        return {"note": restore.get("note") or ""}
    if name == "setClientFixedIp":
        return {key: value for key, value in restore.items() if value is not None and key != "noted"} or {"use_fixedip": False}
    return {key: value for key, value in restore.items() if value is not None}


# --- Actions ----------------------------------------------------------------


def mac_param(name, params):
    if set(params) != {"mac"} or not isinstance(params.get("mac"), str) or not MAC.match(params["mac"].lower()):
        raise ApiError(f"{name} takes params: mac (the MAC address).")
    return params["mac"].lower()


def find(call, site, target, mac):
    """The raw client or device record with this MAC, or None."""
    path = f"api/s/{site}/rest/user" if target == "client" else f"api/s/{site}/stat/device"
    matches = [record for record in records(call("GET", path, None), path) if record.get("mac") == mac]
    if len(matches) > 1:
        raise ApiError(f"More than one {target} has MAC {mac}.")
    return matches[0] if matches else None


def state(call, site, target, mac):
    """The fields an action depends on; a change in them makes a preview stale."""
    record = find(call, site, target, mac)
    if record is None:
        return {"exists": False}
    if target == "client":
        return {"exists": True, "blocked": bool(record.get("blocked")), "name": record.get("name"), "note": record.get("note")}
    return {"exists": True, "version": record.get("version"), "upgradable": record.get("upgradable"),
            "upgrade_to_firmware": record.get("upgrade_to_firmware"), "state": record.get("state")}


def plan_action(call, site, name, params, changes):
    target, category, summary = ACTIONS[name]
    mac = mac_param(name, params)
    record = find(call, site, target, mac)
    if record is None:
        raise ApiError(f"No {target} with MAC {mac}.")
    before = state(call, site, target, mac)
    path, body, diff, rollback, expect = action_details(name, mac, record, changes)
    plan = {
        "operationId": name, "kind": "action", "method": "POST", "target": resolve(path, site),
        "impact": {"category": category, "summary": summary, "networkReferences": None},
        "current": unifi_api.allowed(record, KNOWN_CLIENT if target == "client" else DEVICE),
        "body": body, "diff": diff, "rollback": rollback, "specDrift": [],
    }
    change = {
        "internal": True, "operationId": name, "kind": "action", "method": "POST",
        "target": resolve(path, site), "body": body, "site": site, "lookup": target, "mac": mac,
        "fingerprint": unifi_changes.fingerprint(before), "expect": expect,
    }
    return plan, change


def action_details(name, mac, record, changes):
    """Path, body, diff, rollback, and expected after-state for one action."""
    def no_changes():
        if changes:
            raise ApiError(f"{name} takes no changes.")

    def irreversible(how):
        return {"reversible": False, "operationId": None, "how": how}

    def inverse(other, extra=None):
        return {"reversible": True, "operationId": other, "params": {"mac": mac}, "changes": extra or {},
                "how": f"Preview {other} for the same MAC, then approve it."}

    stamgr = f"api/s/{SITE}/cmd/stamgr"
    if name == "locateDevice":
        enabled = checked_changes({"fields": {"enabled": boolean}, "required": ("enabled",)}, changes)["enabled"]
        return (f"api/s/{SITE}/cmd/devmgr", {"cmd": "set-locate" if enabled else "unset-locate", "mac": mac},
                [{"path": "locating", "before": record.get("locating"), "after": enabled}],
                inverse("locateDevice", {"enabled": not enabled}), None)
    no_changes()
    blocked = bool(record.get("blocked"))
    if name == "blockClient":
        if blocked:
            raise ApiError("The client is already blocked.")
        return (stamgr, {"cmd": "block-sta", "mac": mac}, [{"path": "blocked", "before": False, "after": True}],
                inverse("unblockClient"), {"blocked": True})
    if name == "unblockClient":
        if not blocked:
            raise ApiError("The client is not blocked.")
        return (stamgr, {"cmd": "unblock-sta", "mac": mac}, [{"path": "blocked", "before": True, "after": False}],
                inverse("blockClient"), {"blocked": False})
    if name == "reconnectClient":
        return (stamgr, {"cmd": "kick-sta", "mac": mac}, [],
                irreversible("A reconnect is momentary; there is nothing to undo."), None)
    if name == "forgetClient":
        return (stamgr, {"cmd": "forget-sta", "macs": [mac]}, [{"path": "known", "before": True, "after": False}],
                irreversible("Forgetting deletes the client's UniFi name, note, and fixed IP; they are listed in current."),
                {"exists": False})
    if not record.get("upgradable") or not record.get("upgrade_to_firmware"):
        raise ApiError("The device has no firmware upgrade available.")
    return (f"api/s/{SITE}/cmd/devmgr/upgrade", {"mac": mac},
            [{"path": "version", "before": record.get("version"), "after": record.get("upgrade_to_firmware")}],
            irreversible("Firmware cannot be downgraded through this MCP."), None)


# --- Radio settings -----------------------------------------------------------


def plan_radio(call, site, params, changes):
    """Change one radio's channel, width, or transmit power on an access point."""
    unknown = sorted(set(params) - {"id"})
    if unknown or "id" not in params:
        raise ApiError(f"{SET_RADIO} takes params: id (the device's internal ID, from devices).")
    device_id = object_id(params["id"])
    fields = {"radio": text(8), "channel": radio_channel, "ht": radio_width,
              "tx_power_mode": choice(*TX_POWER_MODES), "tx_power": tx_power}
    checked = checked_changes({"fields": fields, "required": ("radio",)}, changes)
    settings = {key: value for key, value in checked.items() if key != "radio"}
    if not settings:
        raise ApiError(f"Change at least one of {', '.join(RADIO_SETTINGS)}.")
    path, device = read_record(call, site, {"record": DEVICE_RECORD}, device_id)
    table = device.get("radio_table")
    if not isinstance(table, list):
        raise ApiError("The device has no radio table.")
    matches = [index for index, entry in enumerate(table) if isinstance(entry, dict) and entry.get("radio") == checked["radio"]]
    if len(matches) != 1:
        radios = ", ".join(str(entry.get("radio")) for entry in table if isinstance(entry, dict))
        raise ApiError(f"No single radio {checked['radio']!r} on this device; it has {radios}.")
    index = matches[0]
    before = {key: table[index].get(key) for key in RADIO_SETTINGS}
    after = {**before, **settings}
    diff = [{"path": f"radio_table[{checked['radio']}].{key}", "before": before[key], "after": after[key]}
            for key in RADIO_SETTINGS if before[key] != after[key]]
    if not diff:
        raise ApiError("The change matches the current configuration.")
    # The rest of the table, and the rest of this radio's entry, go back as read.
    new_table = copy.deepcopy(table)
    new_table[index].update(settings)
    restore = {key: before[key] for key in settings if before[key] is not None}
    plan = {
        "operationId": SET_RADIO, "kind": "update", "method": "PUT", "target": path,
        "impact": {"category": "disruptive",
                   "summary": "Changes an access point radio; its clients reconnect and coverage can change.",
                   "networkReferences": None},
        "current": unifi_api.allowed(device, DEVICE),
        "body": {"_id": device_id, "radio_table": unifi_api.allowed(new_table, DEVICE["radio_table"])},
        "diff": diff,
        "rollback": {"reversible": True, "operationId": SET_RADIO, "params": {"id": device_id},
                     "changes": {"radio": checked["radio"], **restore},
                     "how": f"Preview {SET_RADIO} with the same params and these changes, then approve it."},
        "specDrift": [],
    }
    change = {
        "internal": True, "operationId": SET_RADIO, "kind": "radio", "method": "PUT", "target": path,
        "body": {"_id": device_id, "radio_table": new_table}, "readPath": path, "radio": checked["radio"],
        "fingerprint": unifi_changes.fingerprint(table), "before": before, "after": after,
    }
    return plan, change


def radio_channel(value):
    if value == "auto" or (isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 233):
        return value
    raise ApiError('must be "auto" or a channel number')


def radio_width(value):
    if value in (20, 40, 80, 160, 320):
        return value
    raise ApiError("must be 20, 40, 80, 160, or 320")


def tx_power(value):
    if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 30:
        return value
    raise ApiError("must be 1 to 30 dBm")


# --- Apply ------------------------------------------------------------------


def apply(call, approvals, change):
    """Send an approved internal change, re-checking it first, then verify it."""
    if change["kind"] == "action":
        return apply_action(call, approvals, change)
    if change["kind"] == "radio":
        return apply_radio(call, approvals, change)
    return apply_record(call, approvals, change)


def send(call, change):
    try:
        records(call(change["method"], change["target"], change["body"]), change["target"])
        return None
    except ApiError as error:
        return str(error)


def finish(approvals, change, verified, write_error, **details):
    status = "applied" if verified else ("indeterminate" if write_error else "not_verified")
    approvals.announce(f"--- {change['operationId']}: {status}")
    return {"operationId": change["operationId"], "kind": change["kind"], "target": change["target"],
            "status": status, "writeError": write_error, "verified": verified, **details}


def apply_action(call, approvals, change):
    site, target, mac = change["site"], change["lookup"], change["mac"]
    if unifi_changes.fingerprint(state(call, site, target, mac)) != change["fingerprint"]:
        raise ApiError(f"Refused: the {target} changed after the preview. Preview the change again.")
    write_error = send(call, change)
    after = state(call, site, target, mac)
    expect = change["expect"]
    if expect is None:
        verified = write_error is None
        read_back = "The gateway accepted the command; it leaves nothing to read back."
    else:
        verified = all(after.get(key) == value for key, value in expect.items())
        read_back = f"After: {', '.join(f'{key}={after.get(key)}' for key in expect)}."
    return finish(approvals, change, verified, write_error, readBack=read_back)


def apply_radio(call, approvals, change):
    current = records(call("GET", change["readPath"], None), change["readPath"])
    if len(current) != 1 or unifi_changes.fingerprint(current[0].get("radio_table")) != change["fingerprint"]:
        raise ApiError("Refused: the device's radios changed after the preview. Preview the change again.")
    write_error = send(call, change)
    after_records = records(call("GET", change["readPath"], None), change["readPath"])
    entries = [entry for entry in (after_records[0].get("radio_table") or []) if isinstance(entry, dict)
               and entry.get("radio") == change["radio"]] if len(after_records) == 1 else []
    actual = {key: entries[0].get(key) for key in RADIO_SETTINGS} if len(entries) == 1 else {}
    changed = unifi_changes.diff(change["before"], actual)
    return finish(approvals, change, actual == change["after"], write_error, changed=changed)


def apply_record(call, approvals, change):
    name = change["operationId"]
    current = records(call("GET", change["readPath"], None), change["readPath"])
    if len(current) != 1 or unifi_changes.fingerprint(compared(current[0], WRITES[name])) != change["fingerprint"]:
        raise ApiError("Refused: the record changed after the preview. Preview the change again.")
    write_error = send(call, change)
    after_records = records(call("GET", change["readPath"], None), change["readPath"])
    after = compared(after_records[0], WRITES[name]) if len(after_records) == 1 else {}
    changed = unifi_changes.diff(change["before"], after)
    actual = {item["path"] for item in changed}
    intended = set(change["intended"])
    return finish(approvals, change, actual == intended, write_error, changed=changed,
                  unexpectedChanges=sorted(actual - intended), missingChanges=sorted(intended - actual))
