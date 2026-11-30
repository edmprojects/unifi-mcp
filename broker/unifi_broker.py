"""UniFi gateway reads and approval-gated writes, served over a Unix socket.

The shared core of the persistent broker (unifi_service.py), which runs it as
a LaunchDaemon under the `_unifibroker` user. A client sends one request line
per connection and receives one JSON line, {"result": ...} or {"error": ...}.
Curated reads send a bare operation name, the protocol of the retired
unifi-reader.py; full-API reads and every write send a JSON object line (see
JSON_OPERATIONS), implemented from the Network API spec by unifi_api.py and
unifi_changes.py. The API key never leaves the broker process.
"""

import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import threading
from typing import NamedTuple

# `python3 -I` leaves the script's directory off sys.path. The sibling modules
# sit next to this file in the root-owned install directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import unifi_api  # noqa: E402
import unifi_changes  # noqa: E402
import unifi_internal  # noqa: E402



class GatewayAddress(NamedTuple):
    """Where the gateway answers, and the public key its TLS certificate must carry.

    The owner sets both with `set-gateway`. `pin` is curl's --pinnedpubkey
    form, sha256//<base64 SHA-256 of the DER public key>.
    """

    host: str
    pin: str

    def base(self, internal=False):
        """The integration API's v1 root, or the Network application's internal API.

        The internal API is the one the Network web app itself uses (v1 under
        api/, v2 under v2/api/). It is undocumented and can change with any
        update; unifi_internal.py names every operation on it and allowlists
        every field.
        """
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"https://{host}/proxy/network/" + ("" if internal else "integration/v1/")

# Each operation maps to one site-scoped GET list endpoint and the fields it may
# return. A field maps to True for a scalar or a list of scalars, or to a nested
# allowlist for an object. Anything not listed, including any credential a
# firmware update adds, never leaves this process. These six back the curated
# MCP tools; every other read goes through unifi_api.read.
METADATA = {"origin": True}
# networkFilter holds the network selector of a NETWORK traffic filter
# (Network API spec: "Firewall policy network filter").
FIREWALL_ENDPOINT = {
    "zoneId": True,
    "trafficFilter": {
        "type": True,
        "networkFilter": {"networkIds": True, "matchOpposite": True},
    },
}
LIST_OPERATIONS = {
    "clients": ("clients", {
        "id": True, "name": True, "type": True, "ipAddress": True, "macAddress": True,
        "connectedAt": True, "uplinkDeviceId": True, "access": {"type": True},
    }),
    "devices": ("devices", {
        "id": True, "name": True, "model": True, "state": True, "ipAddress": True,
        "macAddress": True, "firmwareVersion": True, "firmwareUpdatable": True,
        "supported": True, "features": True, "interfaces": True,
    }),
    "networks": ("networks", {
        "id": True, "name": True, "vlanId": True, "enabled": True, "default": True,
        "management": True, "zoneId": True, "metadata": METADATA,
    }),
    "wifi-broadcasts": ("wifi/broadcasts", {
        "id": True, "name": True, "type": True, "enabled": True,
        "securityConfiguration": {"type": True},
        "network": {"type": True, "networkId": True},
        "broadcastingDeviceFilter": {"type": True}, "metadata": METADATA,
    }),
    "firewall-policies": ("firewall/policies", {
        "id": True, "name": True, "description": True, "enabled": True, "index": True,
        "action": {"type": True, "allowReturnTraffic": True},
        "source": FIREWALL_ENDPOINT, "destination": FIREWALL_ENDPOINT,
        "ipProtocolScope": {"ipVersion": True}, "connectionStateFilter": True,
        "loggingEnabled": True, "schedule": {"mode": True}, "metadata": METADATA,
    }),
    "firewall-zones": ("firewall/zones", {"id": True, "name": True}),
}
OPERATIONS = (*LIST_OPERATIONS, "internal-health")
SCALARS = (str, int, float, bool, type(None))

PAGE_LIMIT = 100
MAX_PAGES = 20

# The six MCP tools open nine connections at once. A serial loop with a backlog
# of four refused the rest (ECONNREFUSED), so connections are answered on
# threads and the backlog holds any beyond the concurrency cap.
LISTEN_BACKLOG = 64
MAX_CONCURRENT_REQUESTS = 8
MAX_REQUEST_BYTES = 4096

JSON_OPERATIONS = ("read-api", "read-internal", "preview-change", "preview-batch", "apply-change")


class UniFiError(Exception):
    """An API error safe to report without echoing the request or response."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


# --- Gateway requests -------------------------------------------------------


def gateway_request(address, key, path, method="GET", body=None, internal=False):
    """One HTTPS request to the gateway; returns the parsed JSON body, or {}.

    The pinned key authenticates the gateway even though its TLS certificate
    is self-signed. curl reads the credential from stdin, outside argv. Only
    unifi_changes.apply passes a method other than GET.
    """
    argv = [
        "/usr/bin/curl", "--disable", "--silent", "--show-error",
        "--noproxy", "*", "--proto", "=https", "--max-time", "10",
        "--max-filesize", "1048576", "--insecure", "--pinnedpubkey",
        address.pin, "--header", "@-", "--write-out", "\n%{http_code}",
    ]
    if method != "GET":
        argv += [
            "--request", method, "--header", "Content-Type: application/json",
            "--data-binary", json.dumps(body),
        ]
    response = subprocess.run(
        argv + [address.base(internal) + path],
        input=f"X-API-Key: {key}\n",
        capture_output=True,
        text=True,
        timeout=12,
    )
    if response.returncode:
        raise UniFiError(f"Gateway request failed (curl exit {response.returncode}).")
    text, _, status = response.stdout.rpartition("\n")
    if status not in ("200", "201"):
        raise UniFiError(f"Gateway returned HTTP {status}.", int(status) if status.isdigit() else None)
    # Actions and deletes answer with an empty body.
    return json.loads(text) if text.strip() else {}


def get_page(address, key, path, offset):
    page = gateway_request(address, key, f"{path}?offset={offset}&limit={PAGE_LIMIT}")
    if not isinstance(page.get("data"), list) or not isinstance(page.get("totalCount"), int):
        raise UniFiError("Gateway returned an unexpected page format.")
    return page


def list_records(address, key, path):
    """Read remaining API pages or return an error if the list is incomplete."""
    records = []
    for _ in range(MAX_PAGES):
        page = get_page(address, key, path, len(records))
        records.extend(page["data"])
        if len(records) >= page["totalCount"]:
            return records
        if not page["data"]:
            break
    raise UniFiError("Gateway returned an incomplete list.")


class Gateway:
    """The site-scoped calls the operations make; tests substitute a fake."""

    def __init__(self, address, key, site, spec=None):
        self.address = address
        self.key = key
        self.site = site
        self.site_id = site.split("/", 1)[1]
        self.spec = spec

    def call(self, method, path, body=None):
        """unifi_api's transport: a path relative to /v1/, gateway errors as ApiError."""
        try:
            return gateway_request(self.address, self.key, path, method, body)
        except UniFiError as error:
            raise unifi_api.ApiError(str(error), error.status) from None

    def call_internal(self, method, path, body=None):
        """unifi_internal's transport: a path relative to /proxy/network/."""
        try:
            return gateway_request(self.address, self.key, path, method, body, internal=True)
        except UniFiError as error:
            raise unifi_api.ApiError(str(error), error.status) from None

    def list(self, path):
        return list_records(self.address, self.key, f"{self.site}/{path}")

    def get(self, path):
        record = gateway_request(self.address, self.key, f"{self.site}/{path}")
        if not isinstance(record, dict) or "id" not in record:
            raise UniFiError("Gateway returned an unexpected record format.")
        return record


# --- Reads -----------------------------------------------------------------


def allowed_fields(record, allowlist):
    """Copy only allowlisted fields; a value of an unexpected shape is dropped."""
    if not isinstance(record, dict):
        return {}
    kept = {}
    for name, rule in allowlist.items():
        if name not in record:
            continue
        value = record[name]
        if rule is True:
            if isinstance(value, SCALARS) or (
                isinstance(value, list) and all(isinstance(item, SCALARS) for item in value)
            ):
                kept[name] = value
        elif value is None or isinstance(value, dict):
            kept[name] = None if value is None else allowed_fields(value, rule)
    return kept


def read(gateway, operation):
    if operation == "internal-health":
        return unifi_internal.health_check(gateway.call_internal)
    path, allowlist = LIST_OPERATIONS[operation]
    return [allowed_fields(record, allowlist) for record in gateway.list(path)]


# --- Serving ---------------------------------------------------------------


def parse_request(line):
    """A plain operation name (the reader protocol), or a JSON request."""
    text = line.strip().decode("utf-8")
    if text.startswith("{"):
        request = json.loads(text)
        if not isinstance(request, dict) or request.get("operation") not in JSON_OPERATIONS:
            raise UniFiError("Unknown operation.")
        return request
    if text not in OPERATIONS:
        raise UniFiError("Unknown operation.")
    return {"operation": text}


def dispatch(gateway, approvals, request):
    operation = request["operation"]
    if operation == "read-api":
        return unifi_api.read(
            gateway.spec, gateway.call, gateway.site_id, request.get("operationId"), request.get("params")
        )
    if operation == "read-internal":
        if request.get("name") == "shapes":
            return unifi_internal.shapes(gateway.call_internal)
        return unifi_internal.read(gateway.call_internal, request.get("name"), request.get("params"))
    if operation == "preview-change":
        if request.get("operationId") in unifi_internal.ALL_WRITES:
            return unifi_internal.preview(gateway.call_internal, approvals, request)
        return unifi_changes.preview(gateway.spec, gateway.call, gateway.site_id, approvals, request)
    if operation == "preview-batch":
        return unifi_changes.preview_batch(gateway.spec, gateway.call, gateway.site_id, approvals, request,
                                           internal_call=gateway.call_internal)
    if operation == "apply-change":
        return unifi_changes.apply(gateway.spec, gateway.call, gateway.site_id, approvals, request,
                                   internal_call=gateway.call_internal)
    return read(gateway, operation)


def open_server(socket_path, mode):
    """Bind the listening socket with the given mode; bind fails if anything exists at the path."""
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(socket_path))
        os.chmod(socket_path, mode)
        server.listen(LISTEN_BACKLOG)
    except OSError:
        server.close()
        raise
    return server


def answer_forever(server, key, gateway, approvals):
    slots = threading.BoundedSemaphore(MAX_CONCURRENT_REQUESTS)
    while True:
        try:
            connection, _ = server.accept()
        except OSError:
            if server.fileno() == -1:
                return  # The server socket was closed.
            raise
        slots.acquire()
        threading.Thread(
            target=answer_one, args=(connection, key, gateway, approvals, slots), daemon=True
        ).start()


def answer_one(connection, key, gateway, approvals, slots):
    try:
        with connection:
            connection.settimeout(3)
            try:
                request = parse_request(connection.makefile("rb").readline(MAX_REQUEST_BYTES))
                reply = {"result": dispatch(gateway, approvals, request)}
            except (UniFiError, unifi_api.ApiError) as error:
                reply = {"error": str(error)}
            except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                reply = {"error": "The UniFi request could not be completed."}
            payload = json.dumps(reply).replace(key, "[redacted]")
            try:
                connection.sendall((payload + "\n").encode())
            except OSError:
                pass
    finally:
        slots.release()


def remove_own_socket(socket_path, bound_inode):
    """Remove the socket on exit unless something else has replaced it."""
    try:
        if os.lstat(socket_path).st_ino == bound_inode:
            os.unlink(socket_path)
    except OSError:
        pass


def clear_stale_socket(socket_path):
    """Remove a socket left by a broker that exited without cleaning up.

    Refuses to touch anything that is not a socket, and any socket that still
    accepts connections, since that is a live broker.
    """
    try:
        info = os.lstat(socket_path)
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(info.st_mode):
        raise UniFiError(f"{socket_path} exists and is not a socket. Inspect and remove it, then retry.")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        probe.settimeout(2)
        try:
            probe.connect(str(socket_path))
        except ConnectionRefusedError:
            pass  # Nothing is listening: the socket is stale.
        except OSError:
            raise UniFiError(f"Could not confirm that {socket_path} is stale. Check for a running broker.")
        else:
            raise UniFiError("A broker is already running on this socket.")
    os.unlink(socket_path)
