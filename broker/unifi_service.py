"""The persistent broker: a LaunchDaemon, owner-only approvals, and its install.

The broker runs as the hidden `_unifibroker` user from root-owned code in
/Library/Application Support/UniFiBroker, with its API key in a file only that
user can read, and the gateway's address and TLS key pin in a root-owned
file. Agents reach it over the client socket, which only the
`unifibroker` group (the owner) can connect to. Approval codes and voucher codes
go to a second socket that only `_unifibroker` and root can reach; the owner
reads them with `sudo "$UNIFI_BROKER" pending`. Agents cannot sudo.

Commands (all but `daemon` need sudo):
  daemon      run the broker; launchd starts this as `_unifibroker`
  pending     print approval requests and notices
  set-gateway pin the gateway's address and TLS key, then restart the daemon
  set-key     store a new API key and restart the daemon
  install     first install, run from a reviewed repo checkout
  update      install a newer repo commit; run from the installed copy
  uninstall   remove the daemon, files, user, and group
  render-launch-files  print the plist and command install writes (internal)

See docs/persistent-broker.md for the design.
"""

import argparse
import base64
from collections import deque
import difflib
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import pwd
import resource
import shutil
import re
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time
from uuid import UUID
import warnings

sys.path.insert(0, str(Path(__file__).resolve().parent))
import unifi_api  # noqa: E402
import unifi_broker  # noqa: E402
import unifi_changes  # noqa: E402
import unifi_internal  # noqa: E402

LABEL = "io.github.edmprojects.unifi-broker"
# Labels of earlier installs. An update from one of them runs that install's
# code, which loads the new label from the old plist path; the next update or
# uninstall removes the old plist.
LEGACY_LABELS = ("com.ethanmillstein.unifi-broker",)
SERVICE_USER = "_unifibroker"
SERVICE_GROUP = "unifibroker"
PYTHON = "/usr/bin/python3"
# Modules the daemon cannot start without. Every other broker/unifi_*.py
# module (tests excluded) is installed too, so adding a module needs no
# change here; an update runs the installed copy, whose list would otherwise
# leave a new module behind.
CORE_FILES = ("unifi_broker.py", "unifi_api.py", "unifi_changes.py", "unifi_internal.py", "unifi_service.py")
SPEC_NAME = "spec.json"
# System accounts live below 500; the installer takes the first free ID from here.
FIRST_SERVICE_UID = 400
MAX_DIFF_LINES = 400


class Layout:
    """Every path the service uses, under one root so dry runs can relocate it."""

    def __init__(self, root="/"):
        root = Path(root)
        self.root = root
        self.home = root / "Library/Application Support/UniFiBroker"
        self.code = self.home / "broker"
        self.version = self.code / "VERSION"
        self.command = self.home / "bin" / "unifi-broker"
        self.secret = self.home / "secret"
        self.key = self.secret / "api-key"
        self.gateway = self.home / "gateway.json"
        self.run = self.home / "run"
        self.socket = self.run / "broker.sock"
        self.admin = self.home / "admin"
        self.admin_socket = self.admin / "admin.sock"
        self.logs = root / "Library/Logs/UniFiBroker"
        self.launch_daemons = root / "Library/LaunchDaemons"
        self.plist = self.launch_daemons / f"{LABEL}.plist"


class AdminBoard:
    """Messages only the owner reads: approval requests with codes, and notices."""

    def __init__(self, limit=50):
        self.lock = threading.Lock()
        self.messages = deque(maxlen=limit)

    def post(self, text):
        with self.lock:
            self.messages.append({"at": time.strftime("%Y-%m-%d %H:%M:%S"), "text": text})

    def take(self):
        with self.lock:
            messages = list(self.messages)
            self.messages.clear()
        return messages


# --- The daemon -------------------------------------------------------------


def read_key(path):
    """The stored API key, or None if none has been set."""
    try:
        key = Path(path).read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return None
    if not key or not all(33 <= ord(character) <= 126 for character in key):
        raise unifi_broker.UniFiError("The stored API key is malformed. Set it again with set-key.")
    return key


def daemon(layout):
    """Serve agents and the owner until launchd stops the process."""
    if os.geteuid() != pwd.getpwnam(SERVICE_USER).pw_uid:
        raise unifi_broker.UniFiError(f"The daemon runs only as {SERVICE_USER}, started by launchd.")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    address = read_gateway(layout.gateway)
    if address is None:
        # Exit 0, as for a missing key: set-gateway restarts the daemon.
        print(f'No gateway set yet. Run: sudo "{layout.command}" set-gateway <address>', flush=True)
        return 0
    key = read_key(layout.key)
    if key is None:
        # Exit 0: launchd's KeepAlive restarts only failures, so this waits for set-key.
        print(f'No API key yet. Run: sudo "{layout.command}" set-key', flush=True)
        return 0

    sites = unifi_broker.list_records(address, key, "sites")
    if len(sites) != 1:
        raise unifi_broker.UniFiError(f"Expected one local site, found {len(sites)}.")
    spec = unifi_api.ApiSpec.load(layout.code / SPEC_NAME)
    gateway = unifi_broker.Gateway(address, key, f"sites/{UUID(sites[0]['id'])}", spec)
    board = AdminBoard()
    approvals = unifi_changes.Approvals(announce=board.post)
    threading.Thread(target=log_internal_health, args=(gateway,), daemon=True).start()
    serve_sockets(layout, key, gateway, approvals, board)
    return 0


def log_internal_health(gateway):
    """Log which internal (unofficial) reads still answer; a UniFi update can break them."""
    try:
        results = unifi_internal.health_check(gateway.call_internal)
    except (unifi_api.ApiError, unifi_broker.UniFiError, OSError, ValueError) as error:
        print(f"Internal API check failed: {error}", flush=True)
        return
    failing = {name: status for name, status in results.items() if status != "ok"}
    print(f"Internal API: {len(results) - len(failing)}/{len(results)} reads answer"
          + (f"; failing: {failing}" if failing else "."), flush=True)


def serve_sockets(layout, key, gateway, approvals, board):
    for path in (layout.socket, layout.admin_socket):
        unifi_broker.clear_stale_socket(path)
    # The run directory's group is `unifibroker`, which new sockets inherit.
    server = unifi_broker.open_server(layout.socket, 0o660)
    admin = unifi_broker.open_server(layout.admin_socket, 0o600)
    inodes = {path: os.lstat(path).st_ino for path in (layout.socket, layout.admin_socket)}
    try:
        threading.Thread(target=answer_admin, args=(admin, board), daemon=True).start()
        print(f"Broker running. Socket: {layout.socket}", flush=True)
        unifi_broker.answer_forever(server, key, gateway, approvals)
    finally:
        for path, inode in inodes.items():
            unifi_broker.remove_own_socket(str(path), inode)
        server.close()
        admin.close()


def answer_admin(server, board):
    """The admin socket answers one request, `pending`, with the owner's messages."""
    while True:
        try:
            connection, _ = server.accept()
        except OSError:
            if server.fileno() == -1:
                return
            raise
        with connection:
            connection.settimeout(3)
            try:
                request = connection.makefile("rb").readline(64).strip().decode("ascii")
                reply = {"result": {"messages": board.take()}} if request == "pending" else {"error": "Unknown operation."}
                connection.sendall((json.dumps(reply) + "\n").encode())
            except (OSError, ValueError):
                continue


# --- Owner commands ---------------------------------------------------------


def require_root():
    if os.geteuid() != 0:
        raise unifi_broker.UniFiError("Run this with sudo.")


def pending(layout):
    """Print the approval requests and notices waiting for the owner."""
    require_root()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(10)
        try:
            connection.connect(str(layout.admin_socket))
        except (FileNotFoundError, ConnectionRefusedError):
            raise unifi_broker.UniFiError("The broker is not running.") from None
        connection.sendall(b"pending\n")
        reply = json.load(connection.makefile("r", encoding="utf-8"))
    messages = (reply.get("result") or {}).get("messages", [])
    if not messages:
        print("No approval requests or notices.")
    for message in messages:
        print(f"[{message['at']}]{message['text']}\n")


HOSTNAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$")
PIN = re.compile(r"^sha256//[A-Za-z0-9+/]{43}=$")


def valid_host(host):
    """An IP address or a hostname: nothing that could add a port, path, or curl option."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(HOSTNAME.match(host))


def read_gateway(path):
    """The pinned gateway, or None if the owner has not set one."""
    try:
        stored = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    host, pin = stored.get("host"), stored.get("pin")
    if not (isinstance(host, str) and valid_host(host) and isinstance(pin, str) and PIN.match(pin)):
        raise unifi_broker.UniFiError("The stored gateway is malformed. Set it again with set-gateway.")
    return unifi_broker.GatewayAddress(host, pin)


def der_element(data, offset):
    """The tag, content start, and end of the DER element at offset."""
    tag, length, content = data[offset], data[offset + 1], offset + 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[content:content + count], "big")
        content += count
    return tag, content, content + length


def public_key_pin(certificate):
    """curl's --pinnedpubkey value for a DER certificate: the SHA-256 of its SubjectPublicKeyInfo.

    The key sits after the tbsCertificate's optional version and five fixed
    fields (serial, signature algorithm, issuer, validity, subject; RFC 5280).
    """
    _, tbs, _ = der_element(certificate, 0)
    _, field, _ = der_element(certificate, tbs)
    tag, _, end = der_element(certificate, field)
    if tag == 0xA0:
        field = end
    for _ in range(5):
        field = der_element(certificate, field)[2]
    tag, _, end = der_element(certificate, field)
    if tag != 0x30:
        raise unifi_broker.UniFiError("The gateway's certificate could not be read.")
    return "sha256//" + base64.b64encode(hashlib.sha256(certificate[field:end]).digest()).decode()


def fetch_pin(host):
    """The pin of the certificate the gateway presents now.

    The certificate is self-signed, so nothing verifies it here: the owner
    confirms it before it is pinned (trust on first use, on their own network).
    """
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, 443), timeout=10) as raw:
        with context.wrap_socket(raw, server_hostname=host) as connection:
            return public_key_pin(connection.getpeercert(binary_form=True))


def set_gateway(layout, system, host, confirm=input, fetch=fetch_pin):
    """Pin the gateway's address and current TLS key, then restart the daemon."""
    system.require_root()
    if not layout.home.exists():
        raise unifi_broker.UniFiError("Install the broker first.")
    if not valid_host(host):
        raise unifi_broker.UniFiError("Expected the gateway's IP address or hostname, without a port or path.")
    pin = fetch(host)
    print(f"The gateway at {host} presents this TLS public key:\n  {pin}")
    print("Pin it only if you are on your own network and this is your UniFi gateway.")
    if confirm("Pin this gateway? Type 'yes' to continue: ").strip() != "yes":
        print("Nothing changed.")
        return False
    write_root_file(system, layout.gateway, (json.dumps({"host": host, "pin": pin}) + "\n").encode())
    if loaded(system):
        system.run(["/bin/launchctl", "kickstart", "-k", f"system/{LABEL}"])
        print("Gateway pinned. The broker is restarting.")
    else:
        print("Gateway pinned.")
    return True


def set_key(layout, system, prompt=getpass.getpass):
    """Store a new API key readable only by the service user, then restart."""
    system.require_root()
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        key = prompt("Paste the new UniFi API key (hidden), then press Enter: ")
    if not key or not all(33 <= ord(character) <= 126 for character in key):
        raise unifi_broker.UniFiError("Expected a single API key without whitespace.")
    if not system.dry_run and not is_excluded(layout.secret):
        raise unifi_broker.UniFiError(f"{layout.secret} is not excluded from Time Machine. Reinstall before storing a key.")
    temporary = layout.secret / ".api-key.new"
    try:
        temporary.unlink()
    except FileNotFoundError:
        pass
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(descriptor, key.encode("ascii"))
        os.fsync(descriptor)
        system.fchown(descriptor, SERVICE_USER)
        os.fchmod(descriptor, 0o400)
    finally:
        os.close(descriptor)
    os.replace(temporary, layout.key)
    print("Key stored. Restarting the broker; this can take a few seconds.", flush=True)
    system.run(["/bin/launchctl", "kickstart", "-k", f"system/{LABEL}"])
    print("The broker is running with the new key.")


# --- Install, update, uninstall --------------------------------------------


class System:
    """Every privileged change, executed, or recorded in a dry run."""

    def __init__(self, dry_run=False):
        self.dry_run = dry_run
        self.recorded = []

    def require_root(self):
        if not self.dry_run:
            require_root()

    def run(self, argv, capture=False):
        if self.dry_run:
            self.recorded.append(argv)
            return ""
        result = subprocess.run(argv, check=True, capture_output=capture, text=True)
        return result.stdout if capture else ""

    def chown(self, path, user, group):
        if self.dry_run:
            self.recorded.append(["chown", f"{user}:{group}", str(path)])
        else:
            shutil.chown(path, user, group)

    def fchown(self, descriptor, user):
        if self.dry_run:
            self.recorded.append(["fchown", user])
        else:
            os.fchown(descriptor, pwd.getpwnam(user).pw_uid, 0)


def repo_state(repo, system):
    """The repo's commit, refusing a tree with uncommitted broker or spec changes.

    Git runs as the invoking user, not root, so hooks or settings in the repo's
    own configuration cannot run with root's privileges.
    """
    as_owner = ["/usr/bin/sudo", "-u", os.environ.get("SUDO_USER", "")] if os.geteuid() == 0 else []
    git = as_owner + ["/usr/bin/git", "-C", str(repo)]
    status = subprocess.run(git + ["status", "--porcelain", "--", "broker", "spec"], capture_output=True, text=True, check=True).stdout
    if status.strip():
        raise unifi_broker.UniFiError("Commit or discard the broker and spec changes first:\n" + status)
    return subprocess.run(git + ["rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()


def sources(repo):
    """The files to install, read directly from the repo checkout.

    Root reads these, so each must be a regular file: a symlink planted in the
    repo could otherwise copy a root-only file into the readable install.
    """
    files = code_files(repo)
    specs = sorted((repo / "spec").glob("network-*.openapi.json"))
    if len(specs) != 1:
        raise unifi_broker.UniFiError(f"Expected one spec in {repo / 'spec'}, found {len(specs)}.")
    files[SPEC_NAME] = specs[0]
    for path in files.values():
        if not stat.S_ISREG(os.lstat(path).st_mode):
            raise unifi_broker.UniFiError(f"{path} is not a regular file.")
    return files


def code_files(repo):
    """Every broker module in the repo, refusing a checkout that lacks a core one."""
    files = {path.name: path for path in sorted((repo / "broker").glob("unifi_*.py"))}
    missing = [name for name in CORE_FILES if name not in files]
    if missing:
        raise unifi_broker.UniFiError(f"{repo / 'broker'} is missing {', '.join(missing)}.")
    return files


def describe_changes(layout, files):
    """A diff computed here, from the files themselves, for the owner to review."""
    lines = []
    for name, source in files.items():
        installed = layout.code / name
        new = source.read_bytes()
        if not installed.exists():
            # A first install has nothing to diff against; the owner reviews the repo first.
            lines.append(f"new: {name} ({len(new.splitlines())} lines, sha256 {hashlib.sha256(new).hexdigest()[:12]})")
            continue
        old = installed.read_bytes()
        if old == new:
            continue
        if name == SPEC_NAME:
            lines.append(f"{name}: sha256 {hashlib.sha256(old).hexdigest()[:12]} -> {hashlib.sha256(new).hexdigest()[:12]}")
            continue
        lines += difflib.unified_diff(
            old.decode().splitlines(), new.decode().splitlines(),
            f"installed/{name}", f"repo/{name}", lineterm="",
        )
    return lines


def install(repo, layout, system, confirm=input, owner=None, update=False, running_from=None):
    """Install or update the broker from a committed repo checkout.

    A first install runs the repo's own copy of this file, so it is allowed
    only once. Every later update must run the installed, root-owned copy,
    whose code an agent cannot have changed.
    """
    system.require_root()
    running_from = Path(running_from or Path(__file__).resolve().parent)
    if update and running_from != layout.code:
        raise unifi_broker.UniFiError(f'Run updates with the installed command: sudo "{layout.command}" update --repo <checkout>')
    if not update and layout.version.exists():
        raise unifi_broker.UniFiError(f'The broker is already installed. Update it with: sudo "{layout.command}" update --repo <checkout>')
    owner = owner or os.environ.get("SUDO_USER") or (os.environ.get("USER") if system.dry_run else None)
    if not owner:
        raise unifi_broker.UniFiError("Run this with sudo from your own account.")
    commit = repo_state(repo, system)
    files = sources(repo)
    installed = layout.version.read_text().strip() if layout.version.exists() else "none"
    changes = describe_changes(layout, files)
    print(f"Installing commit {commit[:12]} (installed: {installed[:12]}).")
    if not changes:
        print("The broker files are unchanged.")
    for line in changes[:MAX_DIFF_LINES]:
        print(line)
    if len(changes) > MAX_DIFF_LINES:
        print(f"... {len(changes) - MAX_DIFF_LINES} more diff lines not shown.")
    if confirm("Install this broker? Type 'yes' to continue: ").strip() != "yes":
        print("Nothing installed.")
        return False

    ensure_accounts(system, owner)
    directories = (
        (layout.home, "root", "wheel", 0o755),
        (layout.code, "root", "wheel", 0o755),
        (layout.command.parent, "root", "wheel", 0o755),
        (layout.secret, SERVICE_USER, "wheel", 0o700),
        (layout.run, SERVICE_USER, SERVICE_GROUP, 0o750),
        (layout.admin, SERVICE_USER, "wheel", 0o700),
        (layout.logs, SERVICE_USER, "wheel", 0o755),
    )
    for path, user, group, mode in directories:
        path.mkdir(parents=True, exist_ok=True)
        system.chown(path, user, group)
        path.chmod(mode)
    exclude_from_backups(system, layout.secret)
    for name, source in files.items():
        write_root_file(system, layout.code / name, source.read_bytes())
    plist, command = launch_files_from_installed_code(layout)
    write_root_file(system, layout.command, command.encode(), mode=0o755)
    layout.plist.parent.mkdir(parents=True, exist_ok=True)
    write_root_file(system, layout.plist, plist)
    if loaded(system):
        system.run(["/bin/launchctl", "bootout", f"system/{LABEL}"])
    remove_legacy_jobs(system, layout)
    bootstrap(system, layout)
    # Written last: until it exists, a failed first install can simply be rerun.
    write_root_file(system, layout.version, (commit + "\n").encode())
    steps = []
    if not layout.gateway.exists():
        steps.append(f'sudo "{layout.command}" set-gateway <address>')
    if not layout.key.exists():
        steps.append(f'sudo "{layout.command}" set-key')
    print("Installed. Next: " + ", then ".join(steps) if steps else "Installed. The broker is restarting.")
    return True


def remove_legacy_jobs(system, layout):
    """Unload and delete the plists of earlier labels (see LEGACY_LABELS)."""
    for label in LEGACY_LABELS:
        if loaded(system, label):
            system.run(["/bin/launchctl", "bootout", f"system/{label}"])
        legacy = layout.launch_daemons / f"{label}.plist"
        if legacy.exists():
            legacy.unlink()


def exclude_from_backups(system, path):
    """Keep the key folder out of Time Machine, and confirm it.

    The exclusion is stored on the folder as an attribute, so it needs no Full
    Disk Access (`tmutil addexclusion -p`, which edits Time Machine's settings,
    does) and goes away with the folder.
    """
    system.run(["/usr/bin/tmutil", "addexclusion", str(path)])
    if not system.dry_run and not is_excluded(path):
        raise unifi_broker.UniFiError(f"Time Machine still backs up {path}.")


def is_excluded(path):
    result = subprocess.run(["/usr/bin/tmutil", "isexcluded", str(path)], capture_output=True, text=True)
    return result.returncode == 0 and result.stdout.lstrip().startswith("[Excluded]")


def bootstrap(system, layout, attempts=5, wait_seconds=1):
    """Load the daemon, retrying while launchd finishes unloading the old one.

    A bootstrap right after a bootout fails with "Bootstrap failed: 5:
    Input/output error" until launchd has torn the old job down (seen on every
    live update). launchctl's output is captured so that expected failure
    reads as a retry, and is shown only if every attempt fails.
    """
    for attempt in range(1, attempts + 1):
        try:
            system.run(["/bin/launchctl", "bootstrap", "system", str(layout.plist)], capture=True)
            return
        except subprocess.CalledProcessError as error:
            if attempt == attempts:
                detail = (error.stderr or error.stdout or "").strip()
                raise unifi_broker.UniFiError(
                    f"launchd did not load the broker after {attempts} attempts"
                    + (f": {detail}" if detail else ".")
                ) from None
            if attempt == 1:
                print("Waiting for launchd to finish stopping the previous broker...", flush=True)
            time.sleep(wait_seconds)


def launch_files_from_installed_code(layout):
    """The plist and command script, as the newly installed copy defines them.

    An update runs the previously installed copy of this file, so its own
    launchd_plist would write the old settings and a change would land one
    update late. Asking the just-installed, root-owned copy keeps settings in
    step with the code and still runs only installed code as root.
    """
    result = subprocess.run(
        [PYTHON, "-I", str(layout.code / "unifi_service.py"), "render-launch-files", "--root", str(layout.root)],
        capture_output=True, text=True, check=True,
    )
    rendered = json.loads(result.stdout)
    return rendered["plist"].encode(), rendered["command"]


def write_root_file(system, path, data, mode=0o644):
    temporary = path.with_name(f".{path.name}.new")
    temporary.write_bytes(data)
    system.chown(temporary, "root", "wheel")
    temporary.chmod(mode)
    os.replace(temporary, path)


def command_script(layout):
    return f'#!/bin/sh\nexec {PYTHON} -I "{layout.code / "unifi_service.py"}" "$@"\n'


def launchd_plist(layout):
    return {
        "Label": LABEL,
        "ProgramArguments": [PYTHON, "-I", str(layout.code / "unifi_service.py"), "daemon"],
        "UserName": SERVICE_USER,
        "GroupName": SERVICE_GROUP,
        "RunAtLoad": True,
        # Restart after a crash, not after a clean exit such as "no key yet".
        "KeepAlive": {"SuccessfulExit": False},
        # launchd's usual minimum. A run that exits sooner, such as the first
        # start with no key, delays the next start, which set-key waits for.
        "ThrottleInterval": 10,
        "Umask": 0o077,
        "StandardOutPath": str(layout.logs / "broker.log"),
        "StandardErrorPath": str(layout.logs / "broker.log"),
    }


def loaded(system, label=LABEL):
    if system.dry_run:
        return False
    return subprocess.run(["/bin/launchctl", "print", f"system/{label}"], capture_output=True).returncode == 0


def ensure_accounts(system, owner):
    """Create the client group and the hidden service user if they are missing."""
    if not account_exists("Groups", SERVICE_GROUP, system):
        system.run(["/usr/sbin/dseditgroup", "-o", "create", "-r", "UniFi broker clients", SERVICE_GROUP])
    if not is_member(owner, system):
        system.run(["/usr/sbin/dseditgroup", "-o", "edit", "-a", owner, "-t", "user", SERVICE_GROUP])
    if account_exists("Users", SERVICE_USER, system):
        return
    group_id = "GID" if system.dry_run else read_attribute("Groups", SERVICE_GROUP, "PrimaryGroupID", system)
    user_id = "UID" if system.dry_run else str(free_uid(system))
    record = f"/Users/{SERVICE_USER}"
    for attribute, value in (
        ("UniqueID", user_id), ("PrimaryGroupID", group_id), ("UserShell", "/usr/bin/false"),
        ("NFSHomeDirectory", "/var/empty"), ("RealName", "UniFi broker"), ("Password", "*"), ("IsHidden", "1"),
    ):
        system.run(["/usr/bin/dscl", ".", "-create", record, attribute, value])


def is_member(user, system):
    if system.dry_run:
        return False
    check = ["/usr/sbin/dseditgroup", "-o", "checkmember", "-m", user, SERVICE_GROUP]
    return subprocess.run(check, capture_output=True).returncode == 0


def account_exists(kind, name, system):
    if system.dry_run:
        return False
    return subprocess.run(["/usr/bin/dscl", ".", "-read", f"/{kind}/{name}"], capture_output=True).returncode == 0


def read_attribute(kind, name, attribute, system):
    output = system.run(["/usr/bin/dscl", ".", "-read", f"/{kind}/{name}", attribute], capture=True)
    return output.split(":", 1)[1].strip()


def free_uid(system):
    used = {
        int(line.split()[-1])
        for line in system.run(["/usr/bin/dscl", ".", "-list", "/Users", "UniqueID"], capture=True).splitlines()
        if line.split() and line.split()[-1].lstrip("-").isdigit()
    }
    for candidate in range(FIRST_SERVICE_UID, 500):
        if candidate not in used:
            return candidate
    raise unifi_broker.UniFiError("No free system user ID between 400 and 499.")


def uninstall(layout, system, confirm=input):
    """Stop the daemon and remove everything install created."""
    system.require_root()
    if loaded(system):
        system.run(["/bin/launchctl", "bootout", f"system/{LABEL}"])
    remove_legacy_jobs(system, layout)
    for path in (layout.plist, layout.command, layout.gateway):
        if path.exists():
            path.unlink()
    for path in (layout.code, layout.command.parent, layout.run, layout.admin, layout.logs):
        if path.exists():
            shutil.rmtree(path)
    if layout.secret.exists():
        if confirm("Delete the stored API key too? Type 'yes' to delete: ").strip() == "yes":
            shutil.rmtree(layout.secret)  # Its Time Machine exclusion goes with it.
        else:
            print(f"Kept the key in {layout.secret}.")
    if layout.home.exists() and not any(layout.home.iterdir()):
        layout.home.rmdir()
    system.run(["/usr/bin/dscl", ".", "-delete", f"/Users/{SERVICE_USER}"])
    system.run(["/usr/sbin/dseditgroup", "-o", "delete", SERVICE_GROUP])
    print("Uninstalled. Revoke the broker's key in UniFi if it is no longer needed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "command",
        choices=("daemon", "pending", "set-gateway", "set-key", "install", "update", "uninstall", "render-launch-files"),
    )
    parser.add_argument("address", nargs="?", help="the gateway's IP address or hostname, for set-gateway")
    parser.add_argument("--repo", help="repo checkout to install from; required for update")
    parser.add_argument("--root", default="/", help="install under this directory instead of / (dry runs only)")
    parser.add_argument("--dry-run", action="store_true", help="record system changes instead of making them")
    args = parser.parse_args()
    if args.command == "render-launch-files":
        # Writes nothing, so it takes --root without --dry-run.
        layout = Layout(args.root)
        print(json.dumps({"plist": plistlib.dumps(launchd_plist(layout)).decode(), "command": command_script(layout)}))
        return 0
    if args.dry_run == (Path(args.root) == Path("/")):
        parser.exit(2, "--dry-run and --root go together, so a dry run never writes to the real /Library.\n")
    if (args.command == "set-gateway") != bool(args.address):
        parser.exit(2, "Only set-gateway takes an address, and it needs one.\n")
    if args.command == "update" and not args.repo:
        parser.exit(2, "update needs --repo <checkout>.\n")
    repo = Path(args.repo) if args.repo else Path(__file__).resolve().parent.parent
    layout = Layout(args.root)
    system = System(dry_run=args.dry_run)
    try:
        if args.command == "daemon":
            return daemon(layout)
        if args.command == "pending":
            pending(layout)
        elif args.command == "set-gateway":
            set_gateway(layout, system, args.address)
        elif args.command == "set-key":
            set_key(layout, system)
        elif args.command in ("install", "update"):
            install(repo, layout, system, update=args.command == "update")
        else:
            uninstall(layout, system)
        for argv in system.recorded:
            print("dry run:", " ".join(argv))
        return 0
    except KeyboardInterrupt:
        return 1
    except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError, getpass.GetPassWarning,
            unifi_broker.UniFiError, unifi_api.ApiError) as error:
        known = isinstance(error, (unifi_broker.UniFiError, unifi_api.ApiError))
        parser.exit(1, (str(error) if known else f"Failed: {error}") + "\n")


if __name__ == "__main__":
    raise SystemExit(main())
