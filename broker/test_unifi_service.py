import base64
import hashlib
import io
import json
import os
from pathlib import Path
import plistlib
import shutil
import socket
import stat
import subprocess
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

import unifi_broker
import unifi_changes
import unifi_service

REPO = Path(__file__).resolve().parent.parent
PIN = "sha256//" + "A" * 43 + "="


def scratch():
    # Short path: macOS limits Unix socket paths to 104 bytes.
    return Path(tempfile.mkdtemp(prefix="ub-", dir="/private/tmp"))


def remove(path):
    for child in path.rglob("*"):
        if child.is_dir() and not child.is_symlink():
            child.chmod(0o700)
    shutil.rmtree(path, ignore_errors=True)


def git(repo, *args):
    subprocess.run(
        ["/usr/bin/git", "-C", str(repo), "-c", "user.name=test", "-c", "user.email=test@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        check=True, capture_output=True,
    )


def checkout():
    """A committed repo with this checkout's broker files and spec."""
    repo = scratch()
    (repo / "broker").mkdir()
    (repo / "spec").mkdir()
    for path in (REPO / "broker").glob("unifi_*.py"):
        shutil.copyfile(path, repo / "broker" / path.name)
    for path in (REPO / "broker").glob("test_*.py"):
        shutil.copyfile(path, repo / "broker" / path.name)
    spec = next((REPO / "spec").glob("network-*.openapi.json"))
    shutil.copyfile(spec, repo / "spec" / spec.name)
    git(repo, "init", "-q")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "broker")
    return repo


class LayoutTest(unittest.TestCase):
    def test_real_paths_fit_the_socket_limit_and_avoid_owner_writable_folders(self):
        layout = unifi_service.Layout()

        self.assertLess(len(str(layout.socket)), 104)
        self.assertLess(len(str(layout.admin_socket)), 104)
        self.assertEqual(str(layout.command), "/Library/Application Support/UniFiBroker/bin/unifi-broker")
        self.assertNotIn("/usr/local", str(layout.command))


class KeyAndBoardTest(unittest.TestCase):
    def test_reads_a_stored_key_and_reports_a_missing_or_malformed_one(self):
        directory = scratch()
        try:
            key = directory / "api-key"
            self.assertIsNone(unifi_service.read_key(key))
            key.write_text("abc123\n")
            self.assertEqual(unifi_service.read_key(key), "abc123")
            key.write_text("two words")
            with self.assertRaisesRegex(unifi_broker.UniFiError, "malformed"):
                unifi_service.read_key(key)
        finally:
            remove(directory)

    def test_the_board_hands_each_message_to_the_owner_once(self):
        board = unifi_service.AdminBoard()
        board.post("code ABCD-EFGH")

        self.assertEqual([message["text"] for message in board.take()], ["code ABCD-EFGH"])
        self.assertEqual(board.take(), [])


class BackupExclusionTest(unittest.TestCase):
    def test_excludes_a_folder_with_the_real_tmutil_without_full_disk_access(self):
        # Not under /private/tmp, which Time Machine always excludes, so the
        # before and after states mean something.
        directory = Path(tempfile.mkdtemp(prefix=".tm-check-", dir=REPO))
        try:
            if unifi_service.is_excluded(directory):
                self.skipTest(f"{REPO} is already excluded from Time Machine")

            unifi_service.exclude_from_backups(unifi_service.System(), directory)

            self.assertTrue(unifi_service.is_excluded(directory))
        finally:
            remove(directory)


class DaemonTest(unittest.TestCase):
    def setUp(self):
        self.root = scratch()
        self.layout = unifi_service.Layout(self.root)
        for path in (self.layout.secret, self.layout.run, self.layout.admin, self.layout.code):
            path.mkdir(parents=True)

    def tearDown(self):
        remove(self.root)

    def test_runs_only_as_the_service_user(self):
        with mock.patch.object(unifi_service.pwd, "getpwnam", return_value=mock.Mock(pw_uid=499)), \
                mock.patch.object(unifi_service.os, "geteuid", return_value=501):
            with self.assertRaisesRegex(unifi_broker.UniFiError, "runs only as _unifibroker"):
                unifi_service.daemon(self.layout)

    def run_daemon(self):
        output = io.StringIO()
        with mock.patch.object(unifi_service.pwd, "getpwnam", return_value=mock.Mock(pw_uid=499)), \
                mock.patch.object(unifi_service.os, "geteuid", return_value=499), \
                mock.patch.object(unifi_service.resource, "setrlimit"), redirect_stdout(output):
            self.assertEqual(unifi_service.daemon(self.layout), 0)
        return output.getvalue()

    def test_waits_cleanly_for_a_gateway_then_a_key(self):
        self.assertIn("set-gateway <address>", self.run_daemon())

        self.layout.gateway.write_text(json.dumps({"host": "192.0.2.1", "pin": PIN}))
        self.assertIn("set-key", self.run_daemon())

    def test_refuses_a_malformed_gateway(self):
        for stored in ({"host": "192.0.2.1:8443", "pin": PIN}, {"host": "-K/etc/hosts", "pin": PIN},
                       {"host": "192.0.2.1", "pin": "sha256//short="}, {"host": "192.0.2.1"}):
            self.layout.gateway.write_text(json.dumps(stored))
            with self.assertRaisesRegex(unifi_broker.UniFiError, "malformed"):
                unifi_service.read_gateway(self.layout.gateway)

    def test_agents_get_reads_and_only_the_admin_socket_gets_codes(self):
        board = unifi_service.AdminBoard()
        approvals = unifi_changes.Approvals(announce=board.post)
        with mock.patch.object(unifi_broker, "read", return_value=["ok"]), redirect_stdout(io.StringIO()):
            threading.Thread(
                target=unifi_service.serve_sockets, args=(self.layout, "key", None, approvals, board), daemon=True
            ).start()
            for _ in range(50):
                if self.layout.admin_socket.exists():
                    break
                time.sleep(0.02)
            approvals.issue({"operationId": "x"}, ["--- Approval requested: x"])

            agent_reply = query(self.layout.socket, "networks")
            owner_reply = query(self.layout.admin_socket, "pending")
            second_reply = query(self.layout.admin_socket, "pending")

        self.assertEqual(agent_reply, {"result": ["ok"]})
        [message] = owner_reply["result"]["messages"]
        self.assertRegex(message["text"], r"code .*: \w{4}-\w{4}")
        self.assertEqual(second_reply["result"]["messages"], [])
        self.assertEqual(stat.S_IMODE(os.lstat(self.layout.socket).st_mode), 0o660)
        self.assertEqual(stat.S_IMODE(os.lstat(self.layout.admin_socket).st_mode), 0o600)


def query(path, line):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(5)
        connection.connect(str(path))
        connection.sendall(f"{line}\n".encode())
        return json.load(connection.makefile("r"))


class OwnerCommandTest(unittest.TestCase):
    def setUp(self):
        self.root = scratch()
        self.layout = unifi_service.Layout(self.root)
        self.layout.secret.mkdir(parents=True)

    def tearDown(self):
        remove(self.root)

    def test_pending_and_set_key_need_sudo(self):
        with mock.patch.object(unifi_service.os, "geteuid", return_value=501):
            with self.assertRaisesRegex(unifi_broker.UniFiError, "sudo"):
                unifi_service.pending(self.layout)
            with self.assertRaisesRegex(unifi_broker.UniFiError, "sudo"):
                unifi_service.set_key(self.layout, unifi_service.System(), prompt=lambda _: "key")

    def test_set_key_writes_a_service_only_file_and_restarts(self):
        system = unifi_service.System(dry_run=True)

        with redirect_stdout(io.StringIO()):
            unifi_service.set_key(self.layout, system, prompt=lambda _: "new-api-key")

        self.assertEqual(self.layout.key.read_text(), "new-api-key")
        self.assertEqual(stat.S_IMODE(self.layout.key.stat().st_mode), 0o400)
        self.assertEqual(system.recorded, [
            ["fchown", "_unifibroker"],
            ["/bin/launchctl", "kickstart", "-k", "system/io.github.edmprojects.unifi-broker"],
        ])
        with self.assertRaisesRegex(unifi_broker.UniFiError, "without whitespace"):
            unifi_service.set_key(self.layout, system, prompt=lambda _: "two words")


class GatewayPinTest(unittest.TestCase):
    def setUp(self):
        self.root = scratch()
        self.layout = unifi_service.Layout(self.root)
        self.layout.home.mkdir(parents=True)
        self.system = unifi_service.System(dry_run=True)

    def tearDown(self):
        remove(self.root)

    def set_gateway(self, host="192.0.2.1", answer="yes"):
        with redirect_stdout(io.StringIO()):
            return unifi_service.set_gateway(self.layout, self.system, host, confirm=lambda _: answer, fetch=lambda _: PIN)

    def test_pins_the_confirmed_gateway_in_a_root_owned_file(self):
        self.assertTrue(self.set_gateway())

        self.assertEqual(unifi_service.read_gateway(self.layout.gateway), unifi_broker.GatewayAddress("192.0.2.1", PIN))
        self.assertEqual(stat.S_IMODE(self.layout.gateway.stat().st_mode), 0o644)
        self.assertIn(["chown", "root:wheel", str(self.layout.home / ".gateway.json.new")], self.system.recorded)

    def test_pins_nothing_without_a_typed_yes(self):
        self.assertFalse(self.set_gateway(answer="y"))
        self.assertFalse(self.layout.gateway.exists())

    def test_refuses_anything_but_a_bare_host(self):
        for host in ("192.0.2.1:8443", "https://gateway.example", "gateway/x", "-K", ""):
            with self.assertRaisesRegex(unifi_broker.UniFiError, "without a port or path"):
                self.set_gateway(host)
        self.assertTrue(unifi_service.valid_host("2001:db8::1"))
        self.assertTrue(unifi_service.valid_host("unifi.home.arpa"))

    def test_the_pin_is_the_hash_of_the_certificates_public_key(self):
        certificate = self_signed_certificate()
        if certificate is None:
            self.skipTest("openssl is not available")
        der, expected = certificate

        self.assertEqual(unifi_service.public_key_pin(der), expected)


def self_signed_certificate():
    """A fresh certificate, and its pin computed independently by openssl."""
    directory = scratch()
    try:
        key, cert = directory / "key.pem", directory / "cert.der"
        subprocess.run(["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                        "-subj", "/CN=test", "-days", "1", "-outform", "DER", "-out", str(cert)],
                       check=True, capture_output=True)
        public = subprocess.run(["/usr/bin/openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"],
                                check=True, capture_output=True).stdout
        return cert.read_bytes(), "sha256//" + base64.b64encode(hashlib.sha256(public).digest()).decode()
    except (FileNotFoundError, subprocess.CalledProcessError):
        return None
    finally:
        remove(directory)


class InstallTest(unittest.TestCase):
    def setUp(self):
        self.repo = checkout()
        self.root = scratch()
        self.layout = unifi_service.Layout(self.root)
        self.system = unifi_service.System(dry_run=True)

    def tearDown(self):
        remove(self.repo)
        remove(self.root)

    def install(self, answer="yes", **kwargs):
        output = io.StringIO()
        with redirect_stdout(output):
            result = unifi_service.install(self.repo, self.layout, self.system, confirm=lambda _: answer, owner="owner", **kwargs)
        return result, output.getvalue()

    def test_first_install_lays_out_root_owned_code_and_a_private_key_folder(self):
        installed, output = self.install()

        self.assertTrue(installed)
        commit = subprocess.run(["/usr/bin/git", "-C", str(self.repo), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        self.assertEqual(self.layout.version.read_text().strip(), commit)
        for name in (*unifi_service.CORE_FILES, "spec.json"):
            self.assertEqual(stat.S_IMODE((self.layout.code / name).stat().st_mode), 0o644, name)
        self.assertEqual(stat.S_IMODE(self.layout.secret.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.layout.run.stat().st_mode), 0o750)
        self.assertEqual(stat.S_IMODE(self.layout.admin.stat().st_mode), 0o700)
        self.assertIn(["chown", "_unifibroker:unifibroker", str(self.layout.run)], self.system.recorded)
        # Ownership is set on the temporary file before it is renamed into place.
        self.assertIn(["chown", "root:wheel", str(self.layout.code / ".unifi_service.py.new")], self.system.recorded)
        self.assertIn(["/usr/sbin/dseditgroup", "-o", "create", "-r", "UniFi broker clients", "unifibroker"], self.system.recorded)
        self.assertIn(["/usr/bin/dscl", ".", "-create", "/Users/_unifibroker", "UserShell", "/usr/bin/false"], self.system.recorded)
        self.assertIn(["/usr/bin/tmutil", "addexclusion", str(self.layout.secret)], self.system.recorded)
        self.assertEqual(self.system.recorded[-2], ["/bin/launchctl", "bootstrap", "system", str(self.layout.plist)])
        # VERSION last: a first install that fails before it can be rerun.
        self.assertEqual(self.system.recorded[-1], ["chown", "root:wheel", str(self.layout.code / ".VERSION.new")])
        self.assertRegex(output, r"new: unifi_service\.py \(\d+ lines, sha256 [0-9a-f]{12}\)")
        self.assertNotIn("+++", output)

    def test_the_daemon_runs_the_installed_code_as_the_service_user(self):
        self.install()

        plist = plistlib.loads(self.layout.plist.read_bytes())
        self.assertEqual(plist["UserName"], "_unifibroker")
        self.assertEqual(plist["ProgramArguments"], ["/usr/bin/python3", "-I", str(self.layout.code / "unifi_service.py"), "daemon"])
        self.assertEqual(plist["KeepAlive"], {"SuccessfulExit": False})
        command = self.layout.command.read_text()
        self.assertIn(f'-I "{self.layout.code / "unifi_service.py"}"', command)
        self.assertEqual(stat.S_IMODE(self.layout.command.stat().st_mode), 0o755)

    def test_the_installed_command_imports_its_modules(self):
        self.install()

        result = subprocess.run(["/usr/bin/python3", "-I", str(self.layout.code / "unifi_service.py"), "--help"], capture_output=True, text=True)

        self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_failed_first_install_can_be_rerun(self):
        # Seen live: tmutil addexclusion -p needs Full Disk Access and failed mid-install.
        def failing_exclusion(system, path):
            raise unifi_broker.UniFiError("Time Machine still backs up the key folder.")

        with mock.patch.object(unifi_service, "exclude_from_backups", side_effect=failing_exclusion):
            with self.assertRaisesRegex(unifi_broker.UniFiError, "Time Machine"):
                self.install()
        self.assertFalse(self.layout.version.exists())
        self.assertNotIn(["/bin/launchctl", "bootstrap", "system", str(self.layout.plist)], self.system.recorded)

        installed, _ = self.install()
        self.assertTrue(installed)
        self.assertTrue(self.layout.version.exists())

    def test_set_key_refuses_a_folder_time_machine_still_backs_up(self):
        system = unifi_service.System()
        self.layout.secret.mkdir(parents=True)
        with mock.patch.object(unifi_service.os, "geteuid", return_value=0), \
                mock.patch.object(unifi_service, "is_excluded", return_value=False):
            with self.assertRaisesRegex(unifi_broker.UniFiError, "not excluded from Time Machine"):
                unifi_service.set_key(self.layout, system, prompt=lambda _: "new-api-key")
        self.assertFalse(self.layout.key.exists())

    def test_installs_every_broker_module_but_not_tests(self):
        # Seen while building Tier 1: a fixed list in the installed copy would
        # have left a new module out of the update.
        (self.repo / "broker" / "unifi_extra.py").write_text("# A new module.\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-q", "-m", "extra")

        self.install()

        installed = {path.name for path in self.layout.code.iterdir()}
        self.assertIn("unifi_extra.py", installed)
        self.assertFalse({name for name in installed if name.startswith("test_")})

    def test_refuses_a_checkout_missing_a_core_module(self):
        (self.repo / "broker" / "unifi_api.py").unlink()
        git(self.repo, "commit", "-q", "-am", "remove")

        with self.assertRaisesRegex(unifi_broker.UniFiError, "missing unifi_api.py"):
            self.install()

    def test_installs_nothing_without_a_typed_yes(self):
        installed, output = self.install(answer="y")

        self.assertFalse(installed)
        self.assertFalse(self.layout.code.exists())
        self.assertEqual(self.system.recorded, [])

    def test_refuses_uncommitted_changes_and_symlinked_sources(self):
        (self.repo / "broker" / "unifi_api.py").write_text("# edited\n")
        with self.assertRaisesRegex(unifi_broker.UniFiError, "Commit or discard"):
            self.install()

        git(self.repo, "checkout", "--", ".")
        target = self.repo / "broker" / "unifi_api.py"
        target.unlink()
        target.symlink_to("/etc/hosts")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-q", "-m", "symlink")
        with self.assertRaisesRegex(unifi_broker.UniFiError, "not a regular file"):
            self.install()
        self.assertFalse(self.layout.code.exists())

    def test_reinstalling_from_the_repo_is_refused_and_updates_need_the_installed_copy(self):
        self.install()

        with self.assertRaisesRegex(unifi_broker.UniFiError, "already installed"):
            self.install()
        with self.assertRaisesRegex(unifi_broker.UniFiError, "installed command"):
            self.install(update=True)

    def test_update_shows_its_own_diff_of_each_changed_file(self):
        self.install()
        service = self.repo / "broker" / "unifi_service.py"
        service.write_text(service.read_text() + "\n# A reviewed change.\n")
        git(self.repo, "commit", "-q", "-am", "change")

        updated, output = self.install(update=True, running_from=self.layout.code)

        self.assertTrue(updated)
        self.assertIn("+# A reviewed change.", output)
        self.assertNotIn("unifi_api.py", output)
        self.assertIn("# A reviewed change.", (self.layout.code / "unifi_service.py").read_text())

    def test_update_writes_launch_settings_from_the_new_code_not_the_running_copy(self):
        # Seen live: an update from the old copy kept ThrottleInterval at 30
        # after the new code changed it to 10.
        self.install()
        service = self.repo / "broker" / "unifi_service.py"
        text = service.read_text()
        self.assertIn('"ThrottleInterval": 10,', text)
        service.write_text(text.replace('"ThrottleInterval": 10,', '"ThrottleInterval": 20,'))
        git(self.repo, "commit", "-q", "-am", "throttle")

        self.install(update=True, running_from=self.layout.code)

        self.assertEqual(unifi_service.launchd_plist(self.layout)["ThrottleInterval"], 10)
        self.assertEqual(plistlib.loads(self.layout.plist.read_bytes())["ThrottleInterval"], 20)

    def test_install_removes_the_plist_of_an_earlier_label(self):
        # An update from an install with an earlier label runs that install's
        # code, which writes the new label into the old plist path.
        self.layout.launch_daemons.mkdir(parents=True)
        legacy = self.layout.launch_daemons / "com.ethanmillstein.unifi-broker.plist"
        legacy.write_bytes(b"old")

        _, output = self.install()

        self.assertFalse(legacy.exists())
        self.assertTrue(self.layout.plist.exists())
        self.assertIn("set-gateway <address>, then", output)

    def test_uninstall_keeps_the_key_unless_confirmed(self):
        self.install()
        self.layout.key.write_text("key")

        with redirect_stdout(io.StringIO()):
            unifi_service.uninstall(self.layout, self.system, confirm=lambda _: "no")

        self.assertTrue(self.layout.key.exists())
        self.assertFalse(self.layout.code.exists())
        self.assertFalse(self.layout.plist.exists())
        self.assertIn(["/usr/bin/dscl", ".", "-delete", "/Users/_unifibroker"], self.system.recorded)
        self.assertIn(["/usr/sbin/dseditgroup", "-o", "delete", "unifibroker"], self.system.recorded)


class BootstrapTest(unittest.TestCase):
    def failing_then(self, failures, stderr="Bootstrap failed: 5: Input/output error\n"):
        calls = []

        def run(argv, check, capture_output, text):
            calls.append(argv)
            if len(calls) <= failures:
                raise subprocess.CalledProcessError(5, argv, output="", stderr=stderr)
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        return calls, mock.patch.object(unifi_service.subprocess, "run", side_effect=run)

    def test_a_retry_reads_as_a_wait_not_an_error(self):
        # Seen on every live update: the first bootstrap after a bootout fails.
        calls, patch = self.failing_then(1)
        output = io.StringIO()
        with patch, redirect_stdout(output):
            unifi_service.bootstrap(unifi_service.System(), unifi_service.Layout("/private/tmp/x"), wait_seconds=0)

        self.assertEqual(len(calls), 2)
        self.assertEqual(output.getvalue(), "Waiting for launchd to finish stopping the previous broker...\n")

    def test_shows_launchd_error_only_when_every_attempt_fails(self):
        calls, patch = self.failing_then(5)
        with patch, redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(unifi_broker.UniFiError, "after 5 attempts: Bootstrap failed: 5: Input/output error"):
                unifi_service.bootstrap(unifi_service.System(), unifi_service.Layout("/private/tmp/x"), wait_seconds=0)
        self.assertEqual(len(calls), 5)


class CommandLineTest(unittest.TestCase):
    def test_dry_runs_never_target_the_real_library(self):
        result = subprocess.run(
            ["/usr/bin/python3", "-I", str(REPO / "broker" / "unifi_service.py"), "install", "--dry-run"],
            capture_output=True, text=True,
        )

        self.assertEqual(result.returncode, 2)
        self.assertIn("--dry-run and --root go together", result.stderr)


if __name__ == "__main__":
    unittest.main()
