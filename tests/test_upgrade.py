"""Offline Linux tests. All paths, credentials, binaries, services and UFW are local fakes."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import call, patch

if not sys.platform.startswith("linux"):
    raise unittest.SkipTest("upgrade.py targets a Linux VPS")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import upgrade as u


SERVER = "192.0.2.5"
ORIGINAL = "VPN_VERSION=1.2.0\n"
NEW = "VPN_VERSION=2.0.0\n"
BASE_SERVICE = "xray.service"


def fake_cert(directory):
    for name in ("key.pem", "cert.pem"):
        (directory / name).write_text("synthetic " + name)


def profile(user, ip, folder):
    uid = u.ids(json.loads(u.BASE.read_text()))[user]
    return f"""mode: rule
proxies:
  - name: VLESS-443
    type: vless
    server: {ip}
    port: 443
    uuid: {uid}
    network: tcp
    servername: example.invalid
    flow: xtls-rprx-vision
    reality-opts:
      public-key: ABC
      short-id: "01"
proxy-groups:
  - name: PROXY
rules:
  - MATCH,PROXY
"""


class Upgrade(unittest.TestCase):
    def setUp(self):
        # Mirror the entry point's file permissions without calling main() or opening /run.
        self.addCleanup(os.umask, os.umask(0o077))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.patching(patch.multiple(
            u, SOURCE=self.root / "bundle", LIB=self.root / "lib", STATE=self.root / "state",
            ACTIVE=self.root / "state/current", SYSTEM=self.root / "units", HELPER=self.root / "vpn",
            BASE=self.root / "config.json", OUTPUT=self.root / "profiles"))
        u.SYSTEM.mkdir()
        u.SOURCE.mkdir()
        for name in u.SOURCES:
            (u.SOURCE / name).write_text("synthetic " + name)
        (u.SOURCE / "vpn").write_text(NEW)
        u.HELPER.write_text(ORIGINAL)
        u.HELPER.chmod(0o750)
        self.clients = {"one": "00000000-0000-4000-8000-000000000001",
                        "two": "00000000-0000-4000-8000-000000000002"}
        self.write_base()
        self.running = {BASE_SERVICE}
        self.enabled = {BASE_SERVICE}
        self.fail = None
        self.patching(patch.object(subprocess, "run", side_effect=AssertionError("unexpected process")))
        self.patching(patch.object(u, "run", side_effect=self.run_command))
        self.patching(patch.object(u, "active", side_effect=self.running.__contains__))
        self.patching(patch.object(u, "download", side_effect=lambda dest: dest.write_text("fake binary")))
        self.patching(patch.object(u, "base_profile", side_effect=profile))
        self.patching(patch.object(u, "firewall"))
        self.patching(patch.object(u, "fw_status", return_value="Status: active\n"))
        self.patching(patch.object(u, "tell"))
        self.patching(patch.object(u.time, "sleep"))
        self.patching(patch.object(u.shutil, "which", return_value="/mock/bin/xray"))
        self.patching(patch.object(u.shutil, "disk_usage")).return_value.free = 1024**3
        self.patching(patch.object(u.transports, "_generate_cert", side_effect=fake_cert))
        self.patching(patch.object(u.transports, "_fingerprint", return_value="a" * 64))

    def patching(self, replacement):
        obj = replacement.start()
        self.addCleanup(replacement.stop)
        return obj

    def write_base(self):
        users = [{"id": uid, "email": name} for name, uid in self.clients.items()]
        stream = {"network": "tcp", "security": "reality",
                  "realitySettings": {"serverNames": ["example.invalid"], "privateKey": "test-only"}}
        u.BASE.write_text(json.dumps({"inbounds": [{"protocol": "vless", "streamSettings": stream,
                                                  "settings": {"clients": users}}]}))

    def run_command(self, program, operation, *args, **kwargs):
        if operation == self.fail:
            raise u.Problem("simulated failure: " + operation)
        result = subprocess.CompletedProcess([], 0, "", "")
        if program != "systemctl":
            self.assertIn(operation, ("check", "run"))
            self.assertTrue(Path(args[-1]).is_relative_to(self.root))
            return result
        services = [s for s in args if not s.startswith("-")]
        self.assertTrue(set(services) <= set(u.SERVICES))
        if operation == "--version":
            result.stdout = "systemd 255\n"
        elif operation == "is-enabled":
            result.returncode = int(services[0] not in self.enabled)
        elif operation == "enable":
            self.enabled.update(services)
        elif operation == "disable":
            self.enabled.difference_update(services)
            if "--now" in args:
                self.running.difference_update(services)
        elif operation in ("restart", "start"):
            self.running.update(services)
        elif operation == "stop":
            self.running.difference_update(services)
        else:
            self.assertEqual(operation, "daemon-reload")
        return result

    def snapshot(self):
        return {p.relative_to(self.root): (p.read_bytes(), p.stat().st_mode & 0o777)
                for p in self.root.rglob("*") if p.is_file() and u.SOURCE not in p.parents}

    def test_restrict_existing_config_only_after_success(self):
        def simulate(program, operation, *args, **kwargs):
            if program == "bash":
                self.assertEqual((operation, *args), (u.HELPER, "protect-config"))
                self.assertEqual(u.HELPER.read_text(), NEW)
                self.assertEqual(self.running, {BASE_SERVICE, *u.SERVICES})
                u.BASE.chmod(0o640)
                return
            return self.run_command(program, operation, *args, **kwargs)

        u.run.side_effect = simulate
        u.BASE.chmod(0o644)
        u.generate("sync", "one", SERVER)
        self.assertEqual(u.BASE.stat().st_mode & 0o777, 0o640)
        u.run.reset_mock()
        u.generate("profile", "one", SERVER)
        self.assertNotIn(call("bash", u.HELPER, "protect-config"), u.run.call_args_list)

    def test_install_credentials_and_permissions(self):
        base = u.BASE.read_bytes()
        files = u.generate("install", "one", SERVER)
        self.assertEqual(u.BASE.read_bytes(), base)
        self.assertEqual(u.HELPER.read_text(), NEW)
        self.assertEqual(self.enabled, self.running)
        self.assertEqual(self.running, {BASE_SERVICE, *u.SERVICES})
        self.assertEqual(u.metadata()["ids"], {"one": self.clients["one"]})
        self.assertIn("ALL.yaml", files)
        self.assertIn("HY2-443.yaml", files)
        self.assertIn("XHTTP-2053.yaml", files)
        self.assertNotIn("test-only", json.dumps(files))
        self.assertNotIn(self.clients["two"], json.dumps(files))
        for service, credentials in ((u.SB, ["transport.json", "cert.pem", "key.pem"]),
                                     (u.XH, ["xhttp.json"])):
            unit = (u.SYSTEM / service).read_text()
            self.assertIn("DynamicUser=yes", unit)
            self.assertIn("%d/" + credentials[0], unit)
            for name in credentials:
                self.assertIn(f"LoadCredential={name}:{u.ACTIVE / name}", unit)
        for file in u.ACTIVE.iterdir():
            self.assertEqual(file.stat().st_mode & 0o077, 0, file.name)
        for executable in (u.LIB, u.LIB / "sing-box"):
            self.assertTrue(executable.stat().st_mode & 0o001, executable.name)
        cfg = json.loads((u.ACTIVE / "transport.json").read_text())
        tls = cfg["inbounds"][0]["tls"]
        self.assertEqual(tls["certificate_path"], f"/run/credentials/{u.SB}/cert.pem")
        self.assertEqual(tls["key_path"], f"/run/credentials/{u.SB}/key.pem")
        u.firewall.assert_called_once_with(True)

    def test_profile_read_only_and_reinstall_preserves_keys(self):
        files = u.generate("install", "one", SERVER)
        before = self.snapshot()
        self.assertEqual(u.generate("profile", "one", ""), files)
        self.assertEqual(before, self.snapshot())
        u.firewall.assert_called_once_with(True)
        self.assertEqual(u.generate("install", "one", SERVER), files)
        u.download.assert_called_once()

    def test_replaced_uuid_cannot_inherit_credentials(self):
        u.generate("install", "one", SERVER)
        old = u.transports.load_state(u.ACTIVE)["users"]["one"]
        self.clients["one"] = "00000000-0000-4000-8000-000000000003"
        self.write_base()
        with self.assertRaises(u.Problem):
            u.generate("profile", "one", "")
        u.generate("install", "one", SERVER)
        new = u.transports.load_state(u.ACTIVE)["users"]["one"]
        self.assertTrue(all(new[k] != value for k, value in old.items()))

    def test_changed_reality_settings_require_refresh(self):
        u.generate("install", "one", SERVER)
        config = json.loads(u.BASE.read_text())
        config["inbounds"][0]["streamSettings"]["realitySettings"]["serverNames"] = ["changed.invalid"]
        u.BASE.write_text(json.dumps(config))
        before = self.snapshot()
        with self.assertRaisesRegex(u.Problem, "XHTTP"):
            u.generate("profile", "one", SERVER)
        self.assertEqual(self.snapshot(), before)

    def test_revoke_and_last_user_shutdown(self):
        u.generate("install", "one", SERVER)
        u.generate("install", "two", SERVER)
        before = u.transports.load_state(u.ACTIVE)
        base = u.BASE.read_bytes()
        with patch.object(u, "SOURCE", u.LIB):
            self.assertEqual(u.generate("revoke", "one", ""), {})
            self.assertEqual(u.metadata()["ids"], {"two": self.clients["two"]})
            self.assertEqual(u.transports.load_state(u.ACTIVE)["users"], {"two": before["users"]["two"]})
            self.assertNotIn(self.clients["one"], (u.ACTIVE / "xhttp.json").read_text())
            self.assertNotIn(before["users"]["one"]["hy2"], (u.ACTIVE / "transport.json").read_text())
            retained = self.snapshot()
            u.generate("revoke", "one", "")
            self.assertEqual(self.snapshot(), retained)
            u.generate("revoke", "two", "")
        self.assertFalse(u.ACTIVE.exists())
        self.assertFalse(any(u.SYSTEM.iterdir()))
        self.assertEqual(self.running, {BASE_SERVICE})
        self.assertEqual(self.enabled, {BASE_SERVICE})
        self.assertEqual(u.BASE.read_bytes(), base)
        u.firewall.assert_called_with(False)

    def test_status_reports_inactive_without_changes(self):
        u.generate("install", "one", SERVER)
        self.running.remove(u.XH)
        before = self.snapshot()
        u.tell.reset_mock()
        self.assertEqual(u.generate("status", "", ""), {})
        output = " ".join(c.args[0] for c in u.tell.call_args_list)
        self.assertIn(u.SB + " — работает", output)
        self.assertIn(u.XH + " — выключена", output)
        self.assertIn("1", output)
        self.assertNotIn(self.clients["one"], output)
        self.assertEqual(before, self.snapshot())

    def test_missing_unit_blocks_profile_even_when_still_running(self):
        u.generate("install", "one", SERVER)
        link = u.SYSTEM / "multi-user.target.wants" / u.XH
        link.parent.mkdir()
        link.symlink_to("../" + u.XH)
        (u.SYSTEM / u.XH).unlink()
        before = self.snapshot()
        u.base_profile.reset_mock()
        with self.assertRaises(u.Problem):
            u.generate("profile", "one", SERVER)
        u.base_profile.assert_not_called()
        self.assertEqual(self.snapshot(), before)
        self.enabled.discard(u.XH)
        u.generate("off", "", "")
        self.assertFalse(link.is_symlink())
        self.assertFalse(u.ACTIVE.exists())
        self.assertEqual(self.running, {BASE_SERVICE})

    def test_interrupted_off_blocks_export_and_can_be_retried(self):
        u.generate("install", "one", SERVER)
        u.firewall.side_effect = [u.Problem("simulated UFW failure"), None]
        with self.assertRaisesRegex(u.Problem, "simulated"):
            u.generate("off", "", "")
        self.assertTrue(u.ACTIVE.exists())
        self.assertEqual(self.running, {BASE_SERVICE})
        u.base_profile.reset_mock()
        with self.assertRaises(u.Problem):
            u.generate("profile", "one", SERVER)
        u.base_profile.assert_not_called()
        u.generate("off", "", "")
        self.assertFalse(u.ACTIVE.exists())
        self.assertEqual(self.enabled, {BASE_SERVICE})

    def test_retry_after_unit_files_were_already_removed(self):
        u.generate("install", "one", SERVER)
        self.fail = "daemon-reload"
        with self.assertRaisesRegex(u.Problem, "simulated"):
            u.generate("off", "", "")
        self.assertTrue(u.ACTIVE.exists())
        self.assertFalse(any(u.SYSTEM.iterdir()))
        # A real systemctl disable --now can reject an already deleted unit.
        self.fail = "disable"
        u.generate("off", "", "")
        self.assertFalse(u.ACTIVE.exists())
        self.assertEqual(self.running, {BASE_SERVICE})
        self.assertEqual(self.enabled, {BASE_SERVICE})
        before = self.snapshot()
        self.assertEqual(u.generate("off", "", ""), {})
        self.assertEqual(before, self.snapshot())

    def test_failed_first_install_restores_original_helper_and_mode(self):
        before = self.snapshot()
        for step in ("check", "run", "enable", "restart"):
            with self.subTest(step=step):
                self.fail = step
                with self.assertRaisesRegex(u.Problem, "simulated"):
                    u.generate("install", "one", SERVER)
                self.assertEqual(self.snapshot(), before)
                self.assertFalse(u.ACTIVE.exists())
                self.assertEqual(self.running, {BASE_SERVICE})
                self.assertEqual(self.enabled, {BASE_SERVICE})

    def test_failed_reinstall_restores_old_files_services_and_firewall(self):
        u.generate("install", "one", SERVER)
        self.running.remove(u.XH)
        self.enabled.remove(u.XH)
        before = self.snapshot()
        (u.SOURCE / "vpn").write_text("VPN_VERSION=next\n")
        (u.SOURCE / "profiles.py").write_text("different")
        u.fw_status.return_value += "[ 1] 443/udp ALLOW IN Anywhere # svoy-vpn-v2\n"
        u.firewall.reset_mock()
        u.firewall.side_effect = [u.Problem("partial UFW failure"), None]
        with self.assertRaisesRegex(u.Problem, "partial"):
            u.generate("install", "two", SERVER)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.running, {BASE_SERVICE, u.SB})
        self.assertEqual(self.enabled, {BASE_SERVICE, u.SB})
        self.assertEqual(u.firewall.call_args_list, [call(True), call(False, {"443/udp"})])

    def test_service_dies_after_restart(self):
        before = self.snapshot()

        def after_start(allow, keep=()):
            if allow:
                self.running.remove(u.XH)

        u.firewall.side_effect = after_start
        with self.assertRaises(u.Problem):
            u.generate("install", "one", SERVER)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(u.ACTIVE.exists())
        self.assertEqual(self.running, {BASE_SERVICE})
        self.assertEqual(self.enabled, {BASE_SERVICE})
        u.firewall.assert_called_with(False, set())

    def test_rollback_survives_stop_timeout(self):
        u.generate("install", "one", SERVER)
        before = self.snapshot()
        (u.SOURCE / "vpn").write_text("VPN_VERSION=next\n")
        timed_out = []

        def stop_times_out_once(program, operation, *args, **kwargs):
            if operation == "stop" and not timed_out:
                timed_out.append(operation)
                raise subprocess.TimeoutExpired("simulated-stop", 1)
            return self.run_command(program, operation, *args, **kwargs)

        self.fail = "restart"
        u.run.side_effect = stop_times_out_once
        with self.assertRaises(u.Problem):
            u.generate("install", "two", SERVER)
        self.assertEqual(timed_out, ["stop"])
        self.assertEqual(u.metadata()["ids"], {"one": self.clients["one"]})
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.running, {BASE_SERVICE, *u.SERVICES})

    def test_revoke_cannot_replace_foreign_unit(self):
        u.generate("install", "one", SERVER)
        u.generate("install", "two", SERVER)
        (u.SYSTEM / u.XH).write_text("foreign unit")
        before = self.snapshot()
        u.firewall.reset_mock()
        with patch.object(u, "SOURCE", u.LIB), self.assertRaises(u.Problem):
            u.generate("revoke", "one", "")
        self.assertEqual(self.snapshot(), before)
        u.firewall.assert_not_called()

    def test_failed_helper_restore_retains_private_snapshot(self):
        original_put = u.put

        def fail_restore(src, dest, mode):
            if dest == u.HELPER and src.parent != u.SOURCE:
                raise OSError("simulated restore error")
            original_put(src, dest, mode)

        self.fail = "restart"
        with patch.object(u, "put", side_effect=fail_restore), self.assertRaises(u.Problem):
            u.generate("install", "one", SERVER)
        backup, = u.STATE.glob("recovery-*")
        self.assertEqual(backup.stat().st_mode & 0o077, 0)
        manifest = json.loads((backup / "restore.json").read_text())
        self.assertEqual((backup / manifest[str(u.HELPER)]).read_text(), ORIGINAL)
        self.assertEqual(self.running, {BASE_SERVICE})
        u.firewall.assert_called_with(False, set())

    def test_bad_request_never_reaches_installation(self):
        before = self.snapshot()
        for action, user in (("profile", "one"), ("install", "unknown"), ("install", "../one")):
            with self.subTest(action=action, user=user), self.assertRaises(u.Problem):
                u.generate(action, user, SERVER)
        self.running.clear()
        with self.assertRaises(u.Problem):
            u.generate("install", "one", SERVER)
        self.assertEqual(self.snapshot(), before)
        u.download.assert_not_called()
        u.firewall.assert_not_called()

    def test_refuse_unrelated_unit(self):
        (u.SYSTEM / u.SB).write_text("foreign unit")
        before = self.snapshot()
        with self.assertRaises(u.Problem):
            u.generate("install", "one", SERVER)
        self.assertEqual(self.snapshot(), before)
        u.download.assert_not_called()
        u.firewall.assert_not_called()


class Firewall(unittest.TestCase):
    status = """Status: active
[ 1] 22/tcp                     ALLOW IN    Anywhere
[ 2] 443/tcp                    ALLOW IN    Anywhere
[ 3] 9443/tcp                   DENY IN     Anywhere
[ 4] 8388/tcp                   ALLOW IN    Anywhere   # someone-else
[ 5] 8443/udp                   ALLOW IN    Anywhere   # svoy-vpn-v2
[ 6] 8443/udp (v6)              ALLOW IN    Anywhere (v6)   # svoy-vpn-v2
[ 7] 22/tcp (v6)                ALLOW IN    Anywhere (v6)   # svoy-vpn-v2
"""

    def test_existing_rules_are_not_replaced(self):
        with patch.object(u, "fw_status", return_value=self.status), patch.object(u, "run") as command:
            u.firewall(True)
            self.assertEqual(command.call_args_list, [
                call("ufw", "allow", "443/udp", "comment", u.MARKER),
                call("ufw", "allow", "2053/tcp", "comment", u.MARKER)])

    def test_disable_removes_only_dedicated_rules_in_reverse_order(self):
        with patch.object(u, "fw_status", return_value=self.status), patch.object(u, "run") as command:
            u.firewall(False)
            self.assertEqual(command.call_args_list, [
                call("ufw", "--force", "delete", "6"), call("ufw", "--force", "delete", "5")])
            command.reset_mock()
            u.firewall(False, {"8443/udp"})
            command.assert_not_called()

    def test_inactive_ufw_is_not_enabled(self):
        with patch.object(u, "fw_status", return_value="Status: inactive\n"), patch.object(u, "run") as command:
            u.firewall(True)
            u.firewall(False)
            command.assert_not_called()


if __name__ == "__main__":
    unittest.main()
