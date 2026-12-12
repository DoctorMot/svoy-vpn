"""Exercise the SSH commands without a running server or a network connection."""
import base64
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

if not sys.platform.startswith("linux"):
    raise unittest.SkipTest("Server CLI runs on Linux")
if __package__:
    from . import test_devices as devices, test_helper
else:
    import test_devices as devices
    import test_helper

u = devices.u
awg = u.awg
SERVER = devices.SERVER


def pair():
    return {k: base64.b64encode(secrets.token_bytes(32)).decode() for k in ("public", "private")}


class ServerCLI(unittest.TestCase):
    def setUp(self):
        env = test_helper.Helper()
        self.addCleanup(env.doCleanups)
        env.setUp()
        self.env = env
        fake = env.root / "helper.py"
        fake.write_text("PROFILE_SELECTION = 1\nimport sys, json\nprint(json.dumps(sys.argv[1:]))")
        env.helper.write_text(env.helper.read_text().replace("/usr/local/lib/svoy-vpn-v2/upgrade.py", str(fake)))

    def test_forward_all_selectors_without_interpolation(self):
        host = "192.0.2.1"  # test_helper.Helper's fixed VPN_IP
        for args, expected in [
            (["new", "mama"], ["new", "mama", host]),
            (["new", "family", "no", "awg"], ["new", "family", host, "no", "awg"]),
            (["profile", "me", "no", "awg"], ["profile", "me", host, "no", "awg"]),
            (["add", "mama", "h2"], ["new", "mama", host, "h2"]),
            (["profile", "mama", "h2", "vls"], ["profile", "mama", host, "h2", "vls"]),
            (["extra", "new", "phone", "h2,awg"], ["new", "phone", host, "h2,awg"]),
            (["extra", "profile", "phone"], ["profile", "phone", host]),
            (["awg", "on"], ["awg", "on"]), (["awg"], ["awg", "status"])]:
            result = self.env.invoke(*args)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), expected)
        for args in [["new"], ["profile"], ["new", "../foo"], ["awg", "off", "name"]]:
            self.assertNotEqual(self.env.invoke(*args).returncode, 0)
        (self.env.root / "helper.py").write_text("print('old helper')")
        self.assertNotEqual(self.env.invoke("new", "mama", "h2").returncode, 0)


class Issuance(unittest.TestCase):
    def setUp(self):
        device = devices.Devices()
        self.addCleanup(device.doCleanups)
        device.setUp()
        self.env = device.env
        self.env.patching(patch.object(awg, "pair", side_effect=pair))
        self.fire = self.env.patching(patch.object(awg, "firewall"))
        self.remove = self.env.patching(patch.object(awg, "remove_firewall"))
        self.env.patching(patch.object(awg, "preflight", return_value="eth0"))
        self.env.patching(patch.object(awg, "check_peers"))
        self.sync = self.env.patching(patch.object(awg, "sync"))
        original_runner = device.run_command

        def run(cmd, action, *args, **kwargs):
            if cmd == "systemctl" and awg.SERVICE in args:
                if action == "enable":
                    self.env.running.add(awg.SERVICE)
                elif action in ("disable", "stop"):
                    self.env.running.discard(awg.SERVICE)
                return subprocess.CompletedProcess([], 0, "", "")
            return original_runner(cmd, action, *args, **kwargs)

        u.run.side_effect = run
        u.generate("sync", "one", SERVER)

    def test_filtered_files_do_not_overwrite_full_export_or_print_secrets(self):
        limited = u.generate("new", "mama", SERVER, ["h2", "vls"])
        u.run.reset_mock()
        full = u.generate("profile", "mama", SERVER)
        self.assertNotIn("TUIC-", limited["ALL.yaml"])
        self.assertIn("TUIC-", full["ALL.yaml"])
        for collection in (full, limited):
            collection["ALL.yaml"] = (f"# Профиль Clash Verge — ключ «mama», сервер {SERVER}\n"
                                      + collection["ALL.yaml"])
        u.export(full, SERVER, [])
        u.export(limited, SERVER, ["h2", "vls"])
        folder = u.OUTPUT / "v2-mama"
        self.assertEqual((folder / "ALL.yaml").read_text(), full["ALL.yaml"])
        selected, = folder.glob("selected-*.yaml")
        self.assertEqual(selected.read_text(), limited["ALL.yaml"])
        self.assertEqual(selected.stat().st_mode & 0o777, 0o600)
        output = str(u.tell.call_args_list)
        self.assertIn("scp root@" + SERVER, output)
        self.assertIn("mama.HY2-443-VLESS-443.yaml", output)
        self.assertNotIn(u.transports.load_state(u.ACTIVE)["users"]["mama"]["hy2"], output)
        self.assertFalse(any("restart" in c.args for c in u.run.call_args_list))

    def test_bad_choice_never_adds_a_device(self):
        before = self.env.snapshot()
        for invalid in (["awg"], ["vls", "grpc"], ["all", "tuic"], ["h2", "typo"], ["no", "agw"]):
            with self.assertRaises(u.Problem):
                u.generate("new", "mama", SERVER, invalid)
            self.assertEqual(before, self.env.snapshot())

    def test_two_shared_files_survive_enabling_awg_and_a_later_full_export(self):
        no_awg = ["no", "awg"]
        first = u.generate("new", "me", SERVER, no_awg)
        u.manage_awg("on")
        with patch.object(awg, "node", side_effect=AssertionError("reading a private AWG key for export")):
            second = u.generate("new", "family", SERVER, no_awg)
            self.assertEqual(first, u.generate("profile", "me", SERVER, no_awg))
        self.assertNotEqual(first["HY2-443.yaml"], second["HY2-443.yaml"])
        self.assertNotIn("AWG-51820", str(second))
        full = u.generate("profile", "family", SERVER)
        peers = awg.read(u.ACTIVE / "awg.json")
        self.assertIn("AWG-51820.yaml", full)
        for secret in ("private", "psk"):
            value = peers["users"]["family"][secret]
            self.assertIn(value, full["ALL.yaml"])
            self.assertNotIn(value, str(second))
        self.env.running.discard(awg.SERVICE)
        with patch.object(u, "awg_state", side_effect=AssertionError("unnecessary AWG dependency")):
            self.assertEqual(u.generate("profile", "family", SERVER, no_awg), second)
        for collection in (full, second):
            collection["ALL.yaml"] = (f"# Профиль Clash Verge — ключ «family», сервер {SERVER}\n"
                                      + collection["ALL.yaml"])
        u.export(second, SERVER, no_awg)
        self.assertIn("family.no-awg.yaml", str(u.tell.call_args_list))
        u.export(full, SERVER, [])
        folder = u.OUTPUT / "v2-family"
        with self.assertRaises(u.Problem):
            u.export(full, SERVER, no_awg)
        self.assertEqual((folder / "NO-AWG.yaml").read_text(), second["ALL.yaml"])
        self.assertEqual((folder / "ALL.yaml").read_text(), full["ALL.yaml"])
        self.assertEqual((folder / "NO-AWG.yaml").stat().st_mode & 0o777, 0o600)

    def test_enable_enrol_revoke_disable(self):
        u.manage_awg("on")
        self.fire.assert_called_once_with("eth0")
        path = u.ACTIVE / "awg.json"
        initial = awg.read(path)
        u.manage_awg("on")
        self.assertEqual(initial, awg.read(path))
        isolated = u.generate("new", "mama", SERVER, ["awg"])["ALL.yaml"]
        peers = awg.read(path)
        self.assertEqual(len({p["ip"] for p in peers["users"].values()}), 3)
        self.assertEqual(peers["users"]["one"], initial["users"]["one"])
        for key in (peers["server"]["private"], peers["users"]["one"]["private"], "VLESS-", "HY2-"):
            self.assertNotIn(key, isolated)
        self.assertIn(peers["users"]["mama"]["private"], isolated)
        self.assertIn("AWG-51820.yaml", u.generate("profile", "one", SERVER))
        self.env.running.discard(awg.SERVICE)
        self.assertNotIn("AWG-51820", str(u.generate("profile", "one", SERVER, ["h2"])))
        with self.assertRaises(u.Problem):
            u.generate("profile", "one", SERVER, ["awg"])
        self.env.running.add(awg.SERVICE)
        u.generate("revoke", "mama", "")
        self.assertEqual(initial, awg.read(path))
        self.sync.assert_called_with(initial)
        u.generate("sync", "one", SERVER)
        self.assertEqual(initial, awg.read(path))
        u.manage_awg("off")
        self.remove.assert_called_once()
        self.assertFalse(path.exists())
        self.assertNotIn("AWG-51820.yaml", u.generate("profile", "one", SERVER))

    def test_failing_activation_rolls_back_both_sets_of_keys(self):
        u.manage_awg("on")
        before = self.env.snapshot()
        self.sync.side_effect = [awg.Error("failure"), None]
        with self.assertRaises(awg.Error):
            u.generate("new", "mama", SERVER)
        self.assertEqual(before, self.env.snapshot())
        self.assertEqual(self.sync.call_count, 2)
        self.assertNotIn("mama", self.sync.call_args.args[0]["users"])

    def test_failed_firewall_and_off_leave_no_dangling_service(self):
        before = self.env.snapshot()
        self.fire.side_effect = awg.Error("blocked")
        with self.assertRaises(awg.Error):
            u.manage_awg("on")
        self.assertEqual(self.env.snapshot(), before)
        self.assertNotIn(awg.SERVICE, self.env.running)
        self.fire.side_effect = None
        u.manage_awg("on")
        u.disable()
        self.assertFalse(u.ACTIVE.exists())
        self.assertFalse(u.awg_installed())
        self.assertNotIn(awg.SERVICE, self.env.running)

    def test_unknown_routes_and_unsafe_names(self):
        for wan in ("lo", "../eth0", "eth0;bad", "svoyawg", ""):
            with self.assertRaises(awg.Error):
                awg.rules(wan)
        with self.assertRaises(awg.Error):
            awg.build({str(n): str(n) for n in range(254)})
        a = awg.build({"mama": "one"})
        self.assertNotEqual(awg.build({"mama": "two"}, a)["users"]["mama"]["private"],
                            a["users"]["mama"]["private"])
        a["users"]["mama"]["psk"] = "bad"
        with self.assertRaises(awg.Error):
            awg.config(a)


class Firewall(unittest.TestCase):
    def test_ubuntu_routed_policy_and_owned_ufw_rules(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        defaults = Path(scratch.name) / "ufw"
        defaults.write_text('DEFAULT_FORWARD_POLICY="DROP"\n')
        enabled = "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)"
        with patch.object(awg, "execute") as cmd:
            cmd.return_value.stdout = "-P FORWARD DROP\n-A FORWARD -j ufw-before-forward\n"
            self.assertTrue(awg.guarded_forwarding(enabled, defaults))
            self.assertFalse(awg.guarded_forwarding("Status: inactive", defaults))
            defaults.write_text('DEFAULT_FORWARD_POLICY="ACCEPT"\n')
            self.assertFalse(awg.guarded_forwarding(enabled, defaults))
            cmd.return_value.stdout = "-P FORWARD ACCEPT\n"
            self.assertFalse(awg.guarded_forwarding(enabled.replace("disabled", "deny"), defaults))
            rules = ("Status: active\n[ 1] 22/tcp   ALLOW IN Anywhere\n"
                     "[ 2] 51820/udp  ALLOW IN   Anywhere   # existing\n"
                     "[ 3] Anywhere on eth0    ALLOW FWD 10.77.62.0/24 on svoyawg # svoy-awg-v2\n"
                     "[ 4] 51820/udp (v6) ALLOW IN Anywhere (v6) # svoy-awg-v2\n")
            cmd.return_value.stdout = rules
            self.assertEqual(awg.current_rules("eth0"), (True, True))
            with self.assertRaises(awg.Error):
                awg.current_rules("eth1")
            cmd.reset_mock()
            awg.remove_firewall()
            self.assertEqual([c.args[-1] for c in cmd.call_args_list if "delete" in c.args], ["4", "3"])
            cmd.return_value.stdout = rules.replace("ALLOW IN", "DENY IN")
            with self.assertRaises(awg.Error):
                awg.current_rules("eth0")


if __name__ == "__main__":
    unittest.main()
