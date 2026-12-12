"""Offline lifecycle tests for device enrollment, export and revocation."""
import base64
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch
import uuid

if __package__:
    from . import test_upgrade as lab
else:
    import test_upgrade as lab

u, SERVER = lab.u, lab.SERVER


def profile(user, ip, folder, base=None):
    # Read the staged Xray file while the installed service still uses its old keys.
    with patch.object(u, "BASE", Path(base) if base else u.BASE):
        return lab.profile(user, ip, folder)


class Devices(unittest.TestCase):
    def setUp(self):
        # Reuse the full filesystem and process sandbox without rerunning Upgrade's tests.
        self.env = lab.Upgrade()
        self.addCleanup(self.env.doCleanups)
        self.env.setUp()
        u.base_profile.side_effect = profile
        self.live_base = u.BASE.read_bytes()
        self.fail_xray = False
        u.run.side_effect = self.run_command
        self.env.patching(patch.object(u.select, "select", side_effect=AssertionError("unexpected prompt")))

    def run_command(self, program, operation, *args, **kwargs):
        if program == "systemctl" and lab.BASE_SERVICE in args:
            self.assertIn(operation, ("start", "restart", "stop"))
            args = tuple(a for a in args if a != lab.BASE_SERVICE)
            if operation == "stop":
                self.env.running.discard(lab.BASE_SERVICE)
            else:
                self.live_base = u.BASE.read_bytes()
                if self.fail_xray:
                    self.fail_xray = False
                    self.env.running.discard(lab.BASE_SERVICE)
                    raise u.Problem("simulated Xray failure")
                self.env.running.add(lab.BASE_SERVICE)
        return self.env.run_command(program, operation, *args, **kwargs)

    def assert_members(self, expected):
        self.assertEqual(u.metadata()["ids"], expected)
        self.assertEqual(set(u.transports.load_state(u.ACTIVE)["users"]), set(expected))
        xhttp = json.loads((u.ACTIVE / "xhttp.json").read_text())
        clients = xhttp["inbounds"][0]["settings"]["clients"]
        self.assertEqual({c["email"]: c["id"] for c in clients}, expected)
        cfg = json.loads((u.ACTIVE / "transport.json").read_text())
        self.assertEqual(len(cfg["inbounds"]), 4)
        for entry in cfg["inbounds"]:
            self.assertCountEqual([c["name"] for c in entry["users"]], expected)

    def assert_personal(self, files, name):
        ids = u.ids(json.loads(u.BASE.read_text()))
        self.assertIn(ids[name], files["ALL.yaml"])
        self.assertIn(ids[name], files["links.txt"])
        for label in ["VLESS-443", "XHTTP-2053", *u.transports.PORTS]:
            self.assertIn(label + ".yaml", files)
        packet = json.dumps(files)
        for other, identity in ids.items():
            if other != name:
                self.assertNotIn(identity, packet)
        for owner, secrets in u.transports.load_state(u.ACTIVE)["users"].items():
            for secret in secrets.values():
                self.assertEqual(secret in packet, owner == name)

    def test_sync_all_chooses_clash_and_preserves_issued_profiles(self):
        self.env.clients["clash"] = str(uuid.uuid4())
        self.env.write_base()
        before = u.BASE.read_bytes()
        files = u.generate("sync", "", SERVER)
        self.assert_members(self.env.clients)
        self.assert_personal(files, "clash")
        self.assert_personal(u.generate("sync", "two", SERVER), "two")
        self.assertEqual(u.generate("profile", "clash", SERVER), files)
        self.assertEqual(u.BASE.read_bytes(), before)
        u.download.assert_called_once()

    def test_single_user_without_clash(self):
        del self.env.clients["one"]
        self.env.write_base()
        files = u.generate("sync", "", SERVER)
        self.assert_personal(files, "two")
        self.assertEqual(u.generate("profile", "", SERVER), files)

    def test_choose_profile_read_only_among_authorized_users(self):
        with patch.object(u, "choose", return_value="one"):
            files = u.generate("sync", "", SERVER)
        self.assert_personal(files, "one")
        u.generate("revoke", "one", "")
        before = self.env.snapshot()
        u.firewall.reset_mock()

        def select(names):
            self.assertCountEqual(names, ["two"])
            return "two"

        with patch.object(u, "choose", side_effect=select):
            self.assert_personal(u.generate("profile", "", SERVER), "two")
        with self.assertRaises(u.Problem):
            u.generate("profile", "one", SERVER)
        self.assertEqual(self.env.snapshot(), before)
        u.firewall.assert_not_called()

    def test_remote_selection_contains_only_names(self):
        u.generate("sync", "one", SERVER)
        before = self.env.snapshot()
        output = io.StringIO()
        with patch.object(u.sys, "stdin", io.StringIO("2\n")), patch.object(u.sys, "stdout", output):
            with patch.object(u.select, "select", return_value=([u.sys.stdin], [], [])):
                files = u.generate("profile", "", SERVER)
        prefix, data = output.getvalue().strip().split(":", 1)
        self.assertEqual(prefix, "SV2_KEYS")
        self.assertEqual(json.loads(base64.b64decode(data, validate=True)), ["one", "two"])
        self.assert_personal(files, "two")
        self.assertEqual(before, self.env.snapshot())

    def test_conflicting_uuid_refused_before_deployment(self):
        config = json.loads(u.BASE.read_text())
        other = json.loads(json.dumps(config["inbounds"][0]))
        other["streamSettings"]["network"] = "grpc"
        other["settings"]["clients"][0]["id"] = str(uuid.uuid4())
        config["inbounds"].append(other)
        u.BASE.write_text(json.dumps(config))
        before = self.env.snapshot()
        with self.assertRaises(u.Problem):
            u.generate("sync", "one", SERVER)
        self.assertEqual(before, self.env.snapshot())
        u.download.assert_not_called()

    def test_two_names_cannot_share_a_uuid(self):
        self.env.clients["two"] = self.env.clients["one"]
        self.env.write_base()
        before = self.env.snapshot()
        with self.assertRaises(u.Problem):
            u.generate("sync", "one", SERVER)
        self.assertEqual(before, self.env.snapshot())
        u.download.assert_not_called()

    def test_failed_last_shutdown_does_not_expose_a_revoked_profile(self):
        u.generate("install", "one", SERVER)
        self.env.fail = "disable"
        with self.assertRaises(u.Problem):
            u.generate("revoke", "one", "")
        with self.assertRaises(u.Problem):
            u.generate("profile", "", SERVER)
        self.env.fail = None
        u.generate("revoke", "one", "")
        self.assertFalse(u.ACTIVE.exists())

    def test_device_enrolled_in_tcp_grpc_and_extras(self):
        base = json.loads(u.BASE.read_text())
        grpc = json.loads(json.dumps(base["inbounds"][0]))
        grpc["streamSettings"]["network"] = "grpc"
        base["inbounds"].append(grpc)
        u.BASE.write_text(json.dumps(base))
        old = u.generate("sync", "two", SERVER)
        files = u.generate("new", "device", SERVER)
        self.assert_personal(files, "device")
        self.assertEqual(self.live_base, u.BASE.read_bytes())
        config = json.loads(self.live_base)
        ids = u.ids(config)
        self.assert_members({**self.env.clients, "device": ids["device"]})
        self.assertEqual(uuid.UUID(ids["device"]).version, 4)
        for inbound, flow in zip(config["inbounds"], ["xtls-rprx-vision", ""]):
            device, = [c for c in inbound["settings"]["clients"] if c["email"] == "device"]
            self.assertEqual(device["id"], ids["device"])
            self.assertEqual(device.get("flow", ""), flow)
        self.assertEqual(u.generate("profile", "two", SERVER), old)

    def test_automatic_name_and_duplicate_refusal(self):
        u.generate("sync", "one", SERVER)
        files = u.generate("new", "", SERVER)
        ids = u.ids(json.loads(u.BASE.read_text()))
        name, = set(ids) - set(self.env.clients)
        self.assertRegex(name, r"^[A-Za-z0-9_-]{1,32}$")
        self.assert_members(ids)
        self.assert_personal(files, name)
        before = self.env.snapshot()
        for invalid in (name, "one", "../oops", "a" * 33):
            with self.subTest(invalid=invalid), self.assertRaises(u.Problem):
                u.generate("new", invalid, SERVER)
            self.assertEqual(before, self.env.snapshot())

    def test_sync_does_not_restore_revoked_access_after_off(self):
        u.generate("sync", "one", SERVER)
        old = u.transports.load_state(u.ACTIVE)["users"]["one"]
        u.generate("revoke", "one", "")
        u.generate("sync", "", SERVER)
        self.assert_members({"two": self.env.clients["two"]})
        u.generate("off", "", "")
        u.generate("sync", "", SERVER)
        self.assert_members({"two": self.env.clients["two"]})
        self.assert_personal(u.generate("install", "one", SERVER), "one")
        self.assert_members(self.env.clients)
        new = u.transports.load_state(u.ACTIVE)["users"]["one"]
        self.assertTrue(all(new[k] != value for k, value in old.items()))

    def test_last_revoke_survives_removal_of_active_directory(self):
        u.generate("install", "one", SERVER)
        u.generate("revoke", "one", "")
        self.assertFalse(u.ACTIVE.exists())
        self.assert_personal(u.generate("sync", "", SERVER), "two")
        self.assert_members({"two": self.env.clients["two"]})

    def test_revoke_before_first_sync_records_exclusion_without_installing(self):
        base = u.BASE.read_bytes()
        u.generate("revoke", "two", "")
        self.assertFalse(u.ACTIVE.exists())
        self.assertEqual(self.env.running, {lab.BASE_SERVICE})
        u.run.assert_not_called()
        u.download.assert_not_called()
        u.firewall.assert_not_called()
        record = u.STATE / "revoked.json"
        self.assertNotIn(self.env.clients["two"], record.read_text())
        self.assertEqual(record.stat().st_mode & 0o777, 0o600)
        self.assert_personal(u.generate("sync", "", SERVER), "one")
        self.assert_members({"one": self.env.clients["one"]})
        self.assertEqual(u.BASE.read_bytes(), base)

    def test_revoke_unenrolled_device_and_after_off(self):
        u.generate("install", "one", SERVER)
        u.run.reset_mock()
        u.generate("revoke", "two", "")
        u.run.assert_not_called()
        self.assert_personal(u.generate("sync", "", SERVER), "one")
        self.assert_members({"one": self.env.clients["one"]})
        u.generate("off", "", "")
        u.generate("revoke", "one", "")
        with self.assertRaises(u.Problem):
            u.generate("sync", "", SERVER)
        self.assert_personal(u.generate("install", "two", SERVER), "two")
        self.assert_members({"two": self.env.clients["two"]})

    def test_revoke_unknown_name_is_not_success(self):
        before = self.env.snapshot()
        with self.assertRaises(u.Problem):
            u.generate("revoke", "typo", "")
        self.assertEqual(before, self.env.snapshot())
        u.run.assert_not_called()

    def test_revoke_accepts_a_base_device_remaining_only_on_grpc(self):
        u.generate("install", "one", SERVER)
        config = json.loads(u.BASE.read_text())
        tcp = config["inbounds"][0]
        grpc = json.loads(json.dumps(tcp))
        grpc["streamSettings"]["network"] = "grpc"
        config["inbounds"].append(grpc)
        tcp["settings"]["clients"].pop()
        u.BASE.write_text(json.dumps(config))
        u.generate("revoke", "two", "")
        self.env.write_base()
        self.assert_personal(u.generate("sync", "", SERVER), "one")
        self.assert_members({"one": self.env.clients["one"]})

    def test_no_automatic_reactivation_after_revoking_everyone(self):
        u.generate("sync", "one", SERVER)
        for name in self.env.clients:
            u.generate("revoke", name, "")
        before = self.env.snapshot()
        for name in ("", "one"):
            with self.assertRaises(u.Problem):
                u.generate("sync", name, SERVER)
        self.assertEqual(self.env.snapshot(), before)
        u.generate("install", "two", SERVER)
        self.assert_personal(u.generate("sync", "", SERVER), "two")
        self.assert_members({"two": self.env.clients["two"]})

    def test_failed_regrant_keeps_revocation(self):
        u.generate("sync", "one", SERVER)
        u.generate("revoke", "one", "")
        before = self.env.snapshot()
        self.env.fail = "restart"
        with self.assertRaisesRegex(u.Problem, "simulated"):
            u.generate("install", "one", SERVER)
        self.assertEqual(self.env.snapshot(), before)
        self.env.fail = None
        self.assert_personal(u.generate("sync", "", SERVER), "two")
        self.assert_members({"two": self.env.clients["two"]})

    def test_new_cannot_overwrite_an_external_config_change(self):
        u.generate("sync", "one", SERVER)
        before = self.env.snapshot()
        changed = u.BASE.read_bytes() + b"\n"

        def concurrent_edit(allow, keep=()):
            if allow:
                u.BASE.write_bytes(changed)

        u.firewall.side_effect = concurrent_edit
        with self.assertRaises(u.Problem):
            u.generate("new", "device", SERVER)
        self.assertEqual(u.BASE.read_bytes(), changed)
        relative = u.BASE.relative_to(self.env.root)
        before[relative] = (changed, before[relative][1])
        self.assertEqual(self.env.snapshot(), before)
        self.assert_members(self.env.clients)

    def test_new_rolls_back_files_and_running_services_on_failure(self):
        u.generate("sync", "one", SERVER)
        before = self.env.snapshot()
        for failure in ("Xray", "firewall"):
            with self.subTest(failure=failure):
                self.fail_xray = failure == "Xray"
                if failure == "firewall":
                    u.firewall.side_effect = [u.Problem("simulated firewall failure"), None]
                with self.assertRaisesRegex(u.Problem, "simulated"):
                    u.generate("new", "device", SERVER)
                self.assertEqual(self.env.snapshot(), before)
                self.assertEqual(self.live_base, u.BASE.read_bytes())
                self.assertEqual(self.env.running, {lab.BASE_SERVICE, *u.SERVICES})
                self.assertEqual(self.env.enabled, self.env.running)


if __name__ == "__main__":
    unittest.main()
