"""Offline checks for the sing-box profiles. Optional SING_BOX=/path/to/sing-box."""
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import transports as t


@unittest.skipUnless(shutil.which("openssl"), "openssl is required for test certificates")
class ExtraTransports(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.state = t.ensure_state(self.base, ["first", "second"])

    def test_sync_keeps_existing_and_revokes_missing(self):
        before = self.state
        after = t.ensure_state(self.base, ["first", "third"])
        self.assertTrue(before["users"]["first"] == after["users"]["first"])
        self.assertTrue(before["fingerprint"] == after["fingerprint"])
        self.assertTrue(before["ss_master"] == after["ss_master"])
        self.assertEqual(set(after["users"]), {"first", "third"})
        with self.assertRaises(KeyError):
            t.nodes(after, "second", "192.0.2.1")
        renewed = t.ensure_state(self.base, ["first", "second"])
        for key, value in before["users"]["second"].items():
            self.assertTrue(renewed["users"]["second"][key] != value)
        if os.name == "posix":
            for name in ("cert.pem", "key.pem", "state.json"):
                self.assertEqual((self.base / name).stat().st_mode & 0o777, 0o600)

    def test_one_profile_never_contains_another_users_password(self):
        nodes = t.nodes(self.state, "first", "192.0.2.1")
        self.assertEqual([node["name"] for node in nodes], list(t.PORTS))
        for value in self.state["users"]["second"].values():
            self.assertTrue(value not in json.dumps(nodes))
        for node in nodes:
            self.assertEqual(node["port"], t.PORTS[node["name"]][0])
            if node["type"] != "ss":
                self.assertFalse(node.get("skip-cert-verify"))
                self.assertEqual(node["fingerprint"], self.state["fingerprint"])

    def test_incomplete_state_rejected(self):
        for names in ([], ["../bad"], ["bad\nname"]):
            with self.assertRaises(ValueError):
                t.ensure_state(self.base, names)
        damaged = copy.deepcopy(self.state)
        damaged["users"]["second"]["tuic"] = ""
        with self.assertRaises(ValueError):
            t.make_config(damaged, self.base)
        (self.base / "state.json").unlink()
        with self.assertRaises(ValueError):
            t.ensure_state(self.base, ["first"])

    def test_rotating_all_uuids_does_not_reuse_credentials(self):
        pruned = dict(self.state, users={})
        (self.base / "state.json").write_text(json.dumps(pruned), encoding="utf-8")
        with self.assertRaises(ValueError):
            t.make_config(pruned, self.base)
        renewed = t.ensure_state(self.base, ["first"])
        self.assertTrue(renewed["users"]["first"] != self.state["users"]["first"])
        self.assertTrue(renewed["fingerprint"] == self.state["fingerprint"])

    def test_distinct_users_and_restricted_egress(self):
        cfg = t.make_config(self.state, self.base)
        for item in cfg["inbounds"]:
            self.assertEqual(len({u["password"] for u in item["users"]}), 2)
            self.assertEqual(item["listen_port"], t.PORTS[item["tag"]][0])
        self.assertTrue(cfg["log"]["disabled"])
        rules = cfg["route"]["rules"]
        self.assertEqual(rules[0]["action"], "resolve")
        self.assertTrue(rules[1]["ip_is_private"])
        self.assertEqual(rules[1]["action"], "reject")
        self.assertIn("169.254.0.0/16", rules[1]["ip_cidr"])

    @unittest.skipUnless(os.environ.get("SING_BOX"), "set SING_BOX to test the binary")
    def test_sing_box_check(self):
        cfg = t.make_config(self.state, self.base, listen="127.0.0.1")
        path = self.base / "check.json"
        path.write_text(json.dumps(cfg), encoding="utf-8")
        subprocess.run([os.environ["SING_BOX"], "check", "-c", str(path)],
                       check=True, timeout=15, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    unittest.main()
