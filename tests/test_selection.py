"""Offline checks for a single device and named subsets of its Mihomo nodes."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import profiles
import transports


HOST = "192.0.2.5"
BRIDGE = "198.51.100.10"
VLESS = """  - name: VLESS-443
    type: vless
    server: 192.0.2.5
    port: 443
    uuid: fake-vless-id
    network: tcp
    servername: example.invalid
    flow: xtls-rprx-vision
    reality-opts:
      public-key: "fake-public"
      short-id: "01"
"""
GRPC = (VLESS.replace("VLESS-443", "GRPC-8443").replace("port: 443", "port: 8443")
        .replace("network: tcp", "network: grpc")
        .replace("flow: xtls-rprx-vision", "grpc-opts:\n      grpc-service-name: fake-service"))
RELAY = VLESS.replace("VLESS-443", f"BRIDGE-{BRIDGE}-443").replace(HOST, BRIDGE)
TEMPLATE = f"""# Профиль Clash Verge — ключ «mama», сервер {HOST}
mode: rule
proxies:
{GRPC}{VLESS}{RELAY}proxy-groups:
  - name: PROXY
rules:
  - IP-CIDR,{HOST}/32,DIRECT,no-resolve
  - IP-CIDR,{BRIDGE}/32,DIRECT,no-resolve
  - DOMAIN-SUFFIX,ru,DIRECT
  - MATCH,PROXY
"""


class Selection(unittest.TestCase):
    def setUp(self):
        state = {"users": {"mama": {key: f"fake-{key}" for key in ("hy2", "tuic", "uuid", "ss", "anytls")}},
                 "ss_master": "fake-master", "fingerprint": "a" * 64}
        self.extra = transports.nodes(state, "mama", HOST)
        self.extra.append({"name": "AWG-51820", "type": "wireguard", "server": HOST,
                           "port": 51820, "private-key": "fake-private"})

    def render(self, selection=None, template=TEMPLATE):
        return profiles.render(template, self.extra, "/fake-path/", selection)

    def test_all_preserves_legacy_order(self):
        default = profiles.render(TEMPLATE, self.extra, "/fake-path/")
        for selection in (None, [], ["all"], "ALL"):
            self.assertEqual(self.render(selection), default)
        self.assertIn("proxies: [HY2-443, TUIC-8443, ANYTLS-9443, SS-8388, AWG-51820, "
                      "XHTTP-2053, VLESS-443-MLKEM, GRPC-8443, VLESS-443, BRIDGE-", default["ALL.yaml"])
        self.assertIn(f"IP-CIDR,{BRIDGE}/32", default["ALL.yaml"])
        self.assertNotIn(BRIDGE, default["HY2-443.yaml"])
        self.assertIn(f"IP-CIDR,{BRIDGE}/32", default[f"BRIDGE-{BRIDGE}-443.yaml"])

    def test_no_awg_equals_the_original_bundle_without_the_wireguard_node(self):
        expected = profiles.render(TEMPLATE, self.extra[:-1], "/fake-path/")
        for selection in (["no", "awg"], ["NO", "AWG"], ["no-awg"], "--no-awg",
                          "no awg", "noawg", ["all", "no", "awg"]):
            with self.subTest(selection=selection):
                self.assertFalse(profiles.wants_awg(selection))
                actual = self.render(selection)
                self.assertEqual(actual, expected)
                self.assertNotIn("fake-private", str(actual))
                self.assertNotIn("AWG-51820", str(actual))
        self.assertTrue(profiles.wants_awg([]))
        self.assertTrue(profiles.wants_awg(["all"]))
        self.assertTrue(profiles.wants_awg(["h2,awg"]))
        self.assertIn("AWG-51820.yaml", self.render([]))
        self.extra.pop()
        self.assertEqual(self.render(["no", "awg"]), expected)

    def test_h2_only_keeps_pin_and_never_leaks_other_credentials(self):
        output = self.render(["h2"])
        self.assertEqual(set(output), {"ALL.yaml", "HY2-443.yaml", "links.txt"})
        self.assertEqual(output["ALL.yaml"], output["HY2-443.yaml"])
        self.assertFalse(output["links.txt"].strip())
        yaml = output["ALL.yaml"]
        for expected in ("fake-hy2", "a" * 64, "proxies: [HY2-443, AUTO, DIRECT]",
                         "DOMAIN-SUFFIX,ru,DIRECT", "MATCH,PROXY\n  - MATCH,REJECT"):
            self.assertIn(expected, yaml)
        for excluded in ("fake-uuid", "fake-vless-id", "fake-ss", "fake-master", "fake-anytls", "fake-private",
                         "fake-path", "fake-service", "fake-tuic", "fake-public", BRIDGE, "type: fallback"):
            self.assertNotIn(excluded, yaml)
        for alias in ("Hy2", "HYSTERIA2", "hy2-443"):
            self.assertEqual(self.render(alias), output)

    def test_order_deduplication_and_no_other_reality_variants(self):
        output = self.render(["vLs", "h2,VLESS-443,HY2", "vless"])
        self.assertEqual(set(output), {"ALL.yaml", "HY2-443.yaml", "VLESS-443.yaml", "links.txt"})
        self.assertIn("type: fallback\n    proxies: [VLESS-443, HY2-443]", output["ALL.yaml"])
        self.assertIn("proxies: [AUTO, VLESS-443, HY2-443, DIRECT]", output["ALL.yaml"])
        self.assertIn("fake-vless-id", output["links.txt"])
        self.assertEqual(len(output["links.txt"].splitlines()), 1)
        for excluded in ("MLKEM", "GRPC", "fake-service", BRIDGE, "fake-path", "fake-private"):
            self.assertNotIn(excluded, str(output))
        self.assertNotIn("fake-vless-id", output["HY2-443.yaml"])
        self.assertNotIn("fake-hy2", output["VLESS-443.yaml"])

    def test_vls_matches_all_direct_tcp_ports_and_exact_label_only_one(self):
        template = TEMPLATE.replace(VLESS, VLESS + VLESS.replace("443", "7443"))
        output = self.render(["vls"], template)
        self.assertEqual(set(output), {"ALL.yaml", "VLESS-443.yaml", "VLESS-7443.yaml", "links.txt"})
        self.assertIn("proxies: [VLESS-443, VLESS-7443]", output["ALL.yaml"])
        self.assertEqual(len(output["links.txt"].splitlines()), 2)
        exact = self.render(["VLESS-7443"], template)
        self.assertNotIn("VLESS-443", str(exact))
        self.assertIn("VLESS-7443", exact["links.txt"])

    def test_short_and_exact_names(self):
        for alias, name in (("tuic", "TUIC-8443"), ("ss", "SS-8388"), ("anytls", "ANYTLS-9443"),
                            ("xhttp", "XHTTP-2053"), ("mlkem", "VLESS-443-MLKEM"), ("grpc", "GRPC-8443"),
                            ("awg", "AWG-51820"), ("amneziawg", "AWG-51820"),
                            (f"bridge-{BRIDGE}-443", f"BRIDGE-{BRIDGE}-443")):
            with self.subTest(alias=alias):
                files = self.render([alias])
                self.assertEqual(set(files), {"ALL.yaml", name + ".yaml", "links.txt"})
                self.assertEqual(self.render([name]), files)
                self.assertEqual("fake-private" in str(files), name == "AWG-51820")

    def test_invalid_or_unavailable_never_expands_to_all(self):
        for selection in (["h2", "all"], "all,h2", ["not-a-node"], "h2,,ss", ["h2", ""], "vless-500",
                          ["no"], ["no", "agw"], ["no", "awg", "awg"], ["h2", "no-awg"], "no-awg,awg"):
            with self.subTest(selection=selection), self.assertRaises(ValueError):
                self.render(selection)
        self.extra.pop()
        with self.assertRaisesRegex(ValueError, "AWG"):
            self.render(["h2", "awg"])
        with self.assertRaisesRegex(ValueError, "GRPC"):
            self.render(["grpc"], TEMPLATE.replace(GRPC, ""))


if __name__ == "__main__":
    unittest.main()
