"""SSH update tests confined to a disposable filesystem tree."""
import importlib.util
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

if not sys.platform.startswith("linux"):
    raise unittest.SkipTest("The standalone update targets Linux")

ROOT = Path(__file__).resolve().parents[1]


def module(name, source):
    spec = importlib.util.spec_from_file_location(name, ROOT / source)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bundle = module("bundle", "tools/server_bundle.py")
up = module("update", "server/update-server.py")


class ServerUpdate(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.src = self.root / "server"
        self.lib = self.root / "usr/local/lib/svoy-vpn-v2"
        self.cfg = self.root / "usr/local/etc/xray/config.json"
        self.helper = self.root / "usr/local/bin/vpn"
        self.dist = self.root / "svoy-vpn-server-2.2.1"
        for d in [self.src, self.lib, self.cfg.parent, self.helper.parent, self.root / "run", self.dist]:
            d.mkdir(parents=True)
        self.cfg.write_bytes(b"private synthetic keys")
        xray = self.helper.parent / "xray"
        binary = self.lib / "sing-box"
        for path in (xray, binary):
            path.write_bytes(b"must never run")
            path.chmod(0o755)
        path_env = patch.dict(os.environ, PATH=str(xray.parent))
        path_env.start()
        self.addCleanup(path_env.stop)
        (self.root / "VERSION").write_bytes(b"2.2.1\r\n")
        self.helper.write_bytes(b"VPN_VERSION=2.1.2\n")
        self.helper.chmod(0o750)
        (self.src / "vpn").write_bytes(b"VPN_VERSION=2.2.1   # example\r\n")
        (self.src / "update-server.py").write_bytes((ROOT / "server/update-server.py").read_bytes())
        (self.src / "server.txt").write_bytes(b"do not include")
        for name in up.MODULES:
            if name != "awg.py":
                (self.lib / name).write_bytes(b"old = True\n")
            (self.src / name).write_bytes(b"new = True\r\n")
        self.pack()

    def pack(self):
        archive = self.root / "server.tar.gz"
        self.digest = bundle.build(archive, self.root)
        with tarfile.open(archive) as tar:
            self.assertEqual(set(tar.getnames()), {self.dist.name + "/" + name
                                                   for name in (*bundle.FILES, "SHA256SUMS")})
            for item in tar:
                self.assertTrue(item.isfile())
                data = tar.extractfile(item).read()
                self.assertNotIn(b"\r", data)
                (self.root / item.name).write_bytes(data)

    def snapshot(self):
        return {p: (p.stat().st_mode, p.read_bytes()) if p.is_file() else None
                for p in (self.root / "usr").rglob("*")}

    def test_update_repeat_and_secret_exclusion(self):
        self.assertEqual(self.digest, bundle.build(self.root / "other.tar.gz", self.root))
        self.assertEqual(up.install(self.dist, self.root), ("2.1.2", "2.2.1"))
        self.assertEqual(self.cfg.read_bytes(), b"private synthetic keys")
        self.assertEqual((self.lib / "sing-box").read_bytes(), b"must never run")
        self.assertEqual(self.helper.stat().st_mode & 0o777, 0o755)
        for name in up.MODULES:
            self.assertEqual((self.lib / name).read_bytes(), b"new = True\n")
            self.assertEqual((self.lib / name).stat().st_mode & 0o777, 0o644)
        before = self.snapshot()
        self.assertEqual(up.install(self.dist, self.root), ("2.2.1", "2.2.1"))
        self.assertEqual(self.snapshot(), before)

    def test_tamper_and_syntax_error_before_changes(self):
        before = self.snapshot()
        (self.dist / "upgrade.py").write_bytes(b"changed")
        with self.assertRaisesRegex(up.Problem, "SHA-256"):
            up.install(self.dist, self.root)
        (self.src / "awg.py").write_bytes(b"if invalid")
        with self.assertRaises(SyntaxError):
            self.pack()
        (self.src / "awg.py").write_bytes(b"pass")
        (self.src / "vpn").write_bytes(b"VPN_VERSION=2.2.1\nif !\n")
        self.pack()
        with self.assertRaisesRegex(up.Problem, "синтаксис"):
            up.install(self.dist, self.root)
        self.assertEqual(self.snapshot(), before)

    def test_conflicting_lock_is_respected(self):
        before = self.snapshot()
        with (self.root / "run/vpn-setup.lock").open("a") as file:
            up.fcntl.flock(file, up.fcntl.LOCK_EX)
            with self.assertRaisesRegex(up.Problem, "Другая команда"):
                up.install(self.dist, self.root)
        self.assertEqual(self.snapshot(), before)

    def test_unsupported_version_symlink_and_missing_binary(self):
        for version in ("1.2.0", "2.1.1", "2.3.0"):
            self.helper.write_text("VPN_VERSION=" + version)
            with self.assertRaises(up.Problem):
                up.install(self.dist, self.root)
        self.helper.write_text("VPN_VERSION=2.1.2")
        (self.lib / "awg.py").symlink_to(self.cfg)
        before = self.snapshot()
        with self.assertRaises(up.Problem):
            up.install(self.dist, self.root)
        self.assertEqual(self.snapshot(), before)
        (self.lib / "awg.py").unlink()
        (self.lib / "sing-box").unlink()
        with self.assertRaisesRegex(up.Problem, "sing-box"):
            up.install(self.dist, self.root)

    def test_failure_reverts_every_file_including_new_module(self):
        before = self.snapshot()
        replace = Path.replace

        def fail_helper(src, dst):
            if dst == self.helper:
                raise OSError("simulated write failure")
            return replace(src, dst)

        with patch.object(Path, "replace", fail_helper):
            with self.assertRaisesRegex(up.Problem, "восстановлены"):
                up.install(self.dist, self.root)
        self.assertEqual(self.snapshot(), before)
