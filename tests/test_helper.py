"""Exercise the actual Bash helper with a temporary config and fake local commands."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

if not sys.platform.startswith("linux"):
    raise unittest.SkipTest("The helper uses Linux flock and systemd")


class Helper(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.cfg = self.root / "config.json"
        self.key = self.root / "keys" / "phone.yaml"
        self.key.parent.mkdir()
        self.key.write_text("test-only")
        self.clients = [{"id": f"00000000-0000-4000-8000-00000000000{n}", "email": name}
                        for n, name in enumerate(["pc", "phone"])]
        self.config = {"inbounds": [{"protocol": "vless", "port": 443, "settings": {"clients": self.clients},
                       "streamSettings": {"network": "tcp", "realitySettings": {
                           "privateKey": "sample", "shortIds": ["01"], "serverNames": ["example.invalid"]}}}]}
        self.cfg.write_text(json.dumps(self.config))
        self.cfg.chmod(0o640)
        self.helper = self.root / "vpn"
        self.lock = self.root / "lock"
        code = (Path(__file__).resolve().parents[1] / "server/vpn").read_text()
        self.helper.write_text(code.replace("/run/vpn-setup.lock", str(self.lock))
                               .replace("/etc/svoy-vpn/v2/current", str(self.root / "current")))
        self.stub("python3", r'''
if [ "$FAIL" = write ] && [ "$1" = - ]; then
    case "$2" in */.svoy-vpn-*.json) echo broken >"$2"; exit 1;; esac
fi
exec /usr/bin/python3 "$@"''')
        self.stub("xray", r'''
case "$1" in
  x25519) echo "PublicKey: fake";;
  uuid) echo 00000000-0000-4000-8000-000000000005;;
  run) [ "$FAIL" != test ] && [ -f "$4" ] && [ "$4" != "$VPN_CONFIG" ];;
  *) exit 1;;
esac''')
        self.stub("systemctl", r'''
case "$1" in
  show) echo 'LoadState=loaded'; echo "User=$XRAY_USER"; echo Group=root; echo "DynamicUser=$DYNAMIC";;
  restart)
    echo restart >> restarts
    [ "$FAIL" != rollback ] && { [ "$FAIL" != restart ] || [ "$(wc -l < restarts)" -ge 2 ]; };;
  is-active) exit 0;;
  *) exit 1;;
esac''')
        self.stub("cp", '[ "$FAIL" != backup ] && exec /bin/cp "$@"')
        self.stub("sleep", "exit 0")
        for cmd in ("curl", "apt-get", "qrencode", "ufw"):
            self.stub(cmd, "exit 1")

    def stub(self, name, content):
        path = self.root / name
        path.write_text("#!/bin/sh\n" + content + "\n")
        path.chmod(0o700)

    def invoke(self, *args, fail="", inherit=False, user="root", dynamic="no"):
        env = dict(PATH=f"{self.root}:/usr/bin:/bin", VPN_CONFIG=str(self.cfg), VPN_OUT=str(self.key.parent),
                   VPN_IP="192.0.2.1", VPN_BRIDGES=str(self.root / "no-bridge"), FAIL=fail,
                   XRAY_USER=user, DYNAMIC=dynamic)
        command = ["bash", str(self.helper), *args]
        if inherit:
            command = ["bash", "-c", 'exec 9>lock; flock -n 9 && exec "$@"', "bash", *command]
        return subprocess.run(command, cwd=self.root, env=env, text=True, capture_output=True, timeout=8)

    def test_bad_write_backup_or_restart_never_reports_success(self):
        for fault in ("write", "backup", "test", "restart", "rollback"):
            with self.subTest(fault=fault):
                restarts = self.root / "restarts"
                restarts.unlink(missing_ok=True)
                result = self.invoke("del", "phone", fail=fault)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("«phone» отозван", result.stdout)
                self.assertEqual(self.cfg.read_text(), json.dumps(self.config))
                self.assertEqual(self.cfg.stat().st_mode & 0o777, 0o640)
                self.assertTrue(self.key.exists())
                self.assertFalse(list(self.root.glob(".svoy-vpn-*")))
                if fault in ("restart", "rollback"):
                    self.assertEqual(restarts.read_text(), "restart\nrestart\n")
                    self.assertEqual("не удалось восстановить" in result.stdout, fault == "rollback")
                else:
                    self.assertFalse(restarts.exists())

    def test_add_and_delete_preserve_mode_and_protect_backups(self):
        for args in (("add", "new"), ("del", "phone")):
            result = self.invoke(*args, inherit=True)
            self.assertEqual(result.returncode, 0, (result.stderr, result.stdout))
        self.assertFalse(self.key.exists())
        self.assertEqual(self.cfg.stat().st_mode & 0o777, 0o640)
        users = json.loads(self.cfg.read_text())["inbounds"][0]["settings"]["clients"]
        self.assertEqual([u["email"] for u in users], ["pc", "new"])
        backups = list(self.key.parent.glob("config-*.json"))
        self.assertEqual(len(backups), 2)
        self.assertTrue(all(b.stat().st_mode & 0o777 == 0o600 for b in backups))

    def test_shared_id_stops_delete(self):
        self.clients[1]["id"] = self.clients[0]["id"]
        self.cfg.write_text(json.dumps(self.config))
        self.assertNotEqual(self.invoke("del", "phone").returncode, 0)
        self.assertTrue(self.key.exists())
        self.assertEqual(self.cfg.read_text(), json.dumps(self.config))

    def test_last_user_cannot_be_deleted(self):
        self.clients.pop()
        self.cfg.write_text(json.dumps(self.config))
        self.assertNotEqual(self.invoke("del", "pc").returncode, 0)
        self.assertEqual(self.cfg.read_text(), json.dumps(self.config))

    def test_busy_lock(self):
        import fcntl
        with self.lock.open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertNotEqual(self.invoke("del", "phone").returncode, 0)
            self.assertEqual(self.cfg.read_text(), json.dumps(self.config))

    @unittest.skipUnless(os.geteuid() == 0, "use unshare -Urn for permission tests")
    def test_service_permissions(self):
        for user, perm in (("root", 0o600), ("nobody", 0o640)):
            self.cfg.chmod(0o644)
            result = self.invoke("protect-config", user=user)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.cfg.stat().st_mode & 0o777, perm)
        self.cfg.chmod(0o644)
        self.assertNotEqual(self.invoke("protect-config", dynamic="yes").returncode, 0)
        self.assertEqual(self.cfg.stat().st_mode & 0o777, 0o644)
        self.cfg.chmod(0o600)
        self.assertEqual(self.invoke("protect-config", user="nobody").returncode, 0)
        self.assertEqual(self.cfg.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.invoke("protect-config", "staged", user="nobody").returncode, 0)
        self.assertEqual(self.cfg.stat().st_mode & 0o777, 0o640)
