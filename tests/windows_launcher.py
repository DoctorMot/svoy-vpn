"""Smoke-test the real Windows launcher in a fresh, offline extraction."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SENTINEL = "UNEXPECTED_OFFLINE_ACTION"


@unittest.skipUnless(os.name == "nt", "requires cmd.exe and Windows PowerShell")
class Launcher(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="Проверка VPN ")
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.home = self.root / "Тестовый пользователь"
        self.home.mkdir()
        self.env = dict(os.environ, LOCALAPPDATA=str(self.home), APPDATA=str(self.home),
                        USERPROFILE=str(self.home), HOME=str(self.home))
        shutil.copyfile(ROOT / "start.cmd", self.root / "start.cmd")

    def extract(self):
        # No profile, saved address or credential from an actual installation.
        (self.root / "server.txt").write_bytes(b"192.0.2.1\r\n")
        (self.root / "server").mkdir()
        for name in ("vpn", "profiles.py", "transports.py", "awg.py", "upgrade.py"):
            shutil.copyfile(ROOT / "server" / name, self.root / "server" / name)

        # Any attempt to contact SSH, open Explorer or run a network test fails
        # the test even if a catch block in the launcher swallows the exception.
        stop = f"Write-Host '{SENTINEL}'; throw '{SENTINEL}'"
        (self.root / "check.ps1").write_bytes(stop.encode("ascii"))
        source = (ROOT / "upgrade.ps1").read_text(encoding="utf-8-sig")
        start = source.index("function New-ProfileSessionInfo(")
        session = source.index("function Invoke-ProfileSession(", start)
        end = source.index("function Save-Profiles(", session)
        stubs = (f"function Invoke-ProfileSession($Address,$Port,$Payload) {{ {stop} }}\n"
                 f"function Start-Process {{ {stop} }}\n"
                 "function Get-Process {}\n")
        source = source[:start] + stubs + source[end:]
        (self.root / "upgrade.ps1").write_bytes(source.replace("\n", "\r\n").encode("utf-8-sig"))

    def launch(self, *answers, success=True, entry="start.cmd"):
        cmd = Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe"
        # An extra empty line acknowledges the final Enter prompt in start.cmd.
        stdin = ("\r\n".join((*answers, "", ""))).encode("utf-8")
        result = subprocess.run([cmd, "/d", "/c", entry], cwd=self.root, env=self.env,
                                input=stdin, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=25)
        text = result.stdout.decode("utf-8")
        self.assertNotIn(SENTINEL, text)
        self.assertEqual(result.returncode == 0, success, text)
        self.assertIn("Нажми Enter, чтобы закрыть окно.", text)
        return text

    def test_exit(self):
        self.extract()
        text = self.launch("0")
        self.assertIn("Свой VPN", text)
        self.assertIn("Обновить", text)
        self.assertIn("Введи 1 и нажми Enter", text)
        self.assertNotIn("192.0.2.1", text)
        script = (self.root / "start.cmd").read_bytes()
        self.assertIsNone(re.search(rb"(?im)^\s*@?pause\b", script))
        self.assertRegex(script, rb"(?im)^\s*@?set\s+/p\b")

    def test_retry_invalid_choice(self):
        self.extract()
        # Reaching the address after a typo proves the menu asked a second time.
        text = self.launch("99", "1", "0")
        self.assertIn("192.0.2.1", text)
        self.assertIn("Введи один номер из списка", text)

    def test_cancel_update(self):
        self.extract()
        text = self.launch("1", "0")
        self.assertIn("192.0.2.1", text)
        self.assertIn("введи 1 и нажми Enter", text)
        self.assertIn("Подключения к серверу не было", text)

    def test_blank_confirmation_is_not_consent(self):
        self.extract()
        text = self.launch("1", "", "0")
        self.assertIn("Для отмены введи 0", text)
        self.assertIn("Подключения к серверу не было", text)

    def test_cancel_file_selection(self):
        self.extract()
        text = self.launch("3", "0")
        self.assertIn("Проверка отменена.", text)

    def test_download_shortcut(self):
        self.extract()
        shutil.copyfile(ROOT / "download.cmd", self.root / "download.cmd")
        text = self.launch("0", entry="download.cmd")
        self.assertIn("Чтобы скачать", text)
        self.assertNotIn("Что хочешь сделать", text)
        self.assertIn("Подключения к серверу не было", text)

    def test_incomplete_folder(self):
        text = self.launch(success=False)
        self.assertIn("Не хватает файлов", text)
        self.assertIn("Извлечь всё", text)


if __name__ == "__main__":
    unittest.main()
