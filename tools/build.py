#!/usr/bin/env python3
"""Собирает install.ps1: вшивает серверные скрипты (base64 + SHA-256).
Запуск из корня репозитория: python3 tools/build.py"""
import base64, hashlib, pathlib, re, sys
import server_bundle
root = pathlib.Path(__file__).resolve().parent.parent
version = (root / "VERSION").read_text().strip()
def blob(name):
    data = (root / "server" / name).read_bytes().replace(b"\r\n", b"\n")
    return base64.b64encode(data).decode(), hashlib.sha256(data).hexdigest()
# номер версии живёт ещё в помощнике и в мосте (их показывает vpn version и установщик) — должен совпадать
for name, pat in (("vpn", r"^VPN_VERSION=(\S+)"), ("bridge.sh", r"^VERSION=(\S+)")):
    m = re.search(pat, (root / "server" / name).read_text(encoding="utf-8"), re.M)
    assert m and m.group(1) == version, f"server/{name}: версия {m.group(1) if m else '?'}, а в VERSION — {version}"
t = (root / "tools" / "install.ps1.in").read_text(encoding="utf-8").replace("@VERSION@", version)
for name in ("setup.sh", "vpn", "bridge.sh", "refresh.sh"):
    key = pathlib.Path(name).stem.upper()
    data, digest = blob(name)
    t = t.replace(f"@{key}_B64@", data).replace(f"@{key}_SHA@", digest)
    print(f"{name}: {digest[:12]}")
assert not re.search(r"@[A-Z_]+@", t), "остались незаполненные метки"
t = t.replace("\r\n", "\n").replace("\n", "\r\n")          # Windows: CRLF
(root / "install.ps1").write_bytes(b"\xef\xbb\xbf" + t.encode("utf-8"))  # UTF-8 с BOM — иначе PowerShell 5.1 ломает кириллицу
print(f"install.ps1 собран: v{version}")

v2 = (root / "tools/upgrade.ps1.in").read_text(encoding="utf-8").replace("@VERSION@", version)
assert v2.count("@SESSION@") == 1
v2 = v2.replace("@SESSION@", (root / "tools/session.ps1.in").read_text(encoding="utf-8").rstrip())
for file in ("vpn", "transports.py", "profiles.py", "awg.py", "upgrade.py"):
    v2 = v2.replace("@SHA_" + file + "@", blob(file)[1])
assert "@SHA_" not in v2
(root / "server" / "SHA256SUMS").write_bytes(server_bundle.manifest(
    {f: (root / "server" / f).read_bytes().replace(b"\r\n", b"\n") for f in server_bundle.FILES}))
(root / "upgrade.ps1").write_bytes(b"\xef\xbb\xbf" + v2.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))
