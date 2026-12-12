#!/usr/bin/env python3
"""Install the CLI and its Python modules on an existing v2 VPS. No network or services."""
import fcntl
import hashlib
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile


MODULES = ("profiles.py", "transports.py", "awg.py", "upgrade.py")


class Problem(Exception):
    pass


def version(data):
    match = re.search(rb"^VPN_VERSION=(2\.\d+\.\d+)(?:\s|$)", data, re.M)
    if not match:
        raise Problem("Не удалось определить версию «Свой VPN».")
    return match[1].decode("ascii")


def read_bundle(folder):
    sources = {}
    for name in ("vpn", *MODULES, "update-server.py", "SHA256SUMS"):
        src = folder / name
        if src.is_symlink() or not src.is_file():
            raise Problem(f"В комплекте нет обычного файла {name}.")
        sources[name] = src.read_bytes()
    manifest = sources.pop("SHA256SUMS")
    expected = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n"
                       for name, data in sources.items()).encode("ascii")
    if manifest != expected:
        raise Problem("Не сходятся контрольные суммы SHA-256. Загрузи архив заново.")
    sources.pop("update-server.py")
    for name in MODULES:
        try:
            compile(sources[name], name, "exec")
        except (SyntaxError, ValueError):
            raise Problem(f"Проверь синтаксис {name} и версию Python на сервере.")
    check = subprocess.run(["/bin/bash", "-n"], input=sources["vpn"], env={"LC_ALL": "C"},
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    if check.returncode:
        raise Problem("Не удалось проверить синтаксис команды vpn.")
    return sources


def replace_files(changes):
    # Prepare bytes and rollback links on each destination's own filesystem.
    staging, pending, applied = {}, [], []
    keep_backup = False
    try:
        for dst, data, mode in changes:
            if dst.is_symlink() or (dst.exists() and not dst.is_file()):
                raise Problem(f"Не могу заменить нестандартный файл {dst}.")
            if dst.parent not in staging:
                staging[dst.parent] = Path(tempfile.mkdtemp(prefix=".svoy-update-", dir=dst.parent))
            work = staging[dst.parent]
            new = work / dst.name
            old = work / (dst.name + ".old") if dst.exists() else None
            if old is not None:
                os.link(dst, old)
            with new.open("xb") as stream:
                stream.write(data)
                stream.flush()
                os.fchmod(stream.fileno(), mode)
                os.fsync(stream.fileno())
            pending.append((new, dst, old))
        for new, dst, old in pending:
            new.replace(dst)
            applied.append((dst, old))
    except BaseException as error:
        for dst, old in reversed(applied):
            try:
                if old is None:
                    dst.unlink(missing_ok=True)
                else:
                    old.replace(dst)
            except OSError:
                keep_backup = True
        if keep_backup:
            paths = ", ".join(str(folder) for folder in staging.values())
            raise Problem(f"Откат завершился с ошибкой. Сохранены резервные копии в {paths}.") from error
        if applied:
            raise Problem("Обновление не удалось. Прежние файлы восстановлены.") from error
        raise
    finally:
        if not keep_backup:
            for folder in staging.values():
                shutil.rmtree(folder, ignore_errors=True)


def install(folder, root=Path("/")):
    sources = read_bundle(folder)
    new = version(sources["vpn"])
    lib = root / "usr/local/lib/svoy-vpn-v2"
    helper = root / "usr/local/bin/vpn"
    binary = lib / "sing-box"
    config = root / "usr/local/etc/xray/config.json"
    lock = root / "run/vpn-setup.lock"
    with os.fdopen(os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600), "a") as fd:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Problem("Другая команда меняет настройки. Подожди её завершения.")
        if lib.is_symlink() or helper.parent.is_symlink() or any(
            path.is_symlink() or not path.is_file()
            for path in (helper, config, binary, lib / "upgrade.py", lib / "profiles.py", lib / "transports.py")
        ) or not os.access(binary, os.X_OK) or not shutil.which("xray"):
            raise Problem("Не найдена действующая установка «Свой VPN» с Xray и sing-box. "
                          "Этот архив подходит только для обновления.")
        old = version(helper.read_bytes())
        if not (2, 1, 2) <= tuple(map(int, old.split("."))) <= tuple(map(int, new.split("."))):
            raise Problem(f"Нельзя обновить версию {old} до {new} этим архивом.")
        changes = [(lib / name, sources[name], 0o644) for name in MODULES]
        changes.append((helper, sources["vpn"], 0o755))
        replace_files(changes)
    return old, new


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("Запусти обновление от root на сервере.")
    os.umask(0o077)
    # Do not leave a half-installed helper if the SSH session closes.
    for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, signal.SIG_IGN)
    try:
        before, after = install(Path(__file__).resolve().parent)
    except Problem as exc:
        sys.exit(str(exc))
    except (OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"Не удалось установить обновление ({type(exc).__name__}). Проверь файлы и свободное место.")
    print(f"Готово. Версия до обновления {before}, сейчас {after}. Ключи сохранены, службы не перезапускались.")
    print("vpn help                  список команд")
    print("vpn new mama              создать новый ключ и профиль со всеми доступными вариантами")
    print("vpn profile mama h2 vls   получить профиль Hysteria 2 и VLESS для существующего ключа")
