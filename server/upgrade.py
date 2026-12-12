#!/usr/bin/env python3
"""Add optional VPN transports beside an existing Xray. Called through SSH or vpn extra."""
import base64
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time

SOURCE = Path(__file__).resolve().parent
sys.path.insert(0, str(SOURCE))
import profiles
import transports

SB_VERSION = "1.14.9"
DIGEST = {
    "amd64": "24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33",
    "arm64": "4b5430e10694163a03abe0781213a4e1d9120394c21b65edcd6337d1b3a0d505",
}
LIB = Path("/usr/local/lib/svoy-vpn-v2")
STATE = Path("/etc/svoy-vpn/v2")
ACTIVE = STATE / "current"
SYSTEM = Path("/etc/systemd/system")
HELPER = Path("/usr/local/bin/vpn")
BASE = Path("/usr/local/etc/xray/config.json")
OUTPUT = Path("/root/vpn-keys")
SB = "svoy-transports.service"
XH = "svoy-xhttp.service"
SERVICES = [SB, XH]
PORTS = list(transports.PORTS.values()) + [(profiles.XPORT, "tcp")]
MARKER = "svoy-vpn-v2"
SOURCES = ("profiles.py", "transports.py", "upgrade.py")


class Problem(Exception):
    pass


def tell(line):
    # Loss of the SSH session must not interrupt rollback.
    with contextlib.suppress(OSError):
        print(line, file=sys.stderr, flush=True)


def run(*args, timeout=30, required=True):
    result = subprocess.run([str(s) for s in args], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, errors="replace", timeout=timeout)
    if required and result.returncode:
        raise Problem(f"Ошибка при выполнении {Path(args[0]).name} {args[1]} (код {result.returncode}).")
    return result


def save(file, raw, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=file.parent, delete=False) as fp:
        tmp = Path(fp.name)
        try:
            fp.write(raw if isinstance(raw, bytes) else raw.encode())
            fp.flush()
            os.fsync(fp.fileno())
            tmp.chmod(mode)
            tmp.replace(file)
        finally:
            if tmp.exists():
                tmp.unlink()


def download(dest):
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    if not arch:
        raise Problem("Нужен VPS Linux с процессором amd64 или arm64.")
    stem = f"sing-box-{SB_VERSION}-linux-{arch}"
    url = f"https://github.com/SagerNet/sing-box/releases/download/v{SB_VERSION}/{stem}.tar.gz"
    archive = dest.parent / "release.tar.gz"
    tell(f"Загружаю sing-box {SB_VERSION} с GitHub. Проверяю SHA-256.")
    run("curl", "-q", "--fail", "--silent", "--location", "--proto", "=https",
        "--proto-redir", "=https", "--max-time", "120", "--retry", "1",
        "--max-filesize", "50000000", "-o", archive, url, timeout=260)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != DIGEST[arch]:
        raise Problem("Не совпала контрольная сумма sing-box. Установка отменена.")
    with tarfile.open(archive, "r:gz") as tf:
        entry = tf.getmember(stem + "/sing-box")
        if not entry.isfile() or entry.size > 160000000:
            raise Problem("Неверный формат архива sing-box.")
        with tf.extractfile(entry) as src, dest.open("wb") as output:
            shutil.copyfileobj(src, output)
    dest.chmod(0o755)
    archive.unlink()


def unit(service, xray):
    if service == SB:
        program = LIB / "sing-box"
        creds = ("transport.json", "cert.pem", "key.pem")
        args = "-c %d/transport.json"
        caps = "CAP_NET_BIND_SERVICE"
    else:
        program = xray
        creds = ("xhttp.json",)
        args = "-config %d/xhttp.json"
        caps = ""
    credentials = "".join(f"LoadCredential={f}:{ACTIVE / f}\n" for f in creds)
    return f"""# {MARKER}
[Unit]
Description=Svoy VPN 2.0 ({service})
After=network-online.target
Wants=network-online.target

[Service]
DynamicUser=yes
{credentials}ExecStart={program} run {args}
Restart=on-failure
RestartSec=10
LimitNOFILE=65536
LimitCORE=0
CapabilityBoundingSet={caps}
AmbientCapabilities={caps}
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
ProtectSystem=strict
InaccessiblePaths=-/usr/local/etc/xray -/etc/svoy-vpn
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
UMask=0077
[Install]
WantedBy=multi-user.target
"""


def fw_status():
    if not shutil.which("ufw"):
        return ""
    return run("ufw", "status", "numbered").stdout


def firewall(allow, keep=()):
    status = fw_status()
    if not status.startswith("Status: active"):
        return
    if allow:
        for port, proto in PORTS:
            target = f"{port}/{proto}"
            # Do not change comments, permissions or precedence of existing rules.
            if re.search(r"(?m)^\[\s*\d+\]\s+" + str(port) + r"(/" + proto + r")?\s", status):
                continue
            run("ufw", "allow", target, "comment", MARKER)
    else:
        for line in reversed(status.splitlines()):
            m = re.match(r"^\[\s*(\d+)\]\s+(\d+/\w+)\s.*# " + MARKER + r"\s*$", line)
            if m and m[2] not in keep and m[2] in {f"{p}/{t}" for p, t in PORTS}:
                run("ufw", "--force", "delete", m[1])


def active(service):
    return not run("systemctl", "is-active", "--quiet", service, required=False).returncode


def check_units():
    for svc in SERVICES:
        path = SYSTEM / svc
        if path.is_symlink() or (path.exists() and not path.read_text().startswith("# " + MARKER + "\n")):
            raise Problem(f"Найден сторонний файл {svc}. Остановка.")


def validate_install(need_space=True):
    if not HELPER.is_file() or "VPN_VERSION=" not in HELPER.read_text() or not BASE.is_file():
        raise Problem("Не найдена установка «Свой VPN». Для нового сервера сначала запусти install.cmd.")
    if not active("xray.service"):
        raise Problem("Сначала восстанови основной Xray. Установка отменена.")
    if int(run("systemctl", "--version").stdout.split()[1]) < 247:
        raise Problem("Для изоляции ключей нужен systemd 247 или новее.")
    check_units()
    if not (STATE / "current").exists() and (LIB / "sing-box").exists() and not (LIB / "upgrade.py").exists():
        raise Problem("Каталог версии 2 уже занят.")
    if need_space and shutil.disk_usage("/usr/local").free < 320 * 1024**2:
        raise Problem("Для установки нужно не менее 320 МиБ свободного места.")


def ids(config):
    return {u["email"]: u["id"] for entry in config["inbounds"]
            if entry.get("protocol") == "vless" and
            entry.get("streamSettings", {}).get("network", "tcp") in ("tcp", "raw")
            for u in entry["settings"]["clients"] if u.get("email")}


def metadata():
    return json.loads((ACTIVE / "members.json").read_text()) if ACTIVE.exists() else {}


def base_profile(user, ip, folder):
    # Use the original generator without overwriting any previous customer profile.
    helper = SOURCE / "vpn"
    if not helper.is_file():
        helper = HELPER
    old = OUTPUT / (user + ".yaml")
    opt = []
    if old.is_file() and "vpn yaml " + user + " --all" in "\n".join(old.read_text().splitlines()[:2]):
        opt = ["--all"]
    tmp = Path(folder)
    proc = subprocess.run(["bash", str(helper), "yaml", user] + opt,
                          env=dict(os.environ, VPN_OUT=str(tmp), VPN_IP=ip, VPN_CONFIG=str(BASE)),
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
    if proc.returncode:
        raise Problem("Не удалось собрать исходный профиль. Проверь имя ключа в vpn list.")
    return (tmp / (user + ".yaml")).read_text()


def prepare(nextdir, config, members, path, binary, xray, listen="0.0.0.0"):
    # Reuse the same identities on a repeat install. A replaced UUID must not inherit access.
    if ACTIVE.exists():
        for name in ("state.json", "key.pem", "cert.pem"):
            shutil.copyfile(ACTIVE / name, nextdir / name)
        state = transports.load_state(nextdir)
        old_ids = metadata()["ids"]
        state["users"] = {n: v for n, v in state["users"].items()
                          if n in members and old_ids.get(n) == members[n]}
        save(nextdir / "state.json", json.dumps(state))
    state = transports.ensure_state(nextdir, members)
    save(nextdir / "members.json", json.dumps({"ids": members, "path": path}))
    save(nextdir / "xhttp.json", json.dumps(profiles.xhttp_config(config, members, path, listen)))
    save(nextdir / "transport.json", json.dumps(transports.make_config(state, nextdir, listen)))
    run(binary, "check", "-c", nextdir / "transport.json")
    run(xray, "run", "-test", "-config", nextdir / "xhttp.json")
    # systemd exposes read-only copies to each DynamicUser under %d.
    save(nextdir / "transport.json", json.dumps(transports.make_config(
        state, Path("/run/credentials") / SB, listen)))
    return state


def snapshot(files, folder):
    copies = {}
    for index, file in enumerate(files):
        dest = folder / f"save-{index}"
        if file.is_symlink():
            raise Problem(f"Отказ от замены символьной ссылки {file.name}.")
        if file.exists():
            shutil.copy2(file, dest)
        copies[file] = dest
    return copies


def put(src, dest, mode):
    # Atomic rename also when /usr and /etc are on different filesystems.
    with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            with src.open("rb") as source:
                shutil.copyfileobj(source, f)
            f.flush()
            os.fsync(f.fileno())
            tmp.chmod(mode)
            tmp.replace(dest)
        finally:
            if tmp.exists():
                tmp.unlink()


def activate(folder, nextdir, xray, binary):
    check_units()
    keep = set(re.findall(r"(?m)^\[\s*\d+\]\s+(\d+/\w+)\s.*# " + MARKER + r"\s*$", fw_status()))
    was_running = {s: active(s) for s in SERVICES}
    was_enabled = {s: run("systemctl", "is-enabled", "--quiet", s, required=False).returncode == 0
                   for s in SERVICES}
    changes = {}
    if SOURCE != LIB:
        changes = {LIB / f: (SOURCE / f, 0o644) for f in SOURCES}
        changes[HELPER] = (SOURCE / "vpn", 0o755)
    if binary != LIB / "sing-box":
        changes[LIB / "sing-box"] = (binary, 0o755)
    files = snapshot(list(changes) + [SYSTEM / s for s in SERVICES], folder)
    save(folder / "restore.json", json.dumps({str(dst): src.name if src.exists() else None
                                               for dst, src in files.items()}))
    previous = folder / "previous"
    staged = False
    try:
        for dest, (src, mode) in changes.items():
            put(src, dest, mode)
        for s in SERVICES:
            save(SYSTEM / s, unit(s, xray), 0o644)
        if ACTIVE.exists():
            ACTIVE.rename(previous)
        nextdir.rename(ACTIVE)
        staged = True
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", *SERVICES)
        run("systemctl", "restart", *SERVICES, timeout=75)
        time.sleep(2)
        for svc in SERVICES:
            if not active(svc):
                raise Problem(f"{svc} не запустилась. Проверь занятость портов и журнал systemd.")
        firewall(True)
        if not all(active(s) for s in SERVICES):
            raise Problem("Один из сервисов остановился после запуска.")
    except BaseException:
        tell("Восстанавливаю прежние файлы и состояние сервисов.")
        failures = []

        def attempt(label, command, *args):
            try:
                command(*args)
            except Exception:
                failures.append(label)

        for s in SERVICES:
            try:
                run("systemctl", "stop", s)
            except Exception:
                attempt("stop " + s, run, "systemctl", "stop", s)
            if not was_enabled[s]:
                attempt("disable " + s, run, "systemctl", "disable", s)
        file_errors = len(failures)
        if staged:
            attempt("current", ACTIVE.rename, nextdir)
        if previous.exists():
            attempt("previous", previous.rename, ACTIVE)

        def restore(dest, copy):
            if copy.exists():
                put(copy, dest, copy.stat().st_mode & 0o777)
            elif dest.exists():
                dest.unlink()

        for dest, copy in files.items():
            attempt(str(dest), restore, dest, copy)
        files_ok = len(failures) == file_errors
        if not files_ok:
            # Move the root-only snapshot out of TemporaryDirectory before cleanup.
            recovery = STATE / ("recovery-" + secrets.token_hex(8))
            folder.rename(recovery)
            tell(f"Сохранил резервную копию и restore.json в {recovery}.")
        attempt("daemon-reload", run, "systemctl", "daemon-reload")
        if files_ok:
            for s in SERVICES:
                if was_running[s]:
                    attempt("start " + s, run, "systemctl", "start", s)
        attempt("UFW", firewall, False, keep)
        if failures:
            tell("Откат завершён с ошибками. Проверь " + ", ".join(failures))
        raise


def disable():
    if not ACTIVE.exists():
        tell("Дополнительные входы не установлены.")
        return
    check_units()
    run("systemctl", "disable", "--now", *SERVICES, timeout=75)
    if any(active(s) for s in SERVICES):
        raise Problem("Не удалось остановить дополнительные входы.")
    firewall(False)
    for s in SERVICES:
        (SYSTEM / s).unlink(missing_ok=True)
    run("systemctl", "daemon-reload")
    # Only this tool's credentials. The original Xray and its keys are untouched.
    shutil.rmtree(ACTIVE)
    tell("Дополнительные входы отключены. Основной Xray и его ключи сохранены.")


def generate(action, user, server):
    if action == "off":
        disable()
        return {}
    if action == "status":
        for s in SERVICES:
            tell(f"{s} — " + ("работает" if active(s) else "выключена"))
        tell(f"Профилей с дополнительными входами — {len(metadata().get('ids', {}))}.")
        return {}
    if action not in ("install", "profile", "revoke") or not re.fullmatch("[a-zA-Z0-9_-]{1,32}", user):
        raise Problem("Команда для сервера — vpn extra install|profile|revoke ИМЯ или vpn extra status|off.")
    meta = metadata()
    previous = meta.get("ids", {})
    if action == "revoke" and user not in previous:
        return {}
    if action == "revoke" and len(previous) == 1:
        disable()
        return {}
    if action != "revoke":
        validate_install(need_space=action == "install")
    config = json.loads(BASE.read_text())
    keys = ids(config)
    if user not in keys and action != "revoke":
        raise Problem("Имя ключа не найдено. Для списка выполни vpn list на сервере.")
    members = {n: uid for n, uid in previous.items() if keys.get(n) == uid}
    if action == "profile" and user not in members:
        raise Problem("Сначала подключи дополнительные входы для этого ключа.")
    if action == "revoke":
        members.pop(user, None)
        if not members:
            disable()
            return {}
    else:
        members[user] = keys[user]
    ip = str(ipaddress.IPv4Address(server or meta.get("server", "")))
    path = meta.get("path") or "/" + secrets.token_hex(12) + "/"
    xray = shutil.which("xray")
    if not xray or not re.fullmatch(r"/[A-Za-z0-9_/.-]+", xray):
        raise Problem("Не найден исполняемый файл Xray.")
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    LIB.mkdir(parents=True, exist_ok=True)
    LIB.chmod(0o755)
    with tempfile.TemporaryDirectory(dir=STATE) as scratch:
        folder = Path(scratch)
        template = base_profile(user, ip, folder) if action != "revoke" else ""
        if action == "profile":
            installed = json.loads((ACTIVE / "xhttp.json").read_text())
            current = profiles.xhttp_config(config, members, path)
            if installed["inbounds"] != current["inbounds"]:
                raise Problem("Настройки REALITY или состав ключей изменились. Повтори пункт 1 для обновления XHTTP.")
            state = transports.load_state(ACTIVE)
            return profiles.render(template, transports.nodes(state, user, ip), path)
        tell("Готовлю отдельные входы для существующего сервера.")
        binary = LIB / "sing-box"
        if not binary.is_file() or meta.get("version") != SB_VERSION:
            binary = folder / "sing-box"
            download(binary)
        nextdir = folder / "current"
        nextdir.mkdir(mode=0o700)
        state = prepare(nextdir, config, members, path, binary, xray)
        save(nextdir / "members.json", json.dumps({"ids": members, "path": path, "server": ip,
                                                 "version": SB_VERSION}))
        files = profiles.render(template, transports.nodes(state, user, ip), path) if template else {}
        activate(folder, nextdir, xray, binary)
        tell("Сервисы дополнительных входов запущены. Доступность из внешней сети проверяется с ПК.")
        return files


def main(argv):
    if os.geteuid() != 0:
        raise Problem("Требуется root на VPS.")
    os.umask(0o077)
    os.environ["LC_ALL"] = "C.UTF-8"
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    with open("/run/vpn-setup.lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Problem("Уже идёт обновление сервера.")
        remote = argv[:1] == ["--return-files"]
        args = argv[1:] if remote else argv
        action, user, ip = (args + ["", "", ""])[:3]
        files = generate(action or "status", user, ip)
        if remote:
            payload = json.dumps(files, ensure_ascii=False).encode()
            print("SV2:" + base64.b64encode(payload).decode(), flush=True)
        elif files:
            folder = OUTPUT / ("v2-" + user)
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
            for name, text in files.items():
                save(folder / name, text)
            tell(f"Файлы с ключами сохранены в {folder}. Не публикуй их.")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Problem as why:
        tell(str(why))
        sys.exit(1)
    except Exception as exc:
        tell(f"Ошибка {type(exc).__name__}. Проверь vpn extra status. Секреты не выводятся.")
        sys.exit(1)
