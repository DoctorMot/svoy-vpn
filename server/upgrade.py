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
import select
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid

SOURCE = Path(__file__).resolve().parent
sys.path.insert(0, str(SOURCE))
import awg
import profiles
import transports

PROFILE_SELECTION = 1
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
SOURCES = ("profiles.py", "transports.py", "awg.py", "upgrade.py")
NAME = re.compile(r"[a-zA-Z0-9_-]{1,32}")
MAIN = "xray.service"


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
    # All exports use the same UUID across the project's inbounds.
    keys = {}
    for entry in config["inbounds"]:
        stream = entry.get("streamSettings", {})
        if entry.get("protocol") != "vless" or stream.get("security") != "reality":
            continue
        if stream.get("network", "tcp") not in ("tcp", "raw"):
            continue
        for client in entry["settings"]["clients"]:
            name = client.get("email")
            if not name:
                continue
            if not NAME.fullmatch(name) or keys.setdefault(name, client["id"]) != client["id"]:
                raise Problem("Проверь имена ключей и совпадение UUID на входах REALITY.")
    for entry in config["inbounds"]:
        if entry.get("protocol") != "vless":
            continue
        for client in entry["settings"]["clients"]:
            name = client.get("email")
            if name in keys and keys[name] != client["id"]:
                raise Problem("На разных входах одному имени соответствуют разные UUID.")
    if len({identity.casefold() for identity in keys.values()}) != len(keys):
        raise Problem("Один UUID используется для нескольких устройств. Сначала раздели их ключи.")
    return keys


def choose(names):
    """Exchange names and one numeric choice only. Called with the server lock held."""
    options = sorted(names, key=lambda n: (n != "clash", n.casefold(), n))
    if not options:
        raise Problem("Нет подключённых ключей. Сначала выполни пункт 1 или добавь устройство.")
    if len(options) == 1:
        return options[0]
    if sys.stdin.isatty():
        for i, name in enumerate(options, 1):
            tell(f"{i}  {name}")
        tell("Введи номер устройства или 0 для отмены.")
    else:
        encoded = base64.b64encode(json.dumps(options).encode()).decode()
        print("SV2_KEYS:" + encoded, flush=True)
    if not select.select([sys.stdin], [], [], 180)[0]:
        raise Problem("Время ожидания выбора истекло. Изменений нет.")
    answer = sys.stdin.readline(12).strip()
    if answer in ("", "0"):
        raise SystemExit(0)
    if not re.fullmatch(r"[1-9][0-9]{0,8}", answer) or int(answer) > len(options):
        raise Problem("Некорректный номер устройства.")
    return options[int(answer) - 1]


def add_device(config, name):
    """Build the proposed base config in memory. Do not issue any existing user's key."""
    inbounds = [i for i in config["inbounds"] if i.get("protocol") == "vless"]
    used = {c.get("email") for i in inbounds for c in i["settings"]["clients"]}
    if not name:
        name = "device-" + secrets.token_hex(5)
    if name in used:
        raise Problem(f"Такой ключ уже есть. Используй vpn profile {name} или выбери другое имя.")
    identity = str(uuid.uuid4())
    for item in inbounds:
        network = item.get("streamSettings", {}).get("network", "tcp")
        if network not in ("tcp", "raw", "grpc"):
            raise Problem("В основном Xray обнаружен неподдерживаемый транспорт. Конфиг сохранён без изменений.")
        flow = "" if network == "grpc" else "xtls-rprx-vision"
        item["settings"]["clients"].append({"id": identity, "email": name, "flow": flow})
    return name


def revoked_ids():
    # Remains after disabling the last extra member. Never re-enrol a revoked UUID on a bulk update.
    file = STATE / "revoked.json"
    if not file.exists():
        return set()
    data = json.loads(file.read_text())
    if not isinstance(data, list) or not all(isinstance(v, str) for v in data):
        raise Problem("Повреждён список отзывов. Проверь revoked.json.")
    return set(data)


def metadata():
    return json.loads((ACTIVE / "members.json").read_text()) if ACTIVE.exists() else {}


def awg_installed():
    unit_file = SYSTEM / awg.SERVICE
    if unit_file.is_symlink() or (unit_file.exists() and
            not unit_file.read_text().startswith("# " + awg.MARK + "\n")):
        raise Problem("Обнаружен сторонний файл службы AmneziaWG. Остановка.")
    return unit_file.exists() or (ACTIVE / "awg.json").exists()


def awg_state():
    if not awg_installed():
        return None
    if not active(awg.SERVICE):
        raise Problem("AmneziaWG остановлен. Проверь systemctl status svoy-awg. Для отключения используй vpn awg off.")
    state = awg.read(ACTIVE / "awg.json")
    awg.check_peers(state)
    return state


def manage_awg(action):
    installed = awg_installed()
    unit_file = SYSTEM / awg.SERVICE
    path = ACTIVE / "awg.json"
    if action == "status":
        missing = awg.missing()
        if missing:
            tell("Не установлены " + ", ".join(missing) + ".")
        if not installed:
            tell("AmneziaWG выключен. Для подключения после установки пакетов — vpn awg on.")
            return
        state = awg_state()
        tell(f"AmneziaWG работает. UDP {awg.PORT}, устройств {len(state['users'])}.")
        return
    if action == "off":
        if installed:
            if unit_file.exists():
                run("systemctl", "disable", "--now", awg.SERVICE, timeout=100)
            if active(awg.SERVICE) or Path("/sys/class/net", awg.IFACE).exists():
                raise Problem("Интерфейс AmneziaWG ещё работает. Файлы сохранены.")
            try:
                awg.remove_firewall()
            except (awg.Error, OSError, subprocess.SubprocessError):
                tell("Проверь правила UFW с пометкой svoy-awg-v2. Не удалось убрать их автоматически.")
            unit_file.unlink(missing_ok=True)
            run("systemctl", "daemon-reload")
            path.unlink(missing_ok=True)
        tell("AmneziaWG выключен. Остальные входы сохранены.")
        return
    if action != "on":
        raise Problem("Используй vpn awg status, vpn awg on или vpn awg off.")
    if installed:
        awg_state()
        tell("AmneziaWG уже включён. Для скачивания используй vpn profile ИМЯ.")
        return
    members = metadata().get("ids", {})
    if not members or not all(active(s) for s in SERVICES):
        raise Problem("Нужны работающие дополнительные входы. Проверь vpn extra status.")
    keys = ids(json.loads(BASE.read_text()))
    revoked = revoked_ids()
    if any(keys.get(n) != uid or hashlib.sha256(uid.casefold().encode()).hexdigest() in revoked
           for n, uid in members.items()):
        raise Problem("Состав ключей изменился. Сначала выполни vpn extra sync.")
    wan = awg.preflight()
    state = awg.build(members)
    save(path, json.dumps(state))
    try:
        save(unit_file, awg.UNIT, 0o644)
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", "--now", awg.SERVICE, timeout=115)
        awg_state()
        awg.firewall(wan)
    except BaseException:
        tell("Запуск не удался. Проверка причины — journalctl -u svoy-awg -n 15 --no-pager")
        manage_awg("off")
        raise
    tell(f"AmneziaWG включён, UDP {awg.PORT}. Для получения нового файла введи vpn profile ИМЯ.")


def render(template, state, user, ip, path, peers, selection):
    nodes = transports.nodes(state, user, ip)
    if peers and profiles.wants_awg(selection):
        nodes.append(awg.node(peers, user, ip))
    try:
        return profiles.render(template, nodes, path, selection)
    except ValueError as exc:
        if selection and str(exc).startswith(("Укажи ", "Вариант ", "Проверь список")):
            raise Problem(str(exc)) from None
        raise Problem("Не удалось собрать профиль. Проверь настройки и имена узлов.") from None


def base_profile(user, ip, folder, base=None):
    # Use the original generator without overwriting any previous customer profile.
    helper = SOURCE / "vpn"
    if not helper.is_file():
        helper = HELPER
    old = OUTPUT / (user + ".yaml")
    opt = []
    if not base and old.is_file() and "vpn yaml " + user + " --all" in "\n".join(old.read_text().splitlines()[:2]):
        opt = ["--all"]
    tmp = Path(folder)
    proc = subprocess.run(["bash", str(helper), "yaml", user] + opt,
                          env=dict(os.environ, VPN_OUT=str(tmp), VPN_IP=ip, VPN_CONFIG=str(base or BASE)),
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
            if dest == BASE:
                owner = BASE.stat()
                os.fchown(f.fileno(), owner.st_uid, owner.st_gid)
            tmp.chmod(mode)
            tmp.replace(dest)
        finally:
            if tmp.exists():
                tmp.unlink()


def activate(folder, nextdir, xray, binary, *, new_base=None, revoked=None, original=None):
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
    if revoked is not None:
        save(folder / "revoked.json", json.dumps(sorted(revoked)))
        changes[STATE / "revoked.json"] = (folder / "revoked.json", 0o600)
    if original is not None and BASE.read_bytes() != original:
        raise Problem("Пока шла подготовка, настройки Xray изменились. Повтори запуск.")
    targets = list(changes) + [SYSTEM / s for s in SERVICES]
    if new_base:
        targets.append(BASE)
    files = snapshot(targets, folder)
    save(folder / "restore.json", json.dumps({str(dst): src.name if src.exists() else None
                                               for dst, src in files.items()}))
    previous = folder / "previous"
    staged = False
    base_changed = False
    peers_changed = False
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
        if new_base:
            if BASE.read_bytes() != original:
                raise Problem("Конфигурация Xray изменилась. Повтори создание устройства.")
            put(new_base, BASE, BASE.stat().st_mode & 0o777)
            base_changed = True
            run("systemctl", "restart", MAIN, timeout=75)
            time.sleep(2)
            if not active(MAIN):
                raise Problem("Не удалось запустить Xray с новым устройством.")
        if not all(active(s) for s in SERVICES):
            raise Problem("Один из сервисов остановился после запуска.")
        if (ACTIVE / "awg.json").exists():
            peers_changed = True
            awg.sync(awg.read(ACTIVE / "awg.json"))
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
        if peers_changed:
            try:
                awg.sync(awg.read(ACTIVE / "awg.json"))
            except Exception:
                failures.append("awg syncconf")
                attempt("остановка AmneziaWG", run, "systemctl", "stop", awg.SERVICE)

        def restore(dest, copy):
            if copy.exists():
                put(copy, dest, copy.stat().st_mode & 0o777)
            elif dest.exists():
                dest.unlink()

        for dest, copy in files.items():
            if dest == BASE and not base_changed:
                continue
            attempt(str(dest), restore, dest, copy)
        files_ok = len(failures) == file_errors
        if not files_ok:
            # Move the root-only snapshot out of TemporaryDirectory before cleanup.
            recovery = STATE / ("recovery-" + secrets.token_hex(8))
            folder.rename(recovery)
            tell(f"Сохранил резервную копию и restore.json в {recovery}.")
        attempt("daemon-reload", run, "systemctl", "daemon-reload")
        if base_changed and str(BASE) not in failures:
            attempt("restart " + MAIN, run, "systemctl", "restart", MAIN)
        if files_ok:
            for s in SERVICES:
                if was_running[s]:
                    attempt("start " + s, run, "systemctl", "start", s)
        attempt("UFW", firewall, False, keep)
        if failures:
            tell("Откат завершён с ошибками. Проверь " + ", ".join(failures))
        raise


def disable():
    if awg_installed():
        manage_awg("off")
    installed = [s for s in SERVICES if (SYSTEM / s).is_file()]
    if not ACTIVE.exists() and not installed:
        tell("Дополнительные входы не установлены.")
        return
    check_units()
    # An interrupted off can leave the state directory but no unit files.
    # A deleted unit can still be active until systemd has stopped its process.
    if installed:
        run("systemctl", "disable", "--now", *installed, timeout=75)
    for s in SERVICES:
        if s not in installed and active(s):
            run("systemctl", "stop", s, timeout=75)
    if any(active(s) for s in SERVICES):
        raise Problem("Не удалось остановить дополнительные входы.")
    firewall(False)
    for s in SERVICES:
        if s not in installed:
            # disable --now could not clean up an already missing unit.
            link = SYSTEM / "multi-user.target.wants" / s
            if link.is_symlink() and link.resolve() == SYSTEM / s:
                link.unlink()
        (SYSTEM / s).unlink(missing_ok=True)
    run("systemctl", "daemon-reload")
    # Only this tool's credentials. The original Xray and its keys are untouched.
    if ACTIVE.exists():
        shutil.rmtree(ACTIVE)
    tell("Дополнительные входы отключены. Основной Xray и его ключи сохранены.")


def generate(action, user, server, selection=None):
    if selection and action not in ("new", "profile"):
        raise Problem("Выбор вариантов доступен только для vpn new и vpn profile.")
    if action == "awg":
        manage_awg(user)
        return {}
    if action == "off":
        disable()
        return {}
    if action == "status":
        for s in SERVICES:
            tell(f"{s} — " + ("работает" if active(s) else "выключена"))
        tell(f"Профилей с дополнительными входами — {len(metadata().get('ids', {}))}.")
        if awg_installed():
            manage_awg("status")
        return {}
    if action not in ("sync", "install", "new", "profile", "revoke") or (user and not NAME.fullmatch(user)):
        raise Problem("Неверная команда или имя устройства. См. vpn help.")
    if action == "revoke" and not user:
        raise Problem("Нужно имя отзываемого ключа.")
    meta = metadata()
    previous = meta.get("ids", {})
    if action != "revoke":
        validate_install(need_space=action != "profile")
    original = BASE.read_bytes()
    config = json.loads(original)
    keys = ids(config)
    if not keys and action != "revoke":
        raise Problem("Не найден ни один именованный ключ VLESS с REALITY.")
    members = {n: uid for n, uid in previous.items() if keys.get(n) == uid}
    excluded = revoked_ids()

    def token(uid):
        return hashlib.sha256(uid.casefold().encode()).hexdigest()

    updated = set(excluded)
    # In particular, do not export a revoked user if the last shutdown was interrupted.
    members = {n: uid for n, uid in members.items() if token(uid) not in excluded}
    if action == "sync":
        members = {n: uid for n, uid in keys.items() if token(uid) not in excluded}
        if not members:
            raise Problem("Дополнительные входы отозваны у всех устройств. Верни доступ выбранному ключу через пункт 6.")
        if not user:
            user = "clash" if "clash" in members else choose(members)
        if user not in members:
            raise Problem("Ключ недоступен для общего обновления.")
        tell(f"Обновляю дополнительные входы для {len(members)} устройств. На ПК верну комплект «{user}».")
    elif action == "profile":
        if not members:
            raise Problem("Сначала подключи дополнительные входы через пункт 1.")
        if any(not (SYSTEM / s).is_file() or not active(s) for s in SERVICES):
            raise Problem("Дополнительные службы остановлены или удалены. Повтори установку или заверши отключение.")
        user = user or choose(members)
        if user not in members:
            raise Problem("Сначала подключи дополнительные входы для этого ключа.")
    elif action == "revoke":
        # A device can be excluded before its first sync or after off. If a
        # key was replaced manually also retire the previously deployed UUID.
        # Match vpn del, which also accepts a remaining gRPC-only device.
        targets = {token(client["id"]) for entry in config["inbounds"]
                   if entry.get("protocol") == "vless"
                   for client in entry["settings"]["clients"] if client.get("email") == user}
        if user in previous:
            targets.add(token(previous[user]))
        if not targets:
            raise Problem("Имя ключа не найдено. Для списка выполни vpn list на сервере.")
        updated.update(targets)
        deployed = any(token(uid) in targets for uid in previous.values())
        members = {n: uid for n, uid in members.items() if token(uid) not in targets}
        if not deployed or not members:
            if deployed:
                check_units()
            if updated != excluded:
                STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
                save(STATE / "revoked.json", json.dumps(sorted(updated)))
            if deployed:
                disable()
            return {}
    elif action == "new":
        user = add_device(config, user)
        members[user] = ids(config)[user]
        tell(f"Подготавливаю новый ключ «{user}».")
    else:
        user = user or choose(keys)
        if user not in keys:
            raise Problem("Имя ключа не найдено. Для списка выполни vpn list на сервере.")
        members[user] = keys[user]
        updated.discard(token(keys[user]))

    # An explicit export of other transports need not depend on a stopped AWG service.
    peers = awg_state() if action != "profile" or profiles.wants_awg(selection) else None
    if peers and action == "profile" and {n: p["id"] for n, p in peers["users"].items()} != members:
        raise Problem("Состав ключей AmneziaWG изменился. Проверь vpn extra status.")
    ip = str(ipaddress.IPv4Address(server or meta.get("server", "")))
    path = meta.get("path") or "/" + secrets.token_hex(12) + "/"
    xray = shutil.which("xray")
    if not xray or not re.fullmatch(r"/[A-Za-z0-9_/.-]+", xray):
        raise Problem("Не найден исполняемый файл Xray.")
    if action != "profile":
        STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
        LIB.mkdir(parents=True, exist_ok=True)
        LIB.chmod(0o755)
    with tempfile.TemporaryDirectory(dir=STATE) as scratch:
        folder = Path(scratch)
        new_base = None
        if action == "new":
            new_base = folder / "base.json"
            save(new_base, json.dumps(config, indent=2))
            run(xray, "run", "-test", "-config", new_base)
            template = base_profile(user, ip, folder, new_base)
        else:
            template = base_profile(user, ip, folder) if action != "revoke" else ""
        if action == "profile":
            installed = json.loads((ACTIVE / "xhttp.json").read_text())
            current = profiles.xhttp_config(config, members, path)
            if installed["inbounds"] != current["inbounds"] or BASE.read_bytes() != original:
                raise Problem("Настройки REALITY или состав ключей изменились. Повтори пункт 1 для обновления XHTTP.")
            state = transports.load_state(ACTIVE)
            tell(f"Скачиваю комплект «{user}».")
            return render(template, state, user, ip, path, peers, selection)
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
        if peers:
            peers = awg.build(members, peers)
            save(nextdir / "awg.json", json.dumps(peers))
        files = render(template, state, user, ip, path, peers, selection) if template else {}
        activate(folder, nextdir, xray, binary, new_base=new_base, original=original,
                 revoked=updated if updated != excluded else None)
        # Older installations wrote the private key to a world-readable file.
        # Avoid touching custom permissions or reporting a failed install after commit.
        try:
            if BASE.stat().st_mode & 0o007:
                run("bash", HELPER, "protect-config")
        except (Problem, OSError, subprocess.SubprocessError):
            tell("Проверь права на config.json. Команда vpn protect-config ограничит доступ к файлу Xray.")
        if files:
            tell(f"Готов комплект «{user}». Дополнительные входы доступны для {len(members)} устройств.")
        return files


def export(files, ip, selection):
    # Do not overwrite a full export when issuing a subset, or put more credentials
    # in a selected file when the owner later regenerates the full profile.
    header = files["ALL.yaml"].splitlines()[0]
    match = re.fullmatch(r"# Профиль Clash Verge — ключ «([A-Za-z0-9_-]{1,32})», сервер ([0-9.]+)", header)
    if match is None or match[2] != ip:
        raise Problem("Не удалось определить имя или адрес устройства. Проверь vpn list.")
    user = match[1]
    folder = OUTPUT / ("v2-" + user)
    if folder.is_symlink():
        raise Problem("Каталог ключей оказался ссылкой.")
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    folder.chmod(0o700)
    labels = [k[:-5] for k in files if k.endswith(".yaml") and k != "ALL.yaml"]
    tokens = profiles.selection_tokens(selection)
    local = user
    if tokens == ["no-awg"]:
        profile = folder / "NO-AWG.yaml"
        if any(label.upper().startswith("AWG-") for label in labels) or '"type":"wireguard"' in files["ALL.yaml"]:
            raise Problem("Обнаружен узел AmneziaWG. Общий профиль не сохранён.")
        save(profile, files["ALL.yaml"])
        local += ".no-awg"
        tell(f"Файл без AmneziaWG. Для повторной выдачи используй vpn profile {user} no awg.")
    elif tokens:
        digest = hashlib.sha256("\n".join(labels).encode()).hexdigest()[:16]
        profile = folder / f"selected-{digest}.yaml"
        save(profile, files["ALL.yaml"])
        local += "." + "-".join(labels)
        if len(local) > 105:
            local = user + "." + digest
        tell("Выбор меняет только этот файл. Ранее выданный доступ сохраняется.")
    else:
        for name, text in files.items():
            save(folder / name, text)
        profile = folder / "ALL.yaml"
    if any(label.startswith("AWG-") for label in labels):
        tell(f"В файле есть AmneziaWG. Используй его на одном устройстве. Для группы — vpn profile {user} no awg.")
    if re.fullmatch(r"CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]", user, re.I):
        local = "vpn." + local
    tell(f"Профиль «{user}» готов. Варианты подключения — " + ", ".join(labels))
    tell(f"Файл на сервере — {profile}")
    tell("В новом окне PowerShell на компьютере выполни команду ниже.")
    tell(f'  scp root@{ip}:{profile} "$env:USERPROFILE\\Downloads\\{local}.yaml"')
    tell(f"В «Загрузках» появится {local}.yaml. Отправь его лично владельцу устройства.")


def main(argv):
    if os.geteuid() != 0:
        raise Problem("Требуется root на VPS.")
    os.umask(0o077)
    os.environ["LC_ALL"] = "C.UTF-8"
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    lockfile = "/run/vpn-setup.lock"
    inherited = argv[:1] == ["--inherited-lock"]
    if inherited:
        if not os.path.samestat(os.fstat(8), os.stat(lockfile)):
            raise Problem("Не удалось проверить блокировку настроек.")
        argv = argv[1:]
    with open(8 if inherited else lockfile, "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Problem("Уже идёт обновление сервера.")
        remote = argv[:1] == ["--return-files"]
        args = argv[1:] if remote else argv
        action, user, ip = (args + ["", "", ""])[:3]
        selection = args[3:]
        if action == "awg" and (remote or len(args) != 2):
            raise Problem("Используй vpn awg status, vpn awg on или vpn awg off.")
        files = generate(action or "status", user, ip, selection)
        if remote:
            payload = json.dumps(files, ensure_ascii=False).encode()
            print("SV2:" + base64.b64encode(payload).decode(), flush=True)
        elif files:
            try:
                export(files, ip, selection)
            except OSError:
                raise Problem("Не удалось записать YAML. Проверь vpn list и место на диске, "
                              "затем повтори vpn profile ИМЯ с нужными вариантами.") from None


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (Problem, awg.Error) as why:
        tell(str(why))
        sys.exit(1)
    except Exception as exc:
        tell(f"Ошибка {type(exc).__name__}. Проверь vpn extra status. Секреты не выводятся.")
        sys.exit(1)
