#!/usr/bin/env python3
"""Optional AmneziaWG. Only the dedicated svoyawg interface belongs to this service."""
import base64
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile


IFACE = "svoyawg"
NETWORK = "10.77.62.0/24"
PORT = 51820
SERVICE = "svoy-awg.service"
MARK = "svoy-awg-v2"
STATE = Path("/etc/svoy-vpn/v2/current/awg.json")
RUNTIME = Path("/run/svoy-awg")
BASE_OPTIONS = {"jc": 4, "jmin": 40, "jmax": 70, "s1": 75, "s2": 93}


class Error(Exception):
    pass


def execute(*cmd, data=None, check=True):
    # Do not expose keys via argv, service logs or exceptions.
    result = subprocess.run(cmd, input=data or "", capture_output=True, text=True,
                            timeout=25, env=dict(os.environ, LC_ALL="C"))
    if result.returncode and check:
        raise Error(f"Ошибка {cmd[0]} {cmd[1]} при настройке AmneziaWG (код {result.returncode}).")
    return result


def pair():
    private = execute("awg", "genkey").stdout.strip()
    public = execute("awg", "pubkey", data=private + "\n").stdout.strip()
    return {"private": private, "public": public}


def validate(state):
    try:
        users = state["users"]
        if not users or not isinstance(users, dict):
            raise ValueError
        addresses = set()
        keys = set()
        for entry in [state["server"], *users.values()]:
            for k in ("public", "private"):
                key = entry[k]
                if len(base64.b64decode(key, validate=True)) != 32 or key in keys:
                    raise ValueError
                keys.add(key)
        for name, peer in users.items():
            addr = peer["ip"]
            if (not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", name) or not peer["id"] or
                    type(addr) is not int or not 2 <= addr <= 254 or addr in addresses or
                    len(base64.b64decode(peer["psk"], validate=True)) != 32):
                raise ValueError
            addresses.add(addr)
        headers = state["headers"]
        if (len(headers) != 4 or len(set(headers)) != 4 or
                not all(type(h) is int and 10000 <= h <= 999999999 for h in headers)):
            raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError):
        raise Error("Повреждены ключи AmneziaWG. Обновление остановлено.") from None


def read(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
        raise Error("Проверь файл awg.json и права доступа. Требуется 0600.")
    state = json.loads(path.read_text())
    validate(state)
    return state


def build(members, old=None):
    """Keep peers and tunnel addresses stable, but do not reuse a replaced UUID's keys."""
    if not members or len(members) > 253:
        raise Error("Для AmneziaWG нужно от 1 до 253 устройств.")
    if old is not None:
        validate(old)
    else:
        old = {"server": pair(), "headers": secrets.SystemRandom().sample(range(10000, 10**9), 4),
               "users": {}}
    users = {n: p for n, p in old["users"].items() if members.get(n) == p["id"]}
    available = iter(sorted(set(range(2, 255)) - {p["ip"] for p in users.values()}))
    for name in sorted(set(members) - users.keys()):
        users[name] = dict(pair(), ip=next(available), id=members[name],
                           psk=base64.b64encode(secrets.token_bytes(32)).decode("ascii"))
    state = dict(old, users=users)
    validate(state)
    return state


def options(state):
    return dict(BASE_OPTIONS, **{f"h{i}": h for i, h in enumerate(state["headers"], 1)})


def node(state, name, server):
    validate(state)
    peer = state["users"][name]
    return {"name": f"AWG-{PORT}", "type": "wireguard", "server": server, "port": PORT,
            "ip": f"10.77.62.{peer['ip']}", "mtu": 1280, "udp": True,
            "private-key": peer["private"], "public-key": state["server"]["public"],
            "pre-shared-key": peer["psk"], "amnezia-wg-option": options(state),
            "remote-dns-resolve": True, "dns": ["1.1.1.1", "9.9.9.9"]}


def config(state):
    validate(state)
    lines = ["[Interface]", "PrivateKey = " + state["server"]["private"], f"ListenPort = {PORT}"]
    lines += [f"{k.capitalize()} = {v}" for k, v in options(state).items()]
    for peer in state["users"].values():
        lines.extend(["", "[Peer]", "PublicKey = " + peer["public"], "PresharedKey = " + peer["psk"],
                      f"AllowedIPs = 10.77.62.{peer['ip']}/32"])
    return "\n".join(lines) + "\n"


def sync(state):
    with tempfile.TemporaryDirectory() as base:
        path = Path(base) / "svoyawg.conf"
        path.write_text(config(state))
        execute("awg", "syncconf", IFACE, str(path))
    check_peers(state)


def check_peers(state):
    expected = {p["public"] for p in state["users"].values()}
    if (set(execute("awg", "show", IFACE, "peers").stdout.split()) != expected or
            execute("awg", "show", IFACE, "public-key").stdout.strip() != state["server"]["public"] or
            execute("awg", "show", IFACE, "listen-port").stdout.strip() != str(PORT)):
        raise Error("Состав подключений или порт AmneziaWG не совпадает с настройками.")


def rules(wan):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", wan) or wan in (IFACE, "lo"):
        raise Error("Не удалось определить внешний интерфейс.")
    # No local services, private destinations, metadata, peer-to-peer or unsolicited return traffic.
    return f"""create table inet svoy_awg
table inet svoy_awg {{
 chain input {{
  type filter hook input priority -10; policy accept;
  iifname "{IFACE}" drop
 }}
 chain forward {{
  type filter hook forward priority -10; policy accept;
  iifname "{IFACE}" meta nfproto != ipv4 drop
  iifname "{IFACE}" ip saddr != {NETWORK} drop
  iifname "{IFACE}" ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 168.63.129.16, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 }} drop
  iifname "{IFACE}" oifname != "{wan}" drop
  oifname "{IFACE}" ct state != {{ established, related }} drop
 }}
 chain postrouting {{
  type nat hook postrouting priority srcnat; policy accept;
  iifname "{IFACE}" oifname "{wan}" ip saddr {NETWORK} masquerade
 }}
}}
"""


def missing():
    return [p for p in ("ip", "awg", "nft", "ss", "ufw", "iptables") if not shutil.which(p)]


def guarded_forwarding(status, defaults=Path("/etc/default/ufw")):
    # UFW on Ubuntu reports "disabled (routed)" until global ip_forward is on,
    # even when it already maintains a default DROP policy for the FORWARD chain.
    if not status.startswith("Status: active"):
        return False
    if "disabled (routed)" in status:
        if not defaults.is_file() or not re.search(
                r"""(?m)^\s*DEFAULT_FORWARD_POLICY\s*=\s*["']?DROP["']?\s*(?:#.*)?$""",
                defaults.read_text()):
            return False
    elif "deny (routed)" not in status:
        return False
    return "-P FORWARD DROP" in execute("iptables", "-S", "FORWARD").stdout.splitlines()


def uplink():
    routes = json.loads(execute("ip", "-4", "-j", "route", "show", "default").stdout)
    names = {r.get("dev", "") for r in routes}
    if len(names) != 1:
        raise Error("Для AmneziaWG нужен один внешний IPv4-интерфейс.")
    wan = names.pop()
    rules(wan)  # also validate the interface before using it in a path
    return wan


def current_rules(wan):
    port = route = False
    status = execute("ufw", "status", "numbered").stdout
    if not status.startswith("Status: active"):
        raise Error("UFW выключен. Не могу проверить доступ к AmneziaWG.")
    for line in status.splitlines():
        line = re.sub(r"^\[\s*\d+\]\s+", "", line).partition("#")[0]
        line = " ".join(line.split())
        if "(v6)" in line:
            continue
        if re.match(r"^51820(?:/udp)? ", line):
            if line not in ("51820/udp ALLOW IN Anywhere", "51820 ALLOW IN Anywhere"):
                raise Error("Для 51820 уже есть другое правило UFW. Проверь ufw status numbered.")
            port = True
        if IFACE in line.split():
            if line != f"Anywhere on {wan} ALLOW FWD {NETWORK} on {IFACE}":
                raise Error("Правило UFW для svoyawg не совпадает с маршрутом. Проверь ufw status numbered.")
            route = True
    return port, route


def preflight():
    if missing():
        raise Error("Отсутствуют " + ", ".join(missing()) + ". Для Ubuntu установи amneziawg, "
                    "nftables и ufw согласно инструкции. Остальные входы не затронуты.")
    if (not execute("ip", "link", "show", "dev", IFACE, check=False).returncode or
            execute("ss", "-H", "-lun", f"sport = :{PORT}").stdout.strip() or
            execute("ip", "-4", "route", "show", "table", "all", "root", NETWORK).stdout.strip()):
        raise Error(f"Уже заняты {IFACE}, UDP {PORT} или {NETWORK}. Чужие настройки не меняю.")
    for route in json.loads(execute("ip", "-j", "-4", "route", "show", "table", "all").stdout):
        dst = route.get("dst", "default")
        if dst not in ("default", "0.0.0.0/0") and ipaddress.ip_network(dst, strict=False).overlaps(
                ipaddress.ip_network(NETWORK)):
            raise Error(f"Сеть {NETWORK} пересекается с другим маршрутом. Настройки сохранены.")
    status = execute("ufw", "status", "verbose").stdout
    if not guarded_forwarding(status):
        raise Error("Для этого режима нужен активный UFW с политикой deny (routed). "
                    "Не меняй настройки firewall без проверки доступа по SSH.")
    wan = uplink()
    current_rules(wan)
    execute("nft", "--check", "-f", "-", data=rules(wan))
    return wan


def firewall(wan):
    # Never re-label an existing port rule as ours or remove someone else's rule on stop.
    port, route = current_rules(wan)
    if not port:
        execute("ufw", "allow", "51820/udp", "comment", MARK)
    if not route:
        execute("ufw", "route", "allow", "in", "on", IFACE, "out", "on", wan,
                "from", NETWORK, "comment", MARK)
    if not all(current_rules(wan)):
        raise Error("UFW не подтвердил входящий порт и пересылку для svoyawg.")


def remove_firewall():
    status = execute("ufw", "status", "numbered").stdout
    if not status.startswith("Status: active"):
        raise Error("UFW выключен. Проверь оставшиеся правила с пометкой " + MARK + ".")
    for line in reversed(status.splitlines()):
        match = re.fullmatch(r"\[\s*(\d+)\]\s+.*# " + MARK + r"\s*", line)
        if match and (IFACE in line or "51820/udp" in line):
            execute("ufw", "--force", "delete", match[1])


def forwarding(name):
    return Path("/proc/sys/net/ipv4/conf") / name / "forwarding"


def start():
    wan = preflight()
    state = read(STATE)
    # The kernel implementation is supplied by the distribution's AmneziaWG package.
    # No changes to global ip_forward, boot sysctls or the default route.
    if execute("ip", "link", "add", "dev", IFACE, "type", "amneziawg", check=False).returncode:
        raise Error("Ядро не создало svoyawg. Проверь modinfo amneziawg и пакет amneziawg-dkms.")
    try:
        (RUNTIME / "ifindex").write_text(Path(f"/sys/class/net/{IFACE}/ifindex").read_text())
        execute("nft", "-f", "-", data=rules(wan))
        (RUNTIME / "nft").touch()
        sync(state)
        execute("ip", "address", "add", "10.77.62.1/24", "dev", IFACE)
        execute("ip", "link", "set", "dev", IFACE, "mtu", "1280", "up")
        forwarding(IFACE).write_text("1\n")
        if forwarding(wan).read_text().strip() != "1":
            (RUNTIME / "forward").write_text(wan)
            forwarding(wan).write_text("1\n")
    except BaseException:
        stop()
        raise


def stop():
    own = RUNTIME / "ifindex"
    link = Path(f"/sys/class/net/{IFACE}/ifindex")
    if own.exists() and link.exists():
        if link.read_text() != own.read_text():
            raise Error("Интерфейс svoyawg заменён извне. Проверь сеть вручную.")
        execute("ip", "link", "del", "dev", IFACE)
    if (RUNTIME / "forward").exists():
        wan = (RUNTIME / "forward").read_text()
        rules(wan)
        if forwarding(wan).exists():
            forwarding(wan).write_text("0\n")
    if (RUNTIME / "nft").exists():
        execute("nft", "delete", "table", "inet", "svoy_awg")


UNIT = f"""# {MARK}
[Unit]
Description=Svoy VPN AmneziaWG
After=network-online.target ufw.service nftables.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
RuntimeDirectory=svoy-awg
RuntimeDirectoryMode=0700
UMask=0077
LimitCORE=0
ExecStart=/usr/bin/python3 -IB /usr/local/lib/svoy-vpn-v2/awg.py start
ExecStop=/usr/bin/python3 -IB /usr/local/lib/svoy-vpn-v2/awg.py stop
TimeoutStartSec=100

[Install]
WantedBy=multi-user.target
"""


if __name__ == "__main__":
    if os.geteuid() != 0 or sys.argv[1:] not in (["start"], ["stop"]):
        sys.exit("Используй vpn awg status, vpn awg on или vpn awg off.")
    try:
        os.umask(0o077)
        (start if sys.argv[1] == "start" else stop)()
    except Error as exc:
        sys.exit(str(exc))
    except Exception as exc:
        sys.exit("Ошибка настройки AmneziaWG (" + type(exc).__name__ + ").")
