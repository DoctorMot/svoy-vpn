"""Additional transports for a private VPN, using sing-box 1.14.9.

State is private to the server. Only nodes() returns client-facing data.
The caller serializes updates, stages the files and owns commit/rollback.
"""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import subprocess
from tempfile import TemporaryDirectory
import uuid


PORTS = {"HY2-443": (443, "udp"), "TUIC-8443": (8443, "udp"),
         "ANYTLS-9443": (9443, "tcp"), "SS-8388": (8388, "tcp")}
SNI = "node.invalid"  # Pinned leaf, connects by IP. No third party domain.
CIPHER = "2022-blake3-aes-128-gcm"


def _psk():
    return base64.b64encode(secrets.token_bytes(16)).decode("ascii")


def _credentials():
    return {"hy2": secrets.token_urlsafe(32), "tuic": secrets.token_urlsafe(32),
            "uuid": str(uuid.uuid4()), "anytls": secrets.token_urlsafe(32), "ss": _psk()}


def _generate_cert(directory):
    with TemporaryDirectory(dir=directory) as tmp:
        cert, key = Path(tmp) / "cert.pem", Path(tmp) / "key.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
            "ec_paramgen_curve:prime256v1", "-sha256", "-nodes", "-days", "825",
            "-subj", "/CN=" + SNI, "-addext", "subjectAltName=DNS:" + SNI,
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "extendedKeyUsage=serverAuth",
            "-keyout", str(key), "-out", str(cert)
        ], check=True, timeout=20, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for path in (cert, key):
            path.chmod(0o600)
            path.replace(directory / path.name)


def _fingerprint(directory):
    cert, key = directory / "cert.pem", directory / "key.pem"
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key), password=b"")  # Verify key matches leaf.
    der = ssl.PEM_cert_to_DER_cert(cert.read_text(encoding="ascii"))
    return hashlib.sha256(der).hexdigest()


def _validate(state, allow_empty=False):
    # A partially written, empty or corrupt password must never be deployed.
    def psk(value):
        return len(base64.b64decode(value, validate=True)) == 16

    try:
        if state["version"] != 1 or not psk(state["ss_master"]):
            raise ValueError
        if not state["users"] and not allow_empty:
            raise ValueError
        for name, user in state["users"].items():
            if (not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", name) or not psk(user["ss"])
                    or uuid.UUID(user["uuid"]).version != 4
                    or not all(re.fullmatch(r"[A-Za-z0-9_-]{43}", user[key])
                               for key in ("hy2", "tuic", "anytls"))):
                raise ValueError
    except (AttributeError, TypeError, KeyError, ValueError):
        raise ValueError("Повреждены данные дополнительных входов.") from None


def load_state(directory):
    directory = Path(directory)
    for name in ("state.json", "key.pem", "cert.pem"):
        if not stat.S_ISREG((directory / name).lstat().st_mode):
            raise ValueError("Ожидался обычный файл дополнительных входов.")
    state = json.loads((directory / "state.json").read_text(encoding="utf-8"))
    # During staging all old UUIDs may have been revoked. A deployed server
    # still requires at least one new user in make_config().
    _validate(state, allow_empty=True)
    if state.get("fingerprint") != _fingerprint(directory):
        raise ValueError("Некорректное состояние или сертификат дополнительных входов.")
    return state


def ensure_state(directory, usernames):
    """Synchronize an explicit set of names; revoked names lose all credentials."""
    directory = Path(directory)
    users = sorted(set(usernames))
    if not users or not all(re.fullmatch(r"[A-Za-z0-9_-]{1,32}", name) for name in users):
        raise ValueError("Укажи хотя бы одно допустимое имя ключа.")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if (directory / "state.json").exists():
        state = load_state(directory)
    else:
        if any((directory / name).exists() for name in ("key.pem", "cert.pem")):
            raise ValueError("Найден сертификат без state.json. Проверь резервную копию.")
        _generate_cert(directory)
        state = {"version": 1, "fingerprint": _fingerprint(directory),
                 "ss_master": _psk(), "users": {}}
    state["users"] = {name: state["users"].get(name) or _credentials() for name in users}
    _validate(state)
    with TemporaryDirectory(dir=directory) as tmp:
        output = Path(tmp) / "state.json"
        with output.open("x", encoding="utf-8") as f:
            output.chmod(0o600)
            json.dump(state, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        output.replace(directory / "state.json")
    return state


def make_config(state, directory, listen="0.0.0.0"):
    """Read cert/key at runtime from directory, not necessarily the staging path."""
    _validate(state)
    directory = Path(directory).absolute()
    tls = {"enabled": True, "certificate_path": str(directory / "cert.pem"),
           "key_path": str(directory / "key.pem")}
    quic = dict(tls, alpn=["h3"])

    def inbound(label, kind, secret, **extra):
        users = []
        for name, user in state["users"].items():
            item = {"name": name, "password": user[secret]}
            if kind == "tuic":
                item["uuid"] = user["uuid"]
            users.append(item)
        return {"tag": label, "type": kind, "listen": listen,
                "listen_port": PORTS[label][0], "users": users, **extra}

    return {
        "log": {"disabled": True},
        "inbounds": [
            inbound("HY2-443", "hysteria2", "hy2", tls=quic),
            inbound("TUIC-8443", "tuic", "tuic", tls=quic),
            inbound("ANYTLS-9443", "anytls", "anytls", tls=tls),
            inbound("SS-8388", "shadowsocks", "ss", method=CIPHER,
                    network="tcp", password=state["ss_master"]),
        ],
        "dns": {"servers": [{"type": "local", "tag": "system"}]},
        "outbounds": [{"type": "direct", "tag": "internet"}],
        "route": {
            "default_domain_resolver": "system",
            "rules": [
                # Resolve before filtering: a domain may point to a private address.
                {"action": "resolve", "server": "system"},
                {"ip_is_private": True, "ip_cidr": [
                    "0.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
                    "168.63.129.16/32", "192.0.0.0/24", "198.18.0.0/15",
                    "224.0.0.0/3", "::/96", "64:ff9b::/96", "64:ff9b:1::/48",
                    "2002::/16", "fc00::/7", "fe80::/10", "ff00::/8"
                ], "action": "reject"},
                {"action": "sniff", "sniffer": ["bittorrent"], "timeout": "300ms"},
                {"protocol": "bittorrent", "action": "reject"},
            ],
            "final": "internet",
        },
    }


def nodes(state, user, server):
    """Client options for one authenticated device. Keep the SHA-256 pin."""
    credentials = state["users"][user]
    pinned = {"sni": SNI, "fingerprint": state["fingerprint"]}

    def node(label, kind, password, **extra):
        return {"name": label, "type": kind, "server": server, "port": PORTS[label][0],
                "password": password, "udp": kind != "ss", **extra}

    return [
        node("HY2-443", "hysteria2", credentials["hy2"], alpn=["h3"], **pinned),
        node("TUIC-8443", "tuic", credentials["tuic"], uuid=credentials["uuid"],
             alpn=["h3"], **pinned),
        node("ANYTLS-9443", "anytls", credentials["anytls"], **pinned),
        node("SS-8388", "ss", state["ss_master"] + ":" + credentials["ss"], cipher=CIPHER),
    ]
