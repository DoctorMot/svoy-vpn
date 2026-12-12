# Sent over stdin to python3 -IB - after a single line defining request.
# Never print config values, addresses, hashes, log lines or exception messages.
import base64
import hashlib
import ipaddress
import json
import os
import socket
import ssl
import stat
import subprocess
import time
import uuid

clock = int(time.time())
CONFIG = "/usr/local/etc/xray/config.json"
LIMIT = 2 * 1024 * 1024


def service_state():
    state = fresh = "unknown"
    try:
        info = subprocess.check_output(
            ["systemctl", "show", "xray.service", "-p", "ActiveState",
             "-p", "ExecMainStartTimestampMonotonic"],
            stderr=subprocess.DEVNULL, timeout=3, text=True)
        props = dict(line.split("=", 1) for line in info.splitlines() if "=" in line)
        status = props.get("ActiveState")
        if status in ("inactive", "failed"):
            state = "inactive"
        elif status == "active":
            state = "active"
            started = int(props["ExecMainStartTimestampMonotonic"]) / 1e6
            if started > 0:
                epoch = time.time() - time.monotonic() + started
                fresh = "yes" if os.stat(CONFIG).st_mtime <= epoch else "no"
    except (OSError, KeyError, ValueError, subprocess.SubprocessError):
        pass
    print("SV1 xray=%s fresh=%s clock=%d" % (state, fresh, int(time.time())), flush=True)


def public_key(value):
    # X25519 PKCS#8 in, SubjectPublicKeyInfo out. Never put secrets in argv.
    try:
        raw = base64.urlsafe_b64decode(value + "==")
        if len(raw) != 32:
            return None
        der = bytes.fromhex("302e020100300506032b656e04220420") + raw
        pub = subprocess.check_output(
            ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
            input=der, stderr=subprocess.DEVNULL, timeout=2)
        if len(pub) == 44 and pub.startswith(bytes.fromhex("302a300506032b656e032100")):
            return base64.urlsafe_b64encode(pub[-32:]).decode().rstrip("=")
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return None


def tls_test(port, name):
    # An ordinary TLS handshake checks the local REALITY fallback, not VLESS.
    try:
        context = ssl.create_default_context()
        context.set_alpn_protocols(["h2", "http/1.1"])
        with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
            with context.wrap_socket(sock, server_hostname=name):
                return "ok"
    except OSError:
        return "fail"


def digest(value):
    return hashlib.sha256((request["salt"] + ":" + value).encode()).hexdigest()


def compare(node, field, value):
    if value is None:
        return "unknown"
    return "ok" if digest(value) == node[field] else "mismatch"


def check_node(config, node, result, emails):
    for inbound in config["inbounds"]:
        stream = inbound.get("streamSettings", {})
        network = stream.get("network") or "tcp"
        if (inbound.get("protocol") == "vless" and stream.get("security") == "reality"
                and inbound.get("port") == node["port"]
                and ("tcp" if network == "raw" else network) == node["network"]):
            break
    else:
        result["port"] = "mismatch"
        return
    result["port"] = "ok"
    clients = inbound["settings"]["clients"]
    matches = [u for u in clients if digest(str(uuid.UUID(u["id"]))) == node["id"]]
    result["id"] = "ok" if matches else "mismatch"
    for user in matches:
        if user.get("email"):
            emails.add(user["email"])
    if matches:
        result["flow"] = compare(node, "flow", matches[0].get("flow", ""))
    result["service"] = compare(node, "service", stream.get("grpcSettings", {}).get("serviceName", ""))
    reality = stream["realitySettings"]
    names = [s for s in reality["serverNames"] if digest(s.lower()) == node["sni"]]
    result["sni"] = "ok" if names else "mismatch"
    result["sid"] = "ok" if any(digest(s.lower()) == node["sid"] for s in reality["shortIds"]) else "mismatch"
    result["pub"] = compare(node, "pub", public_key(reality["privateKey"]))
    if names and time.time() - clock < 25:
        result["tls"] = tls_test(node["port"], names[0])


def count_log(config, emails):
    path = config["log"]["access"]
    if not emails or not os.path.isabs(path):
        return "unknown", 0, 0, 0
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as log:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode):
            return "unknown", 0, 0, 0
        offset = max(0, meta.st_size - LIMIT)
        log.seek(offset)
        lines = log.read(LIMIT).decode("utf-8", "replace").splitlines()
    status = "partial" if offset else "ok"
    accepted = ipify = gstatic = 0
    for line in lines[1:] if offset else lines:
        fields = line.split()
        if (len(fields) < 8 or fields[2] != "from" or fields[4] != "accepted"
                or fields[-2] != "email:" or fields[-1] not in emails):
            continue
        try:
            source = fields[3].rsplit(":", 1)[0]
            if source.startswith(("tcp:", "udp:")):
                source = source[4:]
            addr = ipaddress.ip_address(source.strip("[]"))
            if (getattr(addr, "ipv4_mapped", None) or addr).is_loopback:
                continue
            # Xray uses local server time, including in non-UTC time zones.
            stamp = time.mktime(time.strptime(line[:19], "%Y/%m/%d %H:%M:%S"))
        except (ValueError, OverflowError):
            status = "partial"
            continue
        if request["start"] - 2 <= stamp <= request["stop"] + 2:
            accepted += 1
            ipify += fields[5].lower() == "tcp:api.ipify.org:443"
            gstatic += fields[5].lower() == "tcp:www.gstatic.com:443"
    return status, accepted, ipify, gstatic


def main():
    service_state()
    try:
        with open(CONFIG, encoding="utf-8") as file:
            config = json.load(file)
    except (OSError, ValueError):
        config = {}
    emails = set()
    for index, node in enumerate(request["nodes"], 1):
        result = dict.fromkeys("port id sni sid pub flow service tls".split(), "unknown")
        try:
            check_node(config, node, result, emails)
        except Exception:
            pass  # Leave fields unavailable on this installation as unknown.
        print("SV1 node=%d" % index, *("%s=%s" % pair for pair in result.items()), flush=True)
    try:
        counts = count_log(config, emails)
    except Exception:
        counts = "unknown", 0, 0, 0
    print("SV1 log=%s accepted=%d ipify=%d gstatic=%d" % counts)


if __name__ == "__main__":
    main()
