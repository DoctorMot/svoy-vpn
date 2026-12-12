#!/usr/bin/env python3
"""Offline integration test of all eight proxies on Linux, without systemd.

python3 tests/lab.py /path/to/xray /path/to/sing-box /path/to/mihomo
Requires unshare -Urn, iproute2, OpenSSL, bash, curl and PyYAML.
All credentials are synthetic and removed when the test exits.
"""
import argparse
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid

import yaml


HERE = Path(__file__).resolve().parent
HOST = "127.0.0.1"
ORIGIN = "203.0.113.1"
USER = "lab"


class Origin(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(2)
        super().setup()

    def do_GET(self):
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass


class HTTPSServer(ThreadingHTTPServer):
    # Several REALITY inbounds open simultaneous connections at startup.
    # The mock must accept all of them before waiting on any TLS handshake.
    request_queue_size = 64

    def handle_error(self, *args):
        pass  # No connection details in the test report.


def run(*args, timeout=20):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=timeout, text=True).stdout


def serve(stack, host, crt, key):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(crt, key)
    tls.set_alpn_protocols(["h2", "http/1.1"] if host == HOST else ["http/1.1"])
    server = stack.enter_context(HTTPSServer((host, 0), Origin))
    server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    stack.callback(server.shutdown)
    return server.server_port


def primary(xray, target):
    private = run(xray, "x25519").splitlines()[0].split(": ", 1)[1]
    uid = str(uuid.uuid4())
    reality = {"dest": f"{HOST}:{target}", "serverNames": ["localhost"],
               "xver": 0, "shortIds": [secrets.token_hex(8)], "privateKey": private}
    inbounds = []
    for network, port in [("tcp", 443), ("grpc", 8443)]:
        flow = "xtls-rprx-vision" if network == "tcp" else ""
        stream = {"security": "reality", "network": network, "realitySettings": reality}
        if network == "grpc":
            stream["grpcSettings"] = {"serviceName": secrets.token_hex(6)}
        client = {"id": uid, "email": USER, "flow": flow}
        inbounds.append({"listen": HOST, "port": port, "protocol": "vless", "tag": network,
                         "settings": {"decryption": "none", "clients": [client]},
                         "streamSettings": stream})
    return {"inbounds": inbounds, "outbounds": [{"protocol": "freedom"}]}


def stop(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait()


def bundle(work, stack, xray, sing_box, mihomo):
    sys.path.insert(0, str(HERE.parent / "server"))
    import upgrade
    import profiles
    import transports

    # Redirect every path touched by the staging helpers into this fixture.
    upgrade.OUTPUT = work / "out"
    upgrade.ACTIVE = work / "inactive"
    upgrade.BASE = work / "base.json"
    os.environ["VPN_BRIDGES"] = str(work / "no-bridges")
    (work / "xray").symlink_to(xray)
    os.environ["PATH"] = str(work) + os.pathsep + os.environ["PATH"]
    cert, key = work / "origin.crt", work / "origin.key"
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-days", "1", "-nodes", "-subj", "/CN=localhost", "-addext",
        f"subjectAltName=DNS:localhost,IP:{ORIGIN}", "-keyout", key, "-out", cert)
    dest = serve(stack, HOST, cert, key)
    port = serve(stack, ORIGIN, cert, key)
    os.environ["SELFTEST_URL"] = f"https://{ORIGIN}:{port}/generate_204"
    os.environ["CURL_CA_BUNDLE"] = str(cert)
    config = primary(xray, dest)
    upgrade.save(upgrade.BASE, json.dumps(config))
    path = "/" + secrets.token_hex(8) + "/"
    # First issue the original device profile, then add another device using a
    # separate config on disk. Both exports must work once the new services start.
    original = work / "initial"
    original.mkdir()
    first = upgrade.prepare(original, config, upgrade.ids(config), path, sing_box, xray, listen=HOST)
    template = upgrade.base_profile(USER, HOST, upgrade.OUTPUT)
    saved = profiles.render(template, transports.nodes(first, USER, HOST), path)
    upgrade.ACTIVE = original
    device = upgrade.add_device(config, "")
    staged_base = work / "next.json"
    upgrade.save(staged_base, json.dumps(config))
    run(xray, "run", "-test", "-config", staged_base)
    issued = upgrade.base_profile(device, HOST, upgrade.OUTPUT, staged_base)
    stage = work / "staged"
    stage.mkdir()
    state = upgrade.prepare(stage, config, upgrade.ids(config), path, sing_box, xray, listen=HOST)
    # No systemd in this namespace. Point the same TLS configuration at its
    # actual files rather than at the dynamic unit's credential directory.
    transport = stage / "transport.json"
    upgrade.save(transport, json.dumps(transports.make_config(state, stage, listen=HOST)))
    if saved != profiles.render(template, transports.nodes(state, USER, HOST), path):
        raise ValueError("adding a device changed the original credentials")
    old_profile = work / "existing.yaml"
    upgrade.save(old_profile, saved["ALL.yaml"])
    files = profiles.render(issued, transports.nodes(state, device, HOST), path)
    combined = work / "ALL.yaml"
    upgrade.save(combined, files["ALL.yaml"])
    nodes = yaml.safe_load(files["ALL.yaml"])["proxies"]
    checked = work / "syntax"
    checked.mkdir()
    run(mihomo, "-t", "-d", checked, "-f", combined)
    kinds = sorted(n["network"] if n["type"] == "vless" else n["type"] for n in nodes)
    if kinds != ["anytls", "grpc", "hysteria2", "ss", "tcp", "tcp", "tuic", "xhttp"]:
        raise ValueError("incomplete profile")
    tcp = [n for n in nodes if n["type"] == "vless" and n["network"] == "tcp"]
    if sum(bool(n["reality-opts"].get("support-x25519mlkem768")) for n in tcp) != 1:
        raise ValueError("missing independent TCP compatibility variant")
    for node in nodes:
        if node["type"] in ("hysteria2", "tuic", "anytls") and not node.get("fingerprint"):
            raise ValueError("missing certificate pin")
        single = work / "single.yaml"
        upgrade.save(single, files[node["name"] + ".yaml"])
        standalone = yaml.safe_load(single.read_text())
        if standalone["proxies"] != [node]:
            raise ValueError("inconsistent single profile")
        run(mihomo, "-t", "-d", checked, "-f", single)
    print("8 standalone and 1 combined profile: syntax PASS", flush=True)
    procs = []
    for args in ((xray, "run", "-config", staged_base),
                 (xray, "run", "-config", stage / "xhttp.json"),
                 (sing_box, "run", "-c", transport)):
        proc = subprocess.Popen(args, cwd=work, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stack.callback(stop, proc)
        procs.append(proc)
    time.sleep(2)
    if any(p.poll() is not None for p in procs):
        raise RuntimeError("service startup")
    print("Previous device, original profile", flush=True)
    subprocess.run([sys.executable, "-B", HERE / "mihomo_lab.py", old_profile, mihomo],
                   check=True, timeout=150)
    print("New device, automatic name", flush=True)
    return subprocess.run([sys.executable, "-B", HERE / "mihomo_lab.py", combined, mihomo,
                           "--pins"], timeout=150).returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("xray", "sing_box", "mihomo"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    if os.environ.get("SVOY_LAB_PARENT_NS") is None:
        os.environ["SVOY_LAB_PARENT_NS"] = os.readlink("/proc/self/ns/net")
        os.execvp("unshare", ["unshare", "-Urn", sys.executable, "-B", *sys.argv])
    if (os.readlink("/proc/self/ns/net") == os.environ["SVOY_LAB_PARENT_NS"]
            or socket.if_nameindex() != [(1, "lo")]):
        raise RuntimeError("isolated namespace required")
    os.umask(0o077)
    run("ip", "link", "set", "lo", "up")
    run("ip", "addr", "add", ORIGIN + "/32", "dev", "lo")
    with tempfile.TemporaryDirectory(prefix="svoy-local-") as d, ExitStack() as stack:
        return bundle(Path(d), stack, args.xray.resolve(strict=True), args.sing_box.resolve(strict=True),
                      args.mihomo.resolve(strict=True))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        # Never emit secrets, profiles or full third-party parser diagnostics.
        print("FAIL: local VPN lab (%s)" % type(exc).__name__, file=sys.stderr)
        sys.exit(1)
