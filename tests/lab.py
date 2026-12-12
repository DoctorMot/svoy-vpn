#!/usr/bin/env python3
"""Offline integration test of all eight proxies on Linux, without systemd.

python3 tests/lab.py /path/to/xray /path/to/sing-box /path/to/mihomo
Requires unshare -Urn, iproute2, OpenSSL, bash, curl and PyYAML.
All credentials are synthetic and removed when the test exits.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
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
    simultaneous = None

    def setup(self):
        self.request.settimeout(2)
        super().setup()

    def do_GET(self):
        if self.path == "/download":
            if self.simultaneous is not None:
                self.simultaneous.wait(timeout=7)
            body = bytes(range(256)) * 256
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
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


def udp_delivered(port):
    """Observe the destination itself. A timeout at the client cannot prove privacy."""
    with socket.socket(type=socket.SOCK_DGRAM) as target, socket.socket(type=socket.SOCK_DGRAM) as sender:
        target.bind((ORIGIN, 0))
        target.settimeout(2)
        sender.bind((HOST, 0))
        with socket.create_connection((HOST, port), timeout=3) as control:
            control.sendall(b"\x05\x01\x00")
            if control.recv(2, socket.MSG_WAITALL) != b"\x05\x00":
                raise RuntimeError("SOCKS negotiation")
            # SOCKS5 UDP ASSOCIATE, with the sender's IPv4 address and port.
            control.sendall(b"\x05\x03\x00\x01" + socket.inet_aton(HOST)
                            + sender.getsockname()[1].to_bytes(2, "big"))
            reply = control.recv(10, socket.MSG_WAITALL)
            if len(reply) != 10 or reply[:4] != b"\x05\x00\x00\x01":
                raise RuntimeError("SOCKS UDP associate")
            payload = secrets.token_bytes(32)
            packet = (b"\x00\x00\x00\x01" + socket.inet_aton(ORIGIN)
                      + target.getsockname()[1].to_bytes(2, "big") + payload)
            sender.sendto(packet, (HOST, int.from_bytes(reply[-2:], "big")))
            try:
                received = target.recv(256)
            except socket.timeout:
                return False
            if received != payload:
                raise RuntimeError("unexpected datagram")
            return True


def check_udp(files, mihomo):
    """Use real rules and groups. Dedicated listeners in mihomo_lab bypass routing."""
    from mihomo_lab import probe, wait_ready
    port = 17892  # Only this test runs in the isolated network namespace.
    url = os.environ["SELFTEST_URL"]
    ca = os.environ["CURL_CA_BUNDLE"]
    env = {"PATH": os.environ["PATH"], "SSL_CERT_FILE": ca}
    for profile, mode, choice, expected in [
        ("ALL", "rule", "HY2-443", True),
        ("ALL", "rule", "SS-8388", False),
        ("SS-8388", "rule", "SS-8388", False),
        ("SS-8388", "global", "SS-8388", False),
        ("ALL", "rule", "DIRECT", True),
    ]:
        config = yaml.safe_load(files[profile + ".yaml"])
        config.update({"mode": mode, "mixed-port": port})
        for group in config["proxy-groups"]:
            if group["name"] == "PROXY":
                # Set the initial selection without enabling an external controller.
                group["proxies"].remove(choice)
                group["proxies"].insert(0, choice)
            if group["type"] == "fallback":
                group["url"] = url
        with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
            core = subprocess.Popen([mihomo, "-d", work, "-f", "-"], cwd=work, env=env,
                                    stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
            stack.callback(stop, core)
            with core.stdin:
                core.stdin.write(json.dumps(config).encode())
            wait_ready(core, [("mixed", port, False)])
            if (probe(url, ca, env, port) != (0, True) or udp_delivered(port) != expected
                    or core.poll() is not None):
                raise RuntimeError("UDP routing")
            print(profile, mode, choice, "HTTPS-204 and UDP",
                  "delivered" if expected else "blocked", "PASS", flush=True)


def check_shared(work, mihomo, personal, family):
    """Ten independent clients, two shared exports. No response until all ten arrive."""
    from mihomo_lab import download, make_config, read_nodes, wait_ready
    groups = [read_nodes(file) for file in (personal, family)]
    labels = [node["name"] for node in groups[0]]
    if len(labels) != 8 or [n["name"] for n in groups[1]] != labels:
        raise RuntimeError("unexpected shared profile")
    url = os.environ["SELFTEST_URL"]
    ca = os.environ["CURL_CA_BUNDLE"]
    env = {"PATH": os.environ["PATH"], "SSL_CERT_FILE": ca, "GOMAXPROCS": "2"}
    with ExitStack() as stack:
        clients = []
        for index in range(10):
            directory = work / f"shared-{index}"
            directory.mkdir()
            config, listeners = make_config(groups[0 if index < 4 else 1], False)
            core = subprocess.Popen([mihomo, "-d", directory, "-f", "-"], cwd=directory, env=env,
                                    stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            stack.callback(stop, core)
            with core.stdin:
                core.stdin.write(json.dumps(config).encode())
            wait_ready(core, listeners)
            clients.append(listeners)
        time.sleep(0.5)
        with ThreadPoolExecutor(max_workers=10) as pool:
            for i, label in enumerate(labels):
                Origin.simultaneous = threading.Barrier(10)
                try:
                    results = [pool.submit(download, url, ca, env, c[i][1]) for c in clients]
                    if not all(task.result() for task in results):
                        raise RuntimeError("simultaneous download failed")
                    print(f"Shared {label}: 4 + 6 simultaneous HTTPS downloads, 64 KiB each PASS", flush=True)
                finally:
                    Origin.simultaneous = None


def bundle(work, stack, xray, sing_box, mihomo, shared=False):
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
    # Exercise the exact CLI exports against the template emitted by server/vpn.
    import shutil
    import awg
    peers = awg.build(upgrade.ids(config)) if shutil.which("awg") else None
    targets = [(["h2"], ["HY2-443"]), (["h2", "vls"], ["HY2-443", "VLESS-443"])]
    targets.append((["no", "awg"], [n["name"] for n in nodes]))
    if peers:
        targets += [(["awg"], ["AWG-51820"]), (["h2", "awg"], ["HY2-443", "AWG-51820"]),
                    ([], [n["name"] for n in nodes[:4]] + ["AWG-51820"] + [n["name"] for n in nodes[4:]])]
    for choice, expected in targets:
        packet = upgrade.render(issued, state, device, HOST, path, peers, choice)
        if [n["name"] for n in yaml.safe_load(packet["ALL.yaml"])["proxies"]] != expected:
            raise ValueError("unrequested nodes")
        upgrade.export(packet, HOST, choice)
        outputs = (upgrade.OUTPUT / ("v2-" + device)).glob("*.yaml")
        result = next(f for f in outputs if f.read_text() == packet["ALL.yaml"])
        run(mihomo, "-t", "-d", checked, "-f", result)
    print(f"{len(targets)} SSH exports passed the Mihomo parser", flush=True)
    kinds = sorted(n["network"] if n["type"] == "vless" else n["type"] for n in nodes)
    if kinds != ["anytls", "grpc", "hysteria2", "ss", "tcp", "tcp", "tuic", "xhttp"]:
        raise ValueError("incomplete profile")
    tcp = [n for n in nodes if n["type"] == "vless" and n["network"] == "tcp"]
    if sum(bool(n["reality-opts"].get("support-x25519mlkem768")) for n in tcp) != 1:
        raise ValueError("missing independent TCP compatibility variant")
    grpc = next(n for n in nodes if n.get("network") == "grpc")
    link = next(line for line in files["links.txt"].splitlines() if "type=grpc" in line)
    if not grpc["reality-opts"].get("support-x25519mlkem768") or "support-x25519mlkem768=true" not in link:
        raise ValueError("gRPC export mismatch")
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
    if shared:
        for name, base in ((USER, template), (device, issued)):
            choice = ["no", "awg"]
            packet = upgrade.render(base, state, name, HOST, path, peers, choice)
            upgrade.export(packet, HOST, choice)
        check_shared(work, mihomo, *(upgrade.OUTPUT / ("v2-" + n) / "NO-AWG.yaml" for n in (USER, device)))
    check_udp(files, mihomo)
    print("Previous device, original profile", flush=True)
    subprocess.run([sys.executable, "-B", HERE / "mihomo_lab.py", old_profile, mihomo, "--download"],
                   check=True, timeout=150)
    print("New device, automatic name", flush=True)
    return subprocess.run([sys.executable, "-B", HERE / "mihomo_lab.py", combined, mihomo,
                           "--pins", "--download"], timeout=150).returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shared", action="store_true", help="also run ten simultaneous clients")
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
                      args.mihomo.resolve(strict=True), args.shared)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        # Never emit secrets, profiles or full third-party parser diagnostics.
        print("FAIL: local VPN lab (%s)" % type(exc).__name__, file=sys.stderr)
        sys.exit(1)
