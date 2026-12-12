#!/usr/bin/env python3
"""Offline AmneziaWG / Mihomo integration test. Run python3 -IB tests/awg_lab.py.

Requires Linux with user/network/mount namespaces, /dev/net/tun, unshare,
ip, mount, awg, amneziawg-go, nft and mihomo on PATH. Synthetic keys only.
The first HTTP origin is inside the isolated tunnel. On Python 3.12+ a second
namespace with no default route acts as the upstream. Only the isolated test
network ever receives rules or per-interface forwarding settings.
"""
import contextlib
import http.client
import http.server
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time


PAYLOAD = bytes(range(256)) * 256
ADDRESS = "10.77.62.1"
EGRESS = "203.0.113.1"
UPSTREAM = "203.0.113.2"


def namespaces():
    return ",".join(str(os.stat("/proc/self/ns/" + ns).st_ino) for ns in ("net", "mnt"))


def start():
    if len(sys.argv) == 1:
        return subprocess.call([
            "unshare", "--user", "--map-root-user", "--net", "--mount",
            "--propagation", "private", "--pid", "--fork", "--kill-child",
            sys.executable, "-IB", str(Path(__file__).resolve()), "--inside", namespaces(),
        ])
    if (len(sys.argv) != 3 or sys.argv[1] != "--inside" or os.getpid() != 1
            or socket.if_nameindex() != [(1, "lo")]
            or any(a == b for a, b in zip(namespaces().split(","), sys.argv[2].split(",")))
            or Path("/var/run").resolve() != Path("/run")):
        raise RuntimeError("Start the lab without arguments in a standard Linux environment")
    os.umask(0o077)
    subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=0755,nosuid,nodev", "tmpfs", "/run"],
                   check=True)
    os.environ["TMPDIR"] = "/run"
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    with tempfile.TemporaryDirectory(dir="/run") as scratch:
        os.chdir(scratch)
        run_lab()
    return 0


class Origin(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.sources.append(self.client_address[0])
        self.send_response(200)
        self.send_header("Content-Length", str(len(PAYLOAD)))
        self.send_header("X-Tunnel-Source", self.client_address[0])
        self.end_headers()
        self.wfile.write(PAYLOAD)


@contextlib.contextmanager
def serve(origin):
    with origin:
        origin.sources = []
        worker = threading.Thread(target=origin.serve_forever, daemon=True)
        worker.start()
        try:
            yield origin
        finally:
            origin.shutdown()
            worker.join()


def upstream(awg):
    # Use a private veth pair in TEST-NET-3, with no other uplink in either
    # namespace. Without a working masquerade the origin cannot reply.
    def ip(*args):
        subprocess.run(["ip", *args], check=True)

    ip("netns", "add", "origin")
    ip("link", "add", "eth0", "type", "veth", "peer", "name", "peer0", "netns", "origin")
    ip("addr", "add", EGRESS + "/30", "dev", "eth0")
    ip("link", "set", "eth0", "up")
    ip("-n", "origin", "addr", "add", UPSTREAM + "/30", "dev", "peer0")
    ip("-n", "origin", "link", "set", "peer0", "up")
    subprocess.run(["nft", "-f", "-"], input=awg.rules("eth0"), text=True, check=True)
    for interface in (awg.IFACE, "eth0"):
        awg.forwarding(interface).write_text("1\n")
    # The listening socket stays associated with its creating namespace.
    with open("/proc/self/ns/net", "rb") as here, open("/run/netns/origin", "rb") as there:
        os.setns(there.fileno(), os.CLONE_NEWNET)
        try:
            return http.server.ThreadingHTTPServer((UPSTREAM, 0), Origin)
        finally:
            os.setns(here.fileno(), os.CLONE_NEWNET)


@contextlib.contextmanager
def daemon(command, config=None):
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as proc:
        try:
            with proc.stdin:
                if config is not None:
                    proc.stdin.write(json.dumps(config).encode())
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()


def wait_for(proc, predicate, name):
    deadline = time.monotonic() + 5
    while proc.poll() is None and time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise RuntimeError(f"{name} did not start")


def verify(node, origin, denied=False, source=None):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    config = {"mode": "rule", "log-level": "silent", "ipv6": False, "proxies": [node],
              "listeners": [{"name": "probe", "type": "http", "listen": "127.0.0.1",
                             "port": port, "proxy": node["name"]}],
              "rules": ["MATCH,REJECT"]}

    def listening():
        with socket.socket() as probe:
            probe.settimeout(0.2)
            return not probe.connect_ex(("127.0.0.1", port))

    with daemon(["mihomo", "-d", os.getcwd(), "-f", "-"], config) as client:
        wait_for(client, listening, "Mihomo")
        # The HTTP listener starts a little before the initial proxy provider.
        # A request during provider setup can get an immediate HTTP 502.
        time.sleep(0.4)
        before = len(origin.sources)
        with contextlib.closing(http.client.HTTPConnection(
                "127.0.0.1", port, timeout=3 if denied else 9)) as httpc:
            httpc.request("GET", f"http://{origin.server_address[0]}:{origin.server_port}/")
            try:
                response = httpc.getresponse()
            except (http.client.RemoteDisconnected, ConnectionResetError, TimeoutError):
                if not denied:
                    raise
                response = None
            if denied:
                if (client.poll() is not None or len(origin.sources) != before
                        or (response is not None and response.status < 400)):
                    raise RuntimeError("Expected denied connection")
            elif (response.status != 200 or response.getheader("X-Tunnel-Source") != (source or node["ip"])
                  or response.read() != PAYLOAD):
                raise RuntimeError(f"Unexpected HTTP status {response.status}, "
                                   f"source {response.getheader('X-Tunnel-Source')}, expected {source or node['ip']}")


def run_lab():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
    import awg

    subprocess.run(["nft", "--check", "-f", "-"], input=awg.rules("eth0"), text=True, check=True)
    print("PASS nftables syntax", flush=True)
    users = {"mama": "uuid1", "papa": "uuid2"}
    state = awg.build(users)
    with daemon(["amneziawg-go", "-f", awg.IFACE]) as tunnel:
        control = Path("/run/amneziawg") / (awg.IFACE + ".sock")
        wait_for(tunnel, control.exists, "amneziawg-go")
        awg.sync(state)
        subprocess.run(["ip", "addr", "add", ADDRESS + "/24", "dev", awg.IFACE], check=True)
        subprocess.run(["ip", "link", "set", awg.IFACE, "mtu", "1280", "up"], check=True)
        with serve(http.server.ThreadingHTTPServer((ADDRESS, 0), Origin)) as origin:
            nodes = {name: awg.node(state, name, "127.0.0.1") for name in users}
            for name, node in nodes.items():
                verify(node, origin)
                print(f"PASS {name} HTTP 64 KiB through Mihomo / AmneziaWG", flush=True)
            awg.sync(awg.build({"papa": users["papa"]}, old=state))
            verify(nodes["mama"], origin, denied=True)
            verify(nodes["papa"], origin)
            print("PASS revoked profile denied, remaining profile unchanged", flush=True)
            if hasattr(os, "setns"):
                with serve(upstream(awg)) as remote:
                    verify(nodes["papa"], origin, denied=True)
                    verify(nodes["papa"], remote, source=EGRESS)
                    print("PASS local services blocked, HTTP 64 KiB over isolated NAT", flush=True)
            else:
                print("SKIP forwarded HTTP requires Python 3.12+")


if __name__ == "__main__":
    sys.exit(start())
