#!/usr/bin/env python3
"""Smoke-test exported nodes against already running loopback services.

Run in a network namespace with only lo. Requires PyYAML, curl, SELFTEST_URL
(HTTPS origin returning 204) and CURL_CA_BUNDLE (test CA file).
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from urllib.parse import urlsplit, urljoin

import yaml


def require_loopback(host, origin=False):
    # The isolated bundle lab maps TEST-NET-3 onto lo so that production
    # egress rules can still reject 127.0.0.1 and other private networks.
    if origin and host == "203.0.113.1" and socket.if_nameindex() == [(1, "lo")]:
        return
    address = ipaddress.ip_address(host)
    if address.version != 4 or not address.is_loopback:
        raise ValueError("non-local address")


def read_nodes(path):
    nodes = yaml.safe_load(path.read_text(encoding="utf-8-sig"))["proxies"]
    if not isinstance(nodes, list) or not nodes:
        raise ValueError("no nodes")
    for node in nodes:
        require_loopback(node["server"])
        if node["type"] not in ("vless", "tuic", "hysteria2", "anytls", "ss"):
            raise ValueError("unexpected protocol")
        if node["type"] == "vless" and node["network"] not in ("tcp", "grpc", "xhttp"):
            raise ValueError("unexpected transport")
        if any(k in node for k in ("dialer-proxy", "plugin", "realm-opts")):
            raise ValueError("unexpected external settings")
        if "download-settings" in node.get("xhttp-opts", {}):
            raise ValueError("unexpected secondary address")
    return nodes


def make_config(nodes, pins):
    # As in check.ps1, give every proxy a dedicated HTTP listener. No AUTO
    # health checks, inherited rules, DNS, TUN, controllers or subscriptions.
    config = {"mode": "rule", "ipv6": False, "log-level": "silent",
              "listeners": [], "proxies": [], "rules": ["MATCH,REJECT"]}
    tests = []
    with ExitStack() as stack:
        for index, node in enumerate(nodes, 1):
            label = node["network"] if node["type"] == "vless" else node["type"]
            for negative in ([False, True] if pins and node.get("fingerprint") else [False]):
                sock = stack.enter_context(socket.socket())
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
                name = "probe-%d" % port
                proxy = dict(node, name=name)
                if negative:
                    pin = proxy["fingerprint"]
                    proxy["fingerprint"] = ("1" if pin.startswith("0") else "0") + pin[1:]
                config["proxies"].append(proxy)
                config["listeners"].append(dict(name="http-%d" % port, type="http",
                                                listen="127.0.0.1", port=port, proxy=name))
                tests.append(("%d/%s" % (index, label), port, negative))
    return config, tests


def probe(url, ca, env, port=None):
    args = ["curl", "-q", "--silent", "--max-time", "9", "--cacert", str(ca),
            "--output", os.devnull, "--write-out", "%{http_code}"]
    if port:
        args += ["--proxy", "http://127.0.0.1:%d" % port, "--noproxy", ""]
    else:
        args += ["--noproxy", "*"]
    result = subprocess.run(args + [url], env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=12)
    return result.returncode, result.stdout == b"204"


def download(url, ca, env, port):
    result = subprocess.run(["curl", "-q", "--silent", "--max-time", "9", "--cacert", str(ca),
                             "--max-filesize", "65536", "--proxy", "http://127.0.0.1:%d" % port,
                             "--noproxy", "", "--write-out", "%{http_code}", urljoin(url, "/download")],
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=12)
    return result.returncode == 0 and result.stdout == bytes(range(256)) * 256 + b"200"


def wait_ready(core, tests):
    deadline = time.monotonic() + 3
    for _, port, _ in tests:
        while core.poll() is None and time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), 0.2):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            raise RuntimeError("listener unavailable")


def run(args):
    url = os.environ["SELFTEST_URL"]
    origin = urlsplit(url)
    if origin.scheme != "https" or origin.username is not None:
        raise ValueError("expected loopback HTTPS")
    require_loopback(origin.hostname, origin=True)
    ca = Path(os.environ["CURL_CA_BUNDLE"]).resolve(strict=True)
    binary = args.mihomo.resolve(strict=True)
    config, tests = make_config(read_nodes(args.profile), args.pins)
    # Pass a small environment and never expose profiles or logs in stdout.
    env = {"PATH": os.environ["PATH"], "SSL_CERT_FILE": str(ca)}
    if probe(url, ca, env) != (0, True):
        print("FAIL: local HTTPS origin did not return 204", file=sys.stderr)
        return 1
    passed = True
    with tempfile.TemporaryDirectory(prefix="mihomo-test-") as work:
        core = subprocess.Popen([str(binary), "-d", work, "-f", "-"], cwd=work,
                                env=env, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        try:
            with core.stdin:
                core.stdin.write(json.dumps(config).encode())
            wait_ready(core, tests)
            for number in range(1, args.repeat + 1):
                for label, port, negative in tests:
                    if core.poll() is not None:
                        raise RuntimeError("Mihomo exited")
                    code, success = probe(url, ca, env, port)
                    ok = (code != 0 and not success) if negative else (code == 0 and success)
                    kind = "negative-pin" if negative else "HTTPS-204"
                    if args.download and not negative:
                        ok = ok and download(url, ca, env, port)
                        kind += "+64KiB"
                    passed &= ok and core.poll() is None
                    print(number, label, kind, "PASS" if ok else "FAIL", "curl=%d" % code)
        finally:
            if core.poll() is None:
                core.kill()
            core.wait()
    return 0 if passed else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", type=Path)
    parser.add_argument("mihomo", type=Path)
    parser.add_argument("--repeat", type=int, choices=range(1, 11), default=1)
    parser.add_argument("--download", action="store_true", help="compare all bytes of the synthetic 64 KiB response")
    parser.add_argument("--pins", action="store_true", help="also test modified certificate pins")
    try:
        sys.exit(run(parser.parse_args()))
    except Exception as exc:
        # YAML errors can include entire source lines, including credentials.
        print("FAIL: check local fixture, dependencies and input (%s)" % type(exc).__name__,
              file=sys.stderr)
        sys.exit(1)
