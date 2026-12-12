"""Standalone and combined Mihomo profiles for the private server."""
import copy
import json
import re
from urllib.parse import quote, urlencode

XPORT = 2053


def xhttp_config(config, names, path, listen="0.0.0.0"):
    # Own Xray process, separate log policy. Never edit the main config.
    source = next(i for i in config["inbounds"] if i.get("protocol") == "vless"
                  and i.get("streamSettings", {}).get("network", "tcp") in ("tcp", "raw")
                  and i["streamSettings"].get("security") == "reality")
    users = [{"email": u["email"], "id": u["id"], "flow": ""}
             for u in source["settings"]["clients"] if u.get("email") in names]
    if not users or len(users) != len(names):
        raise ValueError("No matching Xray users")
    stream = {"network": "xhttp", "security": "reality",
              "realitySettings": copy.deepcopy(source["streamSettings"]["realitySettings"]),
              "xhttpSettings": {"path": path, "mode": "stream-one"}}
    inbound = {"listen": listen, "port": XPORT, "protocol": "vless", "tag": "vless-xhttp",
               "settings": {"decryption": "none", "clients": users}, "streamSettings": stream,
               "sniffing": source.get("sniffing", {"enabled": True, "destOverride": ["http", "tls"],
                                                   "routeOnly": True})}
    # Use an explicit egress policy even on older installations.
    private = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
               "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15",
               "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "fc00::/7",
               "fe80::/10", "ff00::/8", "64:ff9b::/96"]
    return {"log": {"loglevel": "warning", "access": "none"}, "inbounds": [inbound],
            "outbounds": [{"tag": "direct", "protocol": "freedom",
                           "settings": {"domainStrategy": "UseIP"}},
                          {"tag": "block", "protocol": "blackhole"}],
            "routing": {"domainStrategy": "IPOnDemand", "rules": [
                {"type": "field", "ip": private, "outboundTag": "block"},
                {"type": "field", "protocol": ["bittorrent"], "outboundTag": "block"}]}}


def read_vless(block):
    """Parse only the fixed VLESS records produced by our own vpn yaml."""
    values = dict(re.findall(r'^    (?:  )?([\w-]+): "?([\w./-]*)"?$', block, re.M))
    node = {"name": block.splitlines()[0].split(": ", 1)[1], "type": "vless",
            "server": values["server"], "port": int(values["port"]), "uuid": values["uuid"],
            "network": values["network"], "tls": True, "udp": True,
            "servername": values["servername"], "client-fingerprint": "chrome",
            "reality-opts": {"public-key": values["public-key"], "short-id": values["short-id"]}}
    if values.get("support-x25519mlkem768") == "true":
        node["reality-opts"]["support-x25519mlkem768"] = True
    if node["network"] == "grpc":
        node["grpc-opts"] = {"grpc-service-name": values["grpc-service-name"]}
    else:
        node["flow"] = values["flow"]
    return node


def links(nodes):
    # Only formats which can carry all authentication data and cert verification.
    result = []
    for node in nodes:
        kind = node["type"]
        server = f'{node["server"]}:{node["port"]}'
        label = quote(node["name"], safe="")
        if kind == "vless":
            opts = node["reality-opts"]
            q = {"encryption": "none", "security": "reality", "sni": node["servername"],
                 "fp": "chrome", "pbk": opts["public-key"], "sid": opts["short-id"],
                 "type": node["network"]}
            if node.get("flow"):
                q["flow"] = node["flow"]
            if "grpc-opts" in node:
                q.update(serviceName=node["grpc-opts"]["grpc-service-name"], mode="gun")
            if "xhttp-opts" in node:
                q.update(node["xhttp-opts"])
            if opts.get("support-x25519mlkem768"):
                q["support-x25519mlkem768"] = "true"
            result.append(f'vless://{node["uuid"]}@{server}?{urlencode(q)}#{label}')
        elif kind == "ss":
            method = quote(node["cipher"], safe="")
            password = quote(node["password"], safe="")
            result.append(f"ss://{method}:{password}@{server}#{label}")
    return "\n".join(result) + "\n"


def render(template, extra, path):
    """Use the existing DNS, split routing, IP exclusions and key from vpn yaml."""
    before, rest = template.split("\nproxies:\n", 1)
    entries, rest = rest.split("\nproxy-groups:\n", 1)
    _, rules = rest.split("\nrules:\n", 1)
    # Mihomo skips MATCH,PROXY for UDP when the selected node is TCP-only.
    # Without a final rule, unmatched packets leave through DIRECT.
    rules = rules.rstrip("\n") + "\n  - MATCH,REJECT\n"
    records = re.findall(r"^  - name: .+?(?=^  - name: |\Z)", entries, re.M | re.S)
    regular = [read_vless(record) for record in records]
    first = next(node for node in regular if node["name"].startswith("VLESS-"))
    hybrid = copy.deepcopy(first)
    hybrid["name"] += "-MLKEM"
    hybrid["reality-opts"]["support-x25519mlkem768"] = True
    xhttp = copy.deepcopy(hybrid)
    xhttp.pop("flow")
    xhttp.update(name=f"XHTTP-{XPORT}", port=XPORT, network="xhttp")
    xhttp["xhttp-opts"] = {"path": path, "mode": "stream-one"}
    additions = list(extra) + [xhttp, hybrid]
    nodes = additions + regular
    blocks = ["  - " + json.dumps(n, separators=(",", ":")) for n in additions]
    blocks += [record.rstrip() for record in records]
    names = [n["name"] for n in nodes]
    if len(set(names)) != len(names) or any(not re.fullmatch(r"[A-Za-z0-9_.-]+", n) for n in names):
        raise ValueError("Invalid node labels")

    def profile(indexes):
        labels = ", ".join(names[i] for i in indexes)
        data = "\n".join(blocks[i] for i in indexes)
        multiple = len(indexes) > 1
        order = "AUTO, " + labels if multiple else labels + ", AUTO"
        group = ("    type: fallback\n    proxies: [" + labels + "]\n"
                 "    url: https://cp.cloudflare.com/generate_204\n    interval: 60"
                 if multiple else "    type: select\n    proxies: [" + labels + "]")
        return (before + "\nproxies:\n" + data + "\n\nproxy-groups:\n"
                "  - name: PROXY\n    type: select\n    proxies: [" + order + ", DIRECT]\n"
                "  - name: AUTO\n" + group + "\n"
                "  - name: GLOBAL\n    type: select\n    proxies: [PROXY, " +
                order + ", DIRECT]\n\nrules:\n" + rules)

    files = {"ALL.yaml": profile(range(len(nodes))), "links.txt": links(nodes)}
    files.update({name + ".yaml": profile([i]) for i, name in enumerate(names)})
    return files
