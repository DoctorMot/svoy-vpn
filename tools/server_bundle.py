#!/usr/bin/env python3
"""Build the SSH-only update. Only explicitly named sources enter the tarball."""
import argparse
import gzip
import hashlib
import io
from pathlib import Path
import re
import tarfile


ROOT = Path(__file__).resolve().parents[1]
FILES = ("vpn", "profiles.py", "transports.py", "awg.py", "upgrade.py", "update-server.py")


def manifest(sources):
    return "".join(f"{hashlib.sha256(sources[name]).hexdigest()}  {name}\n" for name in FILES).encode("ascii")


def build(output, root=ROOT):
    version = (root / "VERSION").read_text(encoding="ascii").strip()
    if not re.fullmatch(r"2\.\d+\.\d+", version):
        raise ValueError("Нужен номер версии 2.x.y.")
    sources = {}
    for name in FILES:
        src = root / "server" / name
        if src.is_symlink() or not src.is_file():
            raise ValueError(f"Проверь исходный файл server/{name}.")
        data = src.read_bytes().replace(b"\r\n", b"\n")
        if name.endswith(".py"):
            compile(data, name, "exec")
        sources[name] = data
    match = re.search(rb"^VPN_VERSION=(\S+)", sources["vpn"], re.M)
    if not match or match[1].decode("ascii") != version:
        raise ValueError("Версия server/vpn отличается от VERSION.")
    sources["SHA256SUMS"] = manifest(sources)
    stream = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as archive:
            for name, data in sources.items():
                item = tarfile.TarInfo(f"svoy-vpn-server-{version}/{name}")
                item.size = len(data)
                item.mode = 0o755 if name == "vpn" else 0o644
                archive.addfile(item, io.BytesIO(data))
    result = stream.getvalue()
    output.write_bytes(result)
    return hashlib.sha256(result).hexdigest()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="Path to the resulting .tar.gz")
    path = parser.parse_args().output
    print(f"{build(path)}  {path.name}")
