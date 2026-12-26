"""Assemble the Kallima miner archive with the measured Linux x86-64 native tools."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile

ROOT = Path(__file__).resolve().parent
MODULES = ("client", "paced_worker", "policy32", "session", "timed_ranges", "worker_room")


def build(native, output):
    files = {}
    for name, pin in json.loads((ROOT / "native/inputs.json").read_text()).items():
        body = (native / name).read_bytes()
        if hashlib.sha256(body).hexdigest() != pin:
            raise ValueError("unexpected native tool")
        files["app/" + name] = body
    for path in ["app/" + module + ".py" for module in MODULES] + ["app/notices/RandomX.txt", "app/notices/solver.txt"]:
        files[path] = (ROOT / "participant" / path).read_bytes()
    manifest = {"name": "kallima-miner", "network": "KallimaV2", "version": 1,
                "files": {path: hashlib.sha256(body).hexdigest() for path, body in files.items()}}
    files["files.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    for path in ("README.md", "install.py"):
        files[path] = (ROOT / "participant" / path).read_bytes()
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, filename="", mode="wb", compresslevel=9, mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
            for path, body in sorted(files.items()):
                entry = tarfile.TarInfo("kallima-miner/" + path)
                entry.mode = 0o444 if Path(path).suffix else 0o555
                entry.size = len(body)
                archive.addfile(entry, io.BytesIO(body))
    with output.open("xb") as handle:
        handle.write(buffer.getvalue())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path, help="directory with check-recipient and hot-search")
    parser.add_argument("output", type=Path, help="new archive path")
    options = parser.parse_args()
    try:
        build(options.native, options.output)
    except (OSError, ValueError):
        raise SystemExit("Could not package miner. Check the native inputs and output location.") from None
