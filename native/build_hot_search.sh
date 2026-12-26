#!/bin/sh
# Use a fresh Linux x86-64 environment. Mount the native directory at /src,
# the pinned RandomX source at /randomx, and an empty writable directory at /out.
set -eu
cd /tmp
mkdir candidate
python3 -IB - <<'PYTHON'
import hashlib, json
from pathlib import Path
spec = json.loads(Path("/src/randomx.json").read_bytes())
for name, expected in spec["sha256"].items():
    body = (Path("/randomx") / name).read_bytes()
    if hashlib.sha256(body).hexdigest() != expected:
        raise SystemExit("RandomX source differs")
    target = Path("/tmp/candidate") / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(body)
PYTHON
flags="-ffile-prefix-map=/tmp/= -ffile-prefix-map=/src/= -fdebug-prefix-map=/tmp/= -fdebug-prefix-map=/src/= -ffunction-sections -fdata-sections -g0"
cmake -S candidate -B build -DARCH=default -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DBUILD_SHARED_LIBS=OFF -DCMAKE_CXX_FLAGS="$flags" -DCMAKE_C_FLAGS="$flags"
cmake --build build --target randomx -j2
clang++ -std=c++17 -O2 $flags -fstack-protector-strong -D_FORTIFY_SOURCE=2 -I/tmp/candidate/src /src/hot_search.cpp /tmp/build/librandomx.a -Wl,-z,noexecstack,-z,relro,-z,now,--build-id=none,--gc-sections -lcrypto -lpthread -o cpu
strip --strip-all --remove-section=.comment cpu
install -m0555 cpu /out/hot-search
sha256sum /out/hot-search
