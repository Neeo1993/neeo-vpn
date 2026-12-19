"""Prepare the pinned Windows runtime. No downloads on the user's device."""
import gzip
import hashlib
import io
import os
from pathlib import Path
import sys
import urllib.request
import zipfile

VERSION = "v1.0.9"
ROOT = f"zapret2-{VERSION}"
URL = f"https://github.com/bol-van/zapret2/releases/download/{VERSION}/{ROOT}.zip"
SHA256 = "e0c9bcc6044e285717bab15a2d32f9cb2ea1c266f51bcea03277d6509e47789f"
assets = Path("installer/windows/assets")
archive = os.getenv("NEEO_ZAPRET_ARCHIVE")
if archive:
    data = Path(archive).read_bytes()
else:
    with urllib.request.urlopen(URL, timeout=90) as response:
        data = response.read()
if hashlib.sha256(data).hexdigest() != SHA256:
    raise SystemExit("Unexpected zapret2 archive checksum")

files = {"neeo-probe-0.exe": Path(sys.argv[1]).read_bytes()}
with zipfile.ZipFile(io.BytesIO(data)) as z:
    for name in ("winws2.exe", "WinDivert.dll", "WinDivert64.sys", "cygwin1.dll"):
        files[name] = z.read(f"{ROOT}/binaries/windows-x86_64/{name}")
    for name in ("zapret-lib.lua", "zapret-antidpi.lua"):
        files[name] = z.read(f"{ROOT}/lua/{name}")
    files["zapret-license.txt"] = z.read(f"{ROOT}/docs/LICENSE.txt") + (
        f"\nSource: https://github.com/bol-van/zapret2/tree/{VERSION}\n"
        "WinDivert: https://github.com/basil00/WinDivert\n"
        "Cygwin: https://cygwin.com/\n"
    ).encode()
with zipfile.ZipFile(assets/"antidpi.gz", "w") as out:
    for name, payload in files.items():
        out.writestr(name, gzip.compress(payload, mtime=0))
