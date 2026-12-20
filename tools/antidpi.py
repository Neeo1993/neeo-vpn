"""Prepare the pinned Windows runtime. No downloads on the user's device."""
import gzip
import hashlib
import io
import json
import re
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
# Only data referenced by the reviewed 443 profiles and the QUIC hook.
# No batch files, service scripts, alternate executables or remote lists.
flow_url = "https://codeload.github.com/Flowseal/zapret-discord-youtube/zip/refs/tags/2.0.0"
flow = os.getenv("NEEO_FLOWSEAL_ARCHIVE")
if flow:
    data = Path(flow).read_bytes()
else:
    with urllib.request.urlopen(flow_url, timeout=90) as response:
        data = response.read()
if hashlib.sha256(data).hexdigest() != "38ab72cf16258b1f369d8e26bdee951c477d9e8045bb600d4ca573bc8d9594f6":
    raise SystemExit("Unexpected Flowseal 2.0.0 archive checksum")

catalog = json.loads(Path("core/pkg/antidpi/flowseal.json").read_text())
with zipfile.ZipFile(io.BytesIO(data)) as z:
    def source(name):
        return z.read("zapret-discord-youtube-2.0.0/" + name)

    # Recheck the TLS and QUIC payload sections against the pinned source.
    sections = {"TLS": "Domain TLS", "QUIC": "Domain Quic", "YouTube": "Youtube", "Googlevideo": "Googlevideo"}
    for row in catalog:
        for label in row["sources"]:
            name = "general.bat" if label == "general" else "general (" + label + ").bat"
            section = source(name).decode().split('--name="' + sections[row["group"]] + '"')[1].split("--new")[0]
            enabled, steps = False, []
            for token in section.split():
                if token.startswith("--payload="):
                    enabled = token.split("=")[1].split(",")[0] in ("tls_client_hello", "quic_initial")
                if enabled and token.startswith("--lua-desync="):
                    steps.append(token.split("=", 1)[1])
            if steps != row["steps"]:
                raise SystemExit("Inconsistent Flowseal strategy " + row["id"])
    blobs = dict(re.findall(r'^\s*(\w+)\s*=\s*"([\w.]+)"', source("lua/blobs.lua").decode(), re.M))
    required = set(re.findall(r'(?:blob|pattern)=(\w+)', str(catalog))) - {"fake_default_tls", "zero4"}
    # Use literal Lua strings so that no relative paths or environment
    # variables are consulted at runtime. Decimal escapes work with LuaJIT.
    payload = bytearray(b"zero4 = string.rep(string.char(0),4)\n")
    for key in sorted(required):
        raw = source("bin/" + blobs[key])
        payload.extend((key + '="' + ''.join('\\%03d' % b for b in raw) + '"\n').encode())
    payload.extend(source("lua/quic-upgrade.lua"))
    voice = source("general.bat").decode().split('--name="Discord Voice"')[1].split("--new")[0]
    if "--lua-desync=fake:blob=ACTIVE_DISCORD:repeats=6" not in voice:
        raise SystemExit("Unexpected Flowseal Discord voice profile")
    raw = source("bin/" + blobs["ACTIVE_DISCORD"])
    payload.extend(('\nACTIVE_DISCORD="' + ''.join('\\%03d' % b for b in raw) + '"\n').encode())
    files["neeo-flow.lua"] = bytes(payload)
    files["zapret-license.txt"] += b"\nhttps://github.com/Flowseal/zapret-discord-youtube/tree/2.0.0\n" + source("LICENSE.txt")
tmp = assets / ".antidpi.gz.tmp"
with zipfile.ZipFile(tmp, "w") as out:
    for name in sorted(files):
        info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
        out.writestr(info, gzip.compress(files[name], mtime=0))
tmp.replace(assets / "antidpi.gz")
