"""Build test APKs or produce a verified, locally signed GitHub release. Never uploads."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "installer/windows/assets"
ANDROID = ROOT / "android"
DIST = ROOT / "dist"
APK = "neeo-vpn-android-arm64.apk"
TV_APK = "neeo-vpn-android-tv.apk"
ABIS = ("arm64-v8a", "armeabi-v7a")
SETUP = "neeo-vpn-setup.exe"
# Wintun 0.14.1 bin/amd64, cronet-go/lib/windows_amd64 @2767273ce7ab (core/go.sum).
DLLS = {
    "wintun.dll": "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
    "libcronet.dll": "605af9efeb8daeab3926f6c3f34e0f075edf31645e2952be2e2a5dca13a97fc2",
}
CERT = "734f6200e5d5e05653f71679ee7192c28b191d4558836f619845b7a4b4360257"


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_dlls():
    for name, expected in DLLS.items():
        require(digest(ASSETS/name) == expected, "Не совпадает SHA-256 " + name)


def verify_antidpi(archive, probe):
    # Compare the unpacked files with the exact pins checked at startup.
    src = (ROOT/"core/pkg/antidpi/native_windows.go").read_text()
    table = re.search(r'var runtimeFiles = map\[string\]string\{([^}]+)\}', src)
    require(table, "Не найдены контрольные суммы AntiDPI")
    pins = dict(re.findall(r'"([^"]+)":\s*"([0-9a-f]{64})"', table[1]))
    with zipfile.ZipFile(archive) as z:
        names = set(pins) | {"neeo-probe-0.exe", "zapret-license.txt"}
        require(pins and sorted(z.namelist()) == sorted(names), "Неверный состав пакета AntiDPI")
        for name, expected in pins.items():
            require(hashlib.sha256(gzip.decompress(z.read(name))).hexdigest() == expected,
                    "Не совпадает SHA-256 AntiDPI " + name)
        require(gzip.decompress(z.read("neeo-probe-0.exe")) == probe.read_bytes(),
                "Неверная утилита проверки AntiDPI")
        require(gzip.decompress(z.read("zapret-license.txt")).strip(), "Нет лицензии AntiDPI")
    # Ensure Windows installer, uninstaller, and core Strategies() agree on probeCount.
    flow_rows = json.loads((ROOT / "core/pkg/antidpi/flowseal.json").read_text())
    expected_probes = 1 + 12 + sum(1 for row in flow_rows if row.get("group") != "QUIC")
    assets_src = (ROOT / "installer/windows/assets.go").read_text()
    uninst_src = (ROOT / "installer/windows/uninstaller/main_windows.go").read_text()
    m_assets = re.search(r'\bprobeCount\s*=\s*(\d+)', assets_src)
    m_uninst = re.findall(r'for\s+i\s*:=\s*0;\s*i\s*<\s*(\d+);\s*i\+\+', uninst_src)
    require(m_assets and int(m_assets[1]) == expected_probes and m_uninst and all(int(x) == expected_probes for x in m_uninst),
            f"Несовпадение probeCount ({expected_probes}) между ядром, установщиком и деинсталлятором")


def verify_gradle():
    wrapper = ANDROID / "gradle/wrapper"
    require(digest(wrapper/"gradle-wrapper.jar") ==
            "621008afc4f5d59357fcf06ffa644dd5aade5e091bdc363742710445f73cdaf8",
            "Не совпадает SHA-256 Gradle Wrapper")
    props = (wrapper/"gradle-wrapper.properties").read_text().splitlines()
    require([s for s in props if s.startswith("distributionSha256Sum")] ==
            ["distributionSha256Sum=f397b287023acdba1e9f6fc5ea72d22dd63669d59ed4a289a29b1a76eee151c6"],
            "Неверная контрольная сумма Gradle 8.11.1")


def version_info():
    gradle = (ANDROID/"app/build.gradle.kts").read_text()
    version = re.search(r'versionName\s*=\s*"(\d+\.\d+\.\d+)"', gradle)[1]
    code = int(re.search(r'versionCode\s*=\s*(\d+)', gradle)[1])
    major, minor, patch = map(int, version.split("."))
    require(minor < 100 and patch < 100 and code <= 2100000000
            and code == (major*10000 + minor*100 + patch)*1000 + 999,
            "versionCode не соответствует versionName")
    for path, pattern in [
        ("core/pkg/runner/runner.go", r'var AppVersion\s*=\s*"([^"]+)"'),
        ("core/pkg/runner/web/index.html", r'>(?:v)(\d+\.\d+\.\d+)<'),
        ("installer/windows/main_windows.go", r'(?:appVersion\s*=\s*"|>v)(\d+\.\d+\.\d+)'),
        ("installer/windows/uninstaller/main_windows.go", r'appVersion\s*=\s*"([^"]+)"'),
    ]:
        require(set(re.findall(pattern, (ROOT/path).read_text())) == {version},
                "Проверьте версию в " + path)
    return version, code


def next_android_test(version, root=ROOT/".cache"/"android-tests"):
    # Claim the number atomically, even when two shells start builds together.
    # Keep the counter outside dist so cleaning old APKs cannot roll it back.
    series = root/version
    series.mkdir(parents=True, exist_ok=True)
    last = max((int(p.name) for p in series.iterdir() if p.name.isdecimal()), default=0)
    for number in range(last + 1, 999):
        try:
            (series/str(number)).mkdir()
            return number
        except FileExistsError:
            continue
    raise SystemExit("Исчерпаны тестовые номера для " + version)


def android_version(version, code, number):
    if number == 0:
        return version, code
    require(1 <= number <= 998, "Неверный номер тестовой сборки")
    return f"{version}.{number}", code - 999 + number


def check_apk(path, version, code, tv=False):
    home = os.getenv("ANDROID_HOME") or os.getenv("ANDROID_SDK_ROOT") or Path.home()/"Library/Android/sdk"
    tools = Path(home)/"build-tools"/"35.0.0"
    certs = subprocess.check_output([tools/"apksigner","verify","--print-certs",path], text=True)
    metadata = subprocess.check_output([tools/"aapt","dump","badging",path], text=True)
    require(f"package: name='com.neeovpn.android' versionCode='{code}' versionName='{version}'" in metadata
            and set(re.findall(r"'([^']+)'", next((line for line in metadata.splitlines() if line.startswith("native-code:")), ""))) == set(ABIS), "Неверная версия, архитектура или пакет APK")
    require(("leanback-launchable-activity:" in metadata) == tv, "Неверная версия интерфейса Android")
    require(("android.permission.CAMERA" in metadata) != tv, "Проверьте разрешение камеры")
    require("application-debuggable" not in metadata, "В APK включена отладка")
    require(re.findall(r"Signer #\d+ certificate SHA-256 digest: ([0-9a-f]+)",certs) == [CERT],
            "APK не подписан эталонным релизным сертификатом")


def check_bundle(folder, version, code):
    names = {APK, TV_APK, SETUP, "android-manifest.json", "android-manifest.sig", "update-manifest.json", "update-manifest.sig"}
    require({f.name for f in folder.iterdir()} == names and
            all(f.is_file() and not f.is_symlink() for f in folder.iterdir()), "Неверный комплект релиза")
    subprocess.run(["go","run","./cmd/release","verify",version,folder],cwd=ROOT/"core",check=True)
    check_apk(folder/APK, version, code)
    check_apk(folder/TV_APK, version, code, True)


def build_android(work, release, number):
    # Isolate all Gradle outputs from previous builds and cloud-backed app/build.
    init = work/"build.gradle"
    init.write_text("""gradle.beforeProject { p ->
        p.layout.buildDirectory.set(new File(System.getenv('NEEO_BUILD_ROOT'), p.name))
    }""")
    # Both bundles must update the installed app without enabling debugging.
    tasks = ["assemblePhoneRelease", "assembleTvRelease", "testPhoneReleaseUnitTest", "testTvReleaseUnitTest"]
    if release:
        tasks.extend(["lintPhoneRelease", "lintTvRelease"])
    else:
        tasks.append(f"-PneeoTestNumber={number}")
    subprocess.run(["./gradlew","--no-watch-fs","--project-cache-dir",work/"cache","-I",init,*tasks],
                   cwd=ANDROID, env=dict(os.environ, NEEO_BUILD_ROOT=str(work)), check=True)
    return [work/f"app/outputs/apk/{flavor}/release/app-{flavor}-release.apk" for flavor in ("phone", "tv")]


def build(release, folder, version, code, windows_only=False):
    verify_dlls()
    if not windows_only:
        verify_gradle()
    number = 0
    if not release and not windows_only:
        number = next_android_test(version)
        if not os.getenv("NEEO_RELEASE_DIR"):
            folder = folder/f"{version}.{number}"
    require(not folder.exists(), f"{folder} уже существует. Сохраните комплект или выберите другой NEEO_RELEASE_DIR.")
    keys = [Path(os.environ.get("NEEO_UPDATE_KEY", Path.home()/".config/neeo-vpn/keys/updates.pem")).resolve()]
    if os.getenv("NEEO_SECOND_UPDATE_KEY"):
        keys.append(Path(os.environ["NEEO_SECOND_UPDATE_KEY"]).resolve())
    if release:
        for key in keys:
            require(key.is_file() and ROOT not in key.parents, "Нужен приватный ключ обновлений вне репозитория")
    folder.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="neeo-build-") as tmp, \
            tempfile.TemporaryDirectory(dir=folder.parent,prefix=".neeo-package-") as stage:
        work = Path(tmp)
        bundle = Path(stage)/"files"
        bundle.mkdir()
        def run(*cmd):
            subprocess.run(cmd, cwd=ROOT, check=True)
        run("make","test-core")
        run("go","-C","installer/windows","test",".")
        run("make","build-installer-windows",f"DIST_DIR={work}")
        subprocess.run(["go","vet","./..."],cwd=ROOT/"installer/windows",check=True,
                       env=dict(os.environ, GOOS="windows",GOARCH="amd64",CGO_ENABLED="0"))
        setup = (work/SETUP).read_bytes()
        keys_blob = (ROOT / "core/pkg/release/keys.txt").read_bytes()
        require(keys_blob in (work/"neeo-vpn.exe").read_bytes(), "Неверные ключи обновления Windows")
        for name, src in [("neeo-vpn.exe",work), ("uninstall.exe",work), *[(d,ASSETS) for d in DLLS]]:
            packed = (ASSETS/(name+".gz")).read_bytes()
            require(packed in setup and gzip.decompress(packed) == (src/name).read_bytes(),
                    "Установщик содержит другой компонент: " + name)
        verify_dlls()
        require(digest(work/"neeo-probe.exe").encode() in (work/"neeo-vpn.exe").read_bytes(),
                "В приложении отсутствует контрольная сумма утилиты AntiDPI")
        archive = ASSETS/"antidpi.gz"
        require(archive.read_bytes() in setup, "Нет пакета AntiDPI")
        verify_antidpi(archive, work/"neeo-probe.exe")
        if windows_only:
            script = (ROOT/"tools/Test-Neeo.cmd").read_text(encoding="ascii")
            require(script.count("@PROBE_SHA256@")==1, "Неверный шаблон диагностики")
            script = script.replace("@PROBE_SHA256@",digest(work/"neeo-probe.exe"))
            (bundle/"Test-Neeo.cmd").write_bytes(script.replace("\n","\r\n").encode("ascii"))
            shutil.copyfile(work/SETUP,bundle/"neeo-vpn-setup-test.exe")
            bundle.rename(folder)
            print(folder)
            return
        apk_version, apk_code = android_version(version, code, number)
        print(f"Android {apk_version} (versionCode {apk_code})", flush=True)
        run("make","build-android-core",f"ANDROID_APP_VERSION={apk_version}")
        apk, tv_apk = build_android(work, release, number)
        for package in (apk, tv_apk):
            check_apk(package, apk_version, apk_code, package == tv_apk)
            with zipfile.ZipFile(package) as z:
                for abi in ABIS:
                    lib = abi + "/libneeocore.so"
                    embedded = z.read("lib/"+lib)
                    require(embedded == (ANDROID/"app/src/main/jniLibs"/lib).read_bytes(),
                            "В APK попала другая версия ядра " + abi)
                    require(apk_version.encode() in embedded, "Неверная версия ядра " + abi)
                    require(keys_blob in embedded, "Неверные ключи обновления Android")
        if release:
            shutil.copyfile(work/SETUP, bundle/SETUP)
            shutil.copyfile(apk, bundle/APK)
            shutil.copyfile(tv_apk, bundle/TV_APK)
            run("go","-C","core","run","./cmd/release","sign",version,bundle,*keys)
            check_bundle(bundle,version,code)
        else:
            shutil.copyfile(work/SETUP,bundle/"neeo-vpn-setup-test.exe")
            shutil.copyfile(apk,bundle/"neeo-vpn-android-phone-test.apk")
            shutil.copyfile(tv_apk,bundle/"neeo-vpn-android-tv-test.apk")
        bundle.rename(folder)
    print("Готово:", folder)


if __name__ == "__main__":
    if sys.platform == "darwin" and not os.getenv("JAVA_HOME"):
        for prefix in ("/opt/homebrew", "/usr/local"):
            jdk = Path(prefix)/"opt/openjdk@17/libexec/openjdk.jdk/Contents/Home"
            if (jdk/"bin/java").is_file():
                os.environ["JAVA_HOME"] = str(jdk)
                break
    if len(sys.argv) < 2:
        raise SystemExit("build | verify | test | test-windows | dlls | gradle")
    action = sys.argv[1]
    if action == "dlls":
        verify_dlls()
    elif action == "gradle":
        verify_gradle()
    else:
        version, code = version_info()
        out = Path(os.getenv("NEEO_RELEASE_DIR", DIST/("test" if action.startswith("test") else "release")/version)).resolve()
        if action == "verify":
            check_bundle(out,version,code)
        elif action in ("build","test","test-windows"):
            build(action=="build",out,version,code,action=="test-windows")
        else:
            raise SystemExit("build | verify | test | test-windows | dlls | gradle")
