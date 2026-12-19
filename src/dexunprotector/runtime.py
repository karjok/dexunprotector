from __future__ import annotations

import atexit
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from . import apk as apk_module
from . import container, dex

REMOTE = "/data/local/tmp/dexunprotector-capture"
LOG = "/data/local/tmp/dexunprotector-capture.log"
PACKAGE_RE = re.compile(r"^[A-Za-z0-9_.]+$")
HELPER = Path(__file__).resolve().parent / "runtime" / "arm64-v8a" / "capture"


@dataclass
class CapturedKey:
    package: str
    header: str
    asset: str
    assets_sha256: str
    apk_path: str
    apk_sha256: str
    cert_sha256: str | None
    dexes: int


@dataclass
class CaptureResult:
    package: str
    apk_paths: list[str]
    keys: list[CapturedKey] = field(default_factory=list)
    headers: list[str] = field(default_factory=list)
    log: str = ""

    @property
    def best(self) -> CapturedKey | None:
        return max(self.keys, key=lambda item: item.dexes) if self.keys else None


def _adb(serial: str | None = None) -> list[str]:
    command = ["adb"]
    if serial:
        command += ["-s", serial]
    return command


def _shell(serial: str | None, command: str) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            _adb(serial) + ["shell", command],
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("adb not found") from exc


def _ndk() -> Path | None:
    for name in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT"):
        value = os.environ.get(name)
        if value:
            return Path(value)
    for root in (Path.home() / "Android/Sdk/ndk", Path("/opt/android-ndk")):
        if root.is_dir():
            for child in sorted(root.iterdir(), reverse=True):
                if (child / "toolchains/llvm/prebuilt").is_dir():
                    return child
    return None


def _host() -> str:
    import platform

    return {
        "linux": "linux-x86_64",
        "darwin": "darwin-x86_64",
        "windows": "windows-x86_64",
    }.get(platform.system().lower(), "linux-x86_64")


def helper_path() -> Path:
    if HELPER.exists():
        return HELPER
    ndk = _ndk()
    if ndk is None:
        raise RuntimeError(
            "capture helper is missing and Android NDK was not found; "
            "run tools/build-capture.sh"
        )
    compiler = next(
        (ndk / "toolchains/llvm/prebuilt" / _host() / "bin").glob(
            "aarch64-linux-android*-clang"
        ),
        None,
    )
    if compiler is None:
        raise RuntimeError("aarch64 clang not found in Android NDK")
    source = Path(__file__).resolve().parent / "runtime" / "capture.c"
    subprocess.run(
        [str(compiler), "-O2", "-static", "-o", str(HELPER), str(source)],
        check=True,
    )
    HELPER.chmod(0o755)
    return HELPER


def _abi(serial: str | None) -> str:
    result = _shell(serial, "getprop ro.product.cpu.abi")
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "adb shell failed")
    return result.stdout.strip()


def _push(serial: str | None) -> None:
    helper = helper_path()
    result = subprocess.run(
        _adb(serial) + ["push", str(helper), REMOTE],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "adb push failed")
    _shell(serial, f"chmod 755 {REMOTE}")


def parse_hits(log: str) -> list[str]:
    headers = []
    for line in log.splitlines():
        parts = line.split()
        if not parts or parts[0] != "hit" or len(parts) < 6:
            continue
        header = parts[1]
        if len(header) != 88:
            continue
        try:
            bytes.fromhex(header)
        except ValueError:
            continue
        header = header.lower()
        if header not in headers:
            headers.append(header)
    return headers


def _capture_raw(package: str, serial: str | None,
                 wait_ms: int, capture_ms: int) -> str:
    total = max(1, (wait_ms + capture_ms) // 1000 + 2)
    script = "\n".join([
        f"am force-stop {package}",
        "sleep 0.2",
        f"rm -f {LOG}",
        f"nohup {REMOTE} {package} {wait_ms} {capture_ms} > {LOG} 2>&1 &",
        f"monkey -p {package} -c android.intent.category.LAUNCHER 1 "
        f">/dev/null 2>&1",
        f"sleep {total}",
        f"cat {LOG}",
    ])
    result = _shell(serial, f"su -c {shlex.quote(script)}")
    return result.stdout + result.stderr


def _pull(package: str, serial: str | None, dest: str | None) -> list[str]:
    if dest is None:
        dest = tempfile.mkdtemp(prefix="dexunprotector-apk-")
        atexit.register(shutil.rmtree, dest, True)
    return apk_module.pull_package(package, serial, dest)


def _validate(package: str, apk_paths: list[str],
              headers: list[str]) -> list[CapturedKey]:
    found: dict[tuple[str, str], CapturedKey] = {}
    hashes: dict[str, str] = {}
    certs: dict[str, str | None] = {}

    for apk_path in apk_paths:
        blobs = apk_module.assets(apk_path)
        if not blobs:
            continue
        for asset, blob in blobs.items():
            asset_sha = hashlib.sha256(blob).hexdigest()
            for header in headers:
                data = bytes.fromhex(header)
                for offset in container.find_frames(blob, data):
                    try:
                        plain = container.decrypt_frame(blob, data, offset)
                    except Exception:
                        continue
                    count = len(dex.find(plain))
                    if count == 0:
                        continue
                    key = (asset_sha, header)
                    if key in found and found[key].dexes >= count:
                        continue
                    found[key] = CapturedKey(
                        package=package,
                        header=header,
                        asset=asset,
                        assets_sha256=asset_sha,
                        apk_path=apk_path,
                        apk_sha256=hashes.get(apk_path, ""),
                        cert_sha256=certs.get(apk_path),
                        dexes=count,
                    )

    for item in found.values():
        if item.apk_path not in hashes:
            hashes[item.apk_path] = apk_module.file_sha256(item.apk_path)
        item.apk_sha256 = hashes[item.apk_path]
        if item.apk_path not in certs:
            certs[item.apk_path] = apk_module.signer_cert_sha256(item.apk_path)
        item.cert_sha256 = certs[item.apk_path]

    return sorted(found.values(), key=lambda item: item.dexes, reverse=True)


def capture(package: str, serial: str | None = None, *,
            apk_path: str | None = None, dest: str | None = None,
            wait_ms: int = 10000, capture_ms: int = 8000,
            retries: int = 2, verbose: bool = False) -> CaptureResult:
    if not PACKAGE_RE.match(package):
        raise ValueError(f"invalid package name: {package}")

    try:
        devices = subprocess.run(_adb() + ["devices"], capture_output=True, text=True)
    except FileNotFoundError as exc:
        raise RuntimeError("adb not found") from exc
    connected = [
        line.split()[0]
        for line in devices.stdout.splitlines()[1:]
        if line.strip() and "device" in line.split()[1:2]
    ]
    if serial is None and len(connected) > 1:
        raise RuntimeError("multiple adb devices connected; pass serial=")
    if serial is None and not connected:
        raise RuntimeError("no adb device connected")
    if _abi(serial) not in ("arm64-v8a", "arm64"):
        raise RuntimeError("runtime capture currently supports arm64 devices only")

    installed = _shell(serial, f"pm path {package}")
    if "package:" not in installed.stdout:
        raise RuntimeError(f"{package} is not installed on the device")

    _push(serial)
    log = ""
    headers: list[str] = []
    for _ in range(max(1, retries)):
        log = _capture_raw(package, serial, wait_ms, capture_ms)
        headers = parse_hits(log)
        if headers:
            break
    if not headers:
        if "error no-pattern" in log:
            raise RuntimeError(
                "ChaCha8 prologue not found in the live core. "
                "Update FUNC_PAT in src/dexunprotector/runtime/capture.c "
                "and rebuild with tools/build-capture.sh."
            )
        if "error perf" in log:
            raise RuntimeError(
                "perf_event_open failed. Run as root with "
                "perf_event_paranoid=-1 (or <=1)."
            )
        if "Permission denied" in log or "su: not found" in log:
            raise RuntimeError("runtime capture requires a root shell (su)")
        return CaptureResult(package=package, apk_paths=[], log=log)

    if apk_path:
        paths = [apk_path]
    else:
        paths = _pull(package, serial, dest)
    keys = _validate(package, paths, headers)
    return CaptureResult(
        package=package,
        apk_paths=paths,
        keys=keys,
        headers=headers,
        log=log,
    )


def save_keys(path: str, keys: list[CapturedKey]) -> None:
    data = {"keys": []}
    if os.path.exists(path):
        with open(path) as fh:
            loaded = json.load(fh)
        if isinstance(loaded, list):
            data = {"keys": loaded}
        elif isinstance(loaded, dict):
            data = loaded
    entries = data.get("keys", [])
    if not isinstance(entries, list):
        entries = []
    for key in keys:
        entry = {
            "id": key.package,
            "assets_sha256": key.assets_sha256,
            "apk_sha256": key.apk_sha256,
            "header": key.header,
        }
        if key.cert_sha256:
            entry["cert_sha256"] = key.cert_sha256
        if any(
            item.get("header") == entry["header"]
            and item.get("assets_sha256") == entry["assets_sha256"]
            for item in entries
        ):
            continue
        entries.append(entry)
    data["keys"] = entries
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w") as fh:
        json.dump(data, fh, indent=2)
