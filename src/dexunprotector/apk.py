import atexit
import hashlib
import os
import shlex
import shutil
import struct
import subprocess
import tempfile
import zipfile

CHUNK = 1 << 20
MIN_ASSET = 1 << 20
CONTAINER_EXT = (".dat", ".bin", ".mp3")
BUNDLE_EXT = (".apks", ".xapk", ".apkm")


def iter_apks(path):
    if os.path.isdir(path):
        seen = set()
        for root, dirs, files in os.walk(path):
            dirs.sort()
            for name in sorted(files):
                if not name.lower().endswith(".apk"):
                    continue
                candidate = os.path.join(root, name)
                real = os.path.realpath(candidate)
                if real in seen:
                    continue
                seen.add(real)
                yield candidate
        return
    if path.lower().endswith(BUNDLE_EXT):
        yield from _expand_bundle(path)
        return
    yield path


def base_apk(paths):
    """Return the split-set base APK (manifest + classes.dex preferred)."""
    best = None
    best_score = -1
    for path in paths:
        try:
            with zipfile.ZipFile(path) as zf:
                names = set(zf.namelist())
        except (OSError, zipfile.BadZipFile):
            continue
        score = 0
        if "AndroidManifest.xml" in names:
            score += 2
        if "classes.dex" in names:
            score += 2
        if any(name.startswith("assets/") for name in names):
            score += 1
        if any(name.endswith("libdexprotector.so") for name in names):
            score += 1
        if score > best_score:
            best, best_score = path, score
    return best or (paths[0] if paths else None)


def _expand_bundle(path):
    target_dir = tempfile.mkdtemp(prefix="dexunprotector-")
    atexit.register(shutil.rmtree, target_dir, True)
    with zipfile.ZipFile(path) as zf:
        for index, info in enumerate(zf.infolist()):
            if info.is_dir() or not info.filename.lower().endswith(".apk"):
                continue
            name = os.path.basename(info.filename) or f"split{index}.apk"
            target = os.path.join(target_dir, name)
            if os.path.exists(target):
                target = os.path.join(target_dir, f"{index}_{name}")
            with zf.open(info) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
            yield target


def file_sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def signer_cert_der(path: str) -> bytes | None:
    try:
        size = os.path.getsize(path)
        window = min(size, 65536 + 22)
        with open(path, "rb") as fh:
            fh.seek(size - window)
            tail = fh.read(window)
        eocd = tail.rfind(b"PK\x05\x06")
        if eocd < 0:
            return None
        cd_off = struct.unpack_from("<I", tail, eocd + 16)[0]
        with open(path, "rb") as fh:
            fh.seek(cd_off - 24)
            head = fh.read(24)
            if len(head) < 24 or head[8:24] != b"APK Sig Block 42":
                return None
            block_size = struct.unpack_from("<Q", head, 0)[0]
            start = cd_off - block_size - 8
            fh.seek(start)
            block = fh.read(block_size + 16)
    except (OSError, struct.error):
        return None

    pos = 8
    end = len(block) - 24
    while pos + 12 <= end:
        length = struct.unpack_from("<Q", block, pos)[0]
        pair_id = struct.unpack_from("<I", block, pos + 8)[0]
        value = block[pos + 12: pos + 8 + length]
        if pair_id in (0x7109871A, 0xF05368C0):
            try:
                offset = 4
                signer_len = struct.unpack_from("<I", value, offset)[0]
                offset += 4
                signer = value[offset:offset + signer_len]
                offset = 0
                signed_len = struct.unpack_from("<I", signer, offset)[0]
                offset += 4
                signed = signer[offset:offset + signed_len]
                offset = 4 + struct.unpack_from("<I", signed, 0)[0]
                certs_len = struct.unpack_from("<I", signed, offset)[0]
                offset += 4
                certs = signed[offset:offset + certs_len]
                cert_len = struct.unpack_from("<I", certs, 0)[0]
                cert = certs[4:4 + cert_len]
            except struct.error:
                return None
            return cert
        pos += 8 + length
    return None


def signer_cert_sha256(path: str) -> str | None:
    cert = signer_cert_der(path)
    return hashlib.sha256(cert).hexdigest() if cert else None


def assets(path: str) -> dict[str, bytes]:
    found = {}
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename
            low = name.lower()
            if not (low.startswith("assets/") or low.endswith(CONTAINER_EXT)):
                continue
            if info.file_size < MIN_ASSET and not low.endswith(CONTAINER_EXT):
                continue
            found[name] = zf.read(name)
    return found


def _len8(data, pos):
    value = data[pos]
    pos += 1
    if value & 0x80:
        value = ((value & 0x7F) << 8) | data[pos]
        pos += 1
    return value, pos


def _axml_strings(data):
    offset = 8
    chunk_type, header_size = struct.unpack_from("<HH", data, offset)
    if chunk_type != 0x0001:
        return []
    _, count, _, flags, strings_start, _ = struct.unpack_from("<IIIIII", data, offset + 4)
    offsets = [struct.unpack_from("<I", data, offset + header_size + i * 4)[0]
               for i in range(count)]
    utf8 = bool(flags & 0x100)
    base = offset + strings_start
    strings = []
    for item in offsets:
        pos = base + item
        if utf8:
            _, pos = _len8(data, pos)
            length, pos = _len8(data, pos)
            strings.append(data[pos:pos + length].decode("utf-8", "replace"))
        else:
            length = struct.unpack_from("<H", data, pos)[0]
            pos += 2
            if length & 0x8000:
                length = ((length & 0x7FFF) << 16) | struct.unpack_from("<H", data, pos)[0]
                pos += 2
            strings.append(data[pos:pos + length * 2].decode("utf-16le", "replace"))
    return strings


def _axml_package(data):
    strings = _axml_strings(data)
    offset = 8
    while offset + 8 <= len(data):
        chunk_type, _, size = struct.unpack_from("<HHI", data, offset)
        if size < 8 or offset + size > len(data):
            break
        if chunk_type == 0x0102:
            name = struct.unpack_from("<I", data, offset + 20)[0]
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, offset + 24)
            if name < len(strings) and strings[name] == "manifest":
                attrs = offset + 16 + attr_start
                for index in range(attr_count):
                    attr = attrs + index * attr_size
                    attr_name = struct.unpack_from("<I", data, attr + 4)[0]
                    if attr_name >= len(strings) or strings[attr_name] != "package":
                        continue
                    raw = struct.unpack_from("<I", data, attr + 8)[0]
                    if raw != 0xFFFFFFFF and raw < len(strings):
                        return strings[raw]
                    data_type = data[attr + 15]
                    value = struct.unpack_from("<I", data, attr + 16)[0]
                    if data_type == 0x03 and value < len(strings):
                        return strings[value]
        offset += size
    return None


def manifest_package(path: str) -> str | None:
    try:
        with zipfile.ZipFile(path) as zf:
            data = zf.read("AndroidManifest.xml")
    except (KeyError, zipfile.BadZipFile):
        return None
    try:
        return _axml_package(data)
    except (struct.error, IndexError):
        return None


def _adb(serial: str | None = None) -> list[str]:
    command = ["adb"]
    if serial:
        command += ["-s", serial]
    return command


def pull_package(package: str, serial: str | None = None,
                 dest: str | None = None) -> list[str]:
    command = _adb(serial)
    try:
        result = subprocess.run(
            command + ["shell", "pm", "path", package],
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("adb not found") from exc
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "adb shell failed")

    remotes = [
        line.split("package:", 1)[1].strip()
        for line in result.stdout.splitlines()
        if line.startswith("package:")
    ]
    if not remotes:
        raise RuntimeError(f"package not installed: {package}")

    if dest is None:
        dest = tempfile.mkdtemp(prefix="dexunprotector-")
        atexit.register(shutil.rmtree, dest, True)
    os.makedirs(dest, exist_ok=True)

    paths = []
    for index, remote in enumerate(remotes):
        name = os.path.basename(remote) or f"split{index}.apk"
        local = os.path.join(dest, name)
        if os.path.exists(local):
            local = os.path.join(dest, f"{index}_{name}")

        with open(local, "wb") as fh:
            stream = subprocess.run(
                command + ["exec-out", "su", "-c", f"cat {shlex.quote(remote)}"],
                stdout=fh,
                stderr=subprocess.PIPE,
                check=False,
            )
        if stream.returncode != 0 or os.path.getsize(local) == 0:
            subprocess.run(
                command + ["pull", remote, local],
                capture_output=True,
                check=False,
            )
        if not os.path.exists(local) or os.path.getsize(local) == 0:
            raise RuntimeError(f"cannot read {remote}; adb root/su is required")
        paths.append(local)
    return paths


NO_PROTECTOR_WARNING = (
    "no DexProtector artifacts found; APK is not protected by DexProtector"
)

_PROTECTOR_ASSET_NAMES = {
    "assets/se.dat",
    "assets/classes.dex.dat",
    "assets/dp.arm-v7.so.dat",
    "assets/dp.mp3",
    "assets/dp_db.mp3",
}
_ASSETS_DAT_NAME = "assets/assets.dat"


def _dex_has_dexprotector_marker(zf: zipfile.ZipFile,
                                 names: list[str]) -> bool:
    for name in names:
        low = name.lower()
        if not low.endswith(".dex") or "/" in name:
            continue
        try:
            with zf.open(name) as fh:
                tail = b""
                while True:
                    chunk = fh.read(1 << 20)
                    if not chunk:
                        break
                    data = tail + chunk
                    if b"dexprotector" in data.lower():
                        return True
                    tail = data[-16:]
        except (OSError, KeyError, zipfile.BadZipFile):
            continue
    return False


def protector_markers(path_or_paths) -> list[str]:
    """Return known DexProtector markers found in an APK set."""
    if isinstance(path_or_paths, (str, os.PathLike)):
        paths = [path_or_paths]
    else:
        paths = list(path_or_paths)
    markers: set[str] = set()
    for path in paths:
        for apk_path in iter_apks(path):
            try:
                with zipfile.ZipFile(apk_path) as zf:
                    names = zf.namelist()
                    low_names = {name.lower(): name for name in names}
                    strong = [
                        name for low, name in low_names.items()
                        if low.endswith("libdexprotector.so")
                        or low in _PROTECTOR_ASSET_NAMES
                    ]
                    if not strong and _ASSETS_DAT_NAME in low_names:
                        if _dex_has_dexprotector_marker(zf, names):
                            strong = [_ASSETS_DAT_NAME]
                    markers.update(strong)
            except (OSError, zipfile.BadZipFile):
                continue
    return sorted(markers)


def has_protector(path: str) -> bool:
    return bool(protector_markers(path))
