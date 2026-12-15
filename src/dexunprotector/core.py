import hashlib
import os
import re
import struct
import subprocess
import zipfile
from dataclasses import asdict, dataclass, field

from . import apk, container, dex, keys
from . import derive as derive_mod
from . import dexmap as dexmap_mod
from . import reconstruct as reconstruct_mod
from . import stub as stub_mod
from . import strings as strings_mod

HEADER_LEN = 44


@dataclass
class DexFile:
    kind: str
    offset: int
    path: str
    file_size: int
    classes: int
    strings: int
    sha256: str
    first_class: str | None = None
    is_app: bool = False


@dataclass
class ContainerFile:
    asset: str
    offset: int
    plaintext_size: int
    sha256: str


@dataclass
class Report:
    apk: str
    out_dir: str
    assets: dict[str, int] = field(default_factory=dict)
    key_source: str | None = None
    ok: bool = False
    error: str | None = None
    containers: list[ContainerFile] = field(default_factory=list)
    dexes: list[DexFile] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    maps: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def _parse_header(value) -> bytes:
    if isinstance(value, str):
        value = bytes.fromhex(value)
    if len(value) != HEADER_LEN:
        raise ValueError("header must be 44 bytes (88 hex chars)")
    return value


def _app_prefix(candidates: list[dict], app_pkg: str | None) -> bytes | None:
    if not app_pkg:
        return None
    parts = app_pkg.split(".")
    patterns = []
    for count in (len(parts), 3, 2):
        if 2 <= count <= len(parts):
            pattern = ("L" + "/".join(parts[:count])).encode()
            if pattern not in patterns:
                patterns.append(pattern)
    for pattern in patterns:
        if any(dex.has_prefix(item["fixed"], pattern) for item in candidates):
            return pattern
    return None


def _classify(candidates: list[dict], app_pkg: str | None):
    prefix = _app_prefix(candidates, app_pkg)
    flags = [dex.has_prefix(item["fixed"], prefix) for item in candidates] if prefix \
        else [False] * len(candidates)

    app_indices = [index for index, flag in enumerate(flags) if flag]
    main = max(app_indices, key=lambda index: candidates[index]["details"]["classes"])         if app_indices else None

    extra = 1
    for index, item in enumerate(candidates):
        if index == main:
            kind = "app"
        elif flags[index]:
            if item["marker"]:
                kind = item["marker"]
            else:
                extra += 1
                kind = f"app{extra}"
        elif item["marker"]:
            kind = item["marker"]
        else:
            kind = f"dex{index}"
        item["kind"] = kind
    return flags, main


def _jadx(path: str, out_dir: str) -> str:
    name = os.path.splitext(os.path.basename(path))[0]
    target = os.path.join(out_dir, "jadx_" + name)
    subprocess.run(
        ["jadx", "-d", target, "--no-res", path],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return target


def _write_default_maps(context_apk: str, out_dir: str,
                        written: list[tuple[str, bytes]], report: Report) -> None:
    """Write ``strings.tsv`` / ``access.tsv`` next to the extracted DEX."""
    try:
        patterns = stub_mod.find_descriptors(context_apk)
    except (OSError, ValueError, IndexError):
        patterns = {"strings": [], "access": []}
    if not patterns.get("strings") and not patterns.get("access"):
        return

    merged_strings: dict[str, tuple] = {}
    merged_access: dict[str, tuple] = {}
    for filename, data in written:
        try:
            strings, access = dexmap_mod.scan(data, patterns, filename)
        except (struct.error, ValueError, IndexError):
            continue
        for key, value in strings.items():
            merged_strings.setdefault(key, value)
        for key, value in access.items():
            merged_access.setdefault(key, value)

    strings_path = os.path.join(out_dir, "strings.tsv")
    access_path = os.path.join(out_dir, "access.tsv")

    def clean(value: str) -> str:
        return value.encode("unicode_escape").decode("ascii")

    with open(strings_path, "w", encoding="utf-8") as fh:
        fh.write("placeholder\tliteral\tunit0\tunit0_low15\tindex15\t"
                 "index32\tdex\tcaller\n")
        for key in sorted(merged_strings):
            literal, c16, c15, i15, i32, label, caller = merged_strings[key]
            fh.write("\t".join(
                [key, clean(literal), c16, c15, i15, i32, label, caller]
            ) + "\n")

    with open(access_path, "w", encoding="utf-8") as fh:
        fh.write("index\tdex\tcaller\n")
        for key in sorted(merged_access, key=lambda item: int(item)):
            label, caller = merged_access[key]
            fh.write("\t".join([key, label, caller]) + "\n")

    report.maps = {"strings": strings_path, "access": access_path}


def _write_plain_strings(context_apk: str, blobs: dict[str, bytes],
                         written: list[tuple[str, bytes]], out_dir: str,
                         headers: dict, report: Report) -> None:
    """Decrypt the 17.x string table and write ``strings_plain.tsv``."""
    asset = None
    wanted = headers.get("asset_sha256")
    if wanted:
        for blob in blobs.values():
            if hashlib.sha256(blob).hexdigest() == wanted:
                asset = blob
                break
    else:
        for blob in blobs.values():
            if strings_mod.table_entries(blob, headers["table"]) is not None:
                asset = blob
                break
    if asset is None:
        return
    entries = strings_mod.table_entries(asset, headers["table"])
    if entries is None:
        report.warnings.append("protected asset: resource table not recognised")
        return
    found = strings_mod.find_string_table(asset, entries, headers["string"])
    if found is None:
        report.warnings.append("protected asset: string table not recognised")
        return
    _offset, _length, payload, items = found

    try:
        patterns = stub_mod.find_descriptors(context_apk)
    except (OSError, ValueError, IndexError):
        patterns = {"strings": [], "access": []}
    if not patterns.get("strings"):
        return

    rows: dict[tuple[int, str, str], str] = {}
    for filename, data in written:
        try:
            sites = list(strings_mod.call_sites(data, patterns, filename))
        except (struct.error, ValueError, IndexError):
            continue
        for index, descriptor, label in sites:
            if index >= len(items):
                continue
            dotted = descriptor[1:-1].replace("/", ".") \
                if descriptor.startswith("L") else descriptor
            try:
                text = strings_mod.decrypt_entry(
                    payload, items[index], index, dotted, headers["string"]
                )
            except (IndexError, ValueError, UnicodeError):
                continue
            rows[(index, descriptor, label)] = text

    def clean(value: str) -> str:
        out = []
        for char in value:
            code = ord(char)
            if char in "\\\t\n\r" or code < 0x20 or code == 0x7F:
                out.append(char.encode("unicode_escape").decode("ascii"))
            else:
                out.append(char)
        return "".join(out)

    path = os.path.join(out_dir, "strings_plain.tsv")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("index\tdex\tcaller\tplaintext\n")
        for key in sorted(rows):
            index, descriptor, label = key
            fh.write("\t".join(
                [str(index), label, descriptor, clean(rows[key])]
            ) + "\n")
    report.maps["strings_plain"] = path


def unprotect(apk_path: str, out_dir: str | None = None, *,
              header=None, keys_path: str | None = None,
              derive: bool | str = "auto",
              jadx: bool = False, reconstruct: bool = False,
              max_ct: int | None = None,
              verbose: bool = False, base_apk: str | None = None,
              extra_apks: list[str] | None = None,
              table_header: bytes | None = None,
              string_header: bytes | None = None) -> Report:
    context_apk = base_apk or apk_path
    name = os.path.basename(apk_path)
    if out_dir is None:
        out_dir = os.path.join("dexunprotector_out", os.path.splitext(name)[0])
    os.makedirs(out_dir, exist_ok=True)

    report = Report(apk=os.path.abspath(apk_path), out_dir=os.path.abspath(out_dir))
    blobs = {}
    for source in [apk_path] + [
        path for path in (extra_apks or []) if path != apk_path
    ]:
        blobs.update(apk.assets(source))
    report.assets = {asset: len(blob) for asset, blob in blobs.items()}
    if not blobs:
        report.error = "no large assets found"
        return report

    poly_frames = None
    entry = None
    header_bytes = None
    if header is not None:
        header_bytes = _parse_header(header)
        report.key_source = "explicit"
    else:
        if derive is True or derive == "auto":
            try:
                derived = derive_mod.derive_header(
                    apk_path, blobs, base_apk=context_apk
                )
            except ValueError as exc:
                if derive is True:
                    report.error = f"no key: {exc}"
                    return report
                report.warnings.append(f"static derivation failed: {exc}")
                derived = None
            if derived is not None:
                header_bytes = _parse_header(derived)
                report.key_source = "derived"
            elif derive is True:
                report.error = "no key: no derivation profile for this APK"
                return report
        if header_bytes is None:
            entries = keys.load(keys_path) if keys_path else keys.load_default()
            entry, source = keys.lookup(entries, context_apk, blobs)
            if entry is None:
                report.warnings.append(
                    "no key for this APK; protected container not decrypted"
                )
            elif entry.get("poly_frames"):
                poly_frames = entry["poly_frames"]
            else:
                header_bytes = _parse_header(entry["header"])
            report.key_source = (f"{source}:{entry.get('id', '?')}"
                                 if entry is not None else None)

    candidates = []
    seen_hashes: set[str] = set()

    def add_plain(asset_name: str, offset: int, plain: bytes) -> None:
        dex_offsets = dex.find(plain)
        if not dex_offsets:
            return
        report.containers.append(ContainerFile(
            asset=asset_name,
            offset=offset,
            plaintext_size=len(plain),
            sha256=hashlib.sha256(plain).hexdigest(),
        ))
        for dex_offset in dex_offsets:
            raw = plain[dex_offset:]
            details = dex.info(raw)
            fixed = dex.fix(raw)
            digest = hashlib.sha256(fixed).hexdigest()
            if digest in seen_hashes:
                continue
            seen_hashes.add(digest)
            first = dex.first_class(fixed)
            candidates.append({
                "asset": asset_name,
                "container_offset": offset,
                "offset": dex_offset,
                "fixed": fixed,
                "details": details,
                "first": first,
                "marker": dex.multidex_name(first),
            })

    if header_bytes is not None:
        for asset_name, blob in sorted(blobs.items()):
            for offset in container.find_frames(blob, header_bytes):
                try:
                    plain = container.decrypt_frame(blob, header_bytes, offset, max_ct)
                except Exception as exc:
                    if verbose:
                        report.warnings.append(f"{asset_name}@0x{offset:x}: {exc}")
                    continue
                add_plain(asset_name, offset, plain)

    if poly_frames:
        for frame in poly_frames:
            asset_name = frame.get("asset")
            target_sha = frame.get("asset_sha256") or (
                entry.get("assets_sha256") if entry else None
            )
            if asset_name is None and target_sha:
                for name, blob in blobs.items():
                    if hashlib.sha256(blob).hexdigest() == target_sha:
                        asset_name = name
                        break
            if asset_name is None:
                asset_name = max(blobs, key=lambda name: len(blobs[name]))
            blob = blobs.get(asset_name)
            if blob is None:
                continue
            offset = int(frame["offset"], 0) if isinstance(frame["offset"], str) \
                else int(frame["offset"])
            length = int(frame["length"], 0) if isinstance(frame["length"], str) \
                else int(frame["length"])
            try:
                plain = container.decrypt_poly_frame(
                    blob, bytes.fromhex(frame["header"]), offset, length
                )
            except Exception as exc:
                if verbose:
                    report.warnings.append(f"{asset_name}@0x{offset:x}: {exc}")
                continue
            if plain[:4] == container.ZSTD_MAGIC:
                plain = container._decompress(plain, 0)
            elif len(plain) > 4 and plain[4:8] == container.ZSTD_MAGIC:
                declared = struct.unpack("<I", plain[:4])[0]
                plain = container._decompress(plain, 4, declared)
            add_plain(asset_name, offset, plain)

    if not candidates and (poly_frames or header_bytes is None):
        # The 17.x payloads may be metadata/inner envelopes rather than raw
        # DEX.  Fall back to the APK's plaintext classes*.dex so the run still
        # produces the code that is already present in the package.
        try:
            with zipfile.ZipFile(context_apk) as zf:
                plain_names = sorted(
                    (name for name in zf.namelist()
                     if re.fullmatch(r"classes[0-9]*\.dex", name)),
                    key=lambda name: (len(name), name),
                )
                for plain_name in plain_names:
                    add_plain(plain_name, 0, zf.read(plain_name))
            if candidates:
                report.warnings.append(
                    "no protected container DEX found; extracted plaintext "
                    "classes*.dex"
                )
        except (OSError, zipfile.BadZipFile) as exc:
            report.warnings.append(f"plaintext DEX fallback failed: {exc}")

    app_pkg = apk.manifest_package(context_apk)
    flags, _ = _classify(candidates, app_pkg)

    used_names: set[str] = set()
    written: list[tuple[str, bytes]] = []
    for index, item in enumerate(candidates):
        kind = item["kind"]
        base = kind if kind.startswith("classes") else f"{kind}_{index}"
        filename = f"{base}.dex"
        while filename in used_names:
            filename = f"{base}_{index}.dex"
        used_names.add(filename)

        output = os.path.join(out_dir, filename)
        with open(output, "wb") as fh:
            fh.write(item["fixed"])
        written.append((filename, item["fixed"]))

        report.dexes.append(DexFile(
            kind=kind,
            offset=item["offset"],
            path=os.path.abspath(output),
            file_size=item["details"]["file_size"],
            classes=item["details"]["classes"],
            strings=item["details"]["strings"],
            sha256=hashlib.sha256(item["fixed"]).hexdigest(),
            first_class=item["first"],
            is_app=flags[index],
        ))

    if not reconstruct and written:
        _write_default_maps(context_apk, out_dir, written, report)

    headers = None
    if table_header is not None and string_header is not None:
        headers = {"table": table_header, "string": string_header}
    elif written and report.key_source == "derived":
        try:
            headers = derive_mod.derive_string_headers(
                apk_path, blobs, base_apk=context_apk
            )
        except ValueError as exc:
            headers = None
            report.warnings.append(f"string derivation failed: {exc}")
    if headers:
        _write_plain_strings(context_apk, blobs, written, out_dir,
                             headers, report)

    if jadx:
        for item in report.dexes:
            try:
                _jadx(item.path, out_dir)
            except FileNotFoundError:
                report.warnings.append("jadx not found")
                break

    if reconstruct:
        if jadx:
            try:
                patterns = stub_mod.find_patterns(context_apk)
                counts = reconstruct_mod.annotate_tree(
                    out_dir, os.path.join(out_dir, "reconstructed"), patterns
                )
                report.maps = {
                    "strings": os.path.join(
                        out_dir, "reconstructed", "strings.tsv"
                    ),
                    "access": os.path.join(
                        out_dir, "reconstructed", "access.tsv"
                    ),
                }
                found = ", ".join(
                    f"{cls}.{method}"
                    for cls, method in patterns.get("strings", [])
                ) or "legacy"
                report.warnings.append(
                    "reconstructed index ids: "
                    f"{counts['strings']} strings, {counts['access']} access "
                    f"(decryptor: {found})"
                )
            except OSError as exc:
                report.warnings.append(f"reconstruction failed: {exc}")
        else:
            report.warnings.append(
                "reconstruction requires jadx sources (use --jadx)"
            )

    report.ok = bool(report.dexes)
    return report


def unprotect_all(target: str, out_dir: str | None = None, *,
                  header=None, keys_path: str | None = None,
                  derive: bool | str = "auto",
                  jadx: bool = False, reconstruct: bool = False,
                  max_ct: int | None = None,
                  verbose: bool = False,
                  table_header: bytes | None = None,
                  string_header: bytes | None = None) -> list[Report]:
    """Unprotect one APK or a split set (directory / .apks / .xapk / .apkm).

    All APKs in the set are scanned together: the protected container may live
    in a split while the certificate, manifest and plaintext DEX live in the
    base.  Output is grouped under the base APK's name.
    """
    paths = list(apk.iter_apks(target))
    if not paths:
        return []
    base = apk.base_apk(paths) or paths[0]
    extras = [path for path in paths if path != base]
    stem = os.path.splitext(os.path.basename(base))[0]
    dest = os.path.join(out_dir, stem) if out_dir else None
    return [unprotect(
        base, dest,
        header=header,
        keys_path=keys_path,
        derive=derive,
        jadx=jadx,
        reconstruct=reconstruct,
        max_ct=max_ct,
        verbose=verbose,
        base_apk=base,
        extra_apks=extras,
        table_header=table_header,
        string_header=string_header,
    )]
