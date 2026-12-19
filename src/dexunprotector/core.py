import hashlib
import json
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
    visibility: str = "decrypted"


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


def _collect_plain_strings(context_apk: str, blobs: dict[str, bytes],
                          written: list[tuple[str, bytes]],
                          profile: dict, report: Report,
                          pattern_paths: list[str] | None = None
                          ) -> dict[tuple[int, str], str]:
    """Decrypt every reachable literal from the static string table."""
    try:
        patterns = stub_mod.find_descriptors(pattern_paths or context_apk)
    except (OSError, ValueError, IndexError):
        patterns = {"strings": [], "access": []}
    if not patterns.get("strings"):
        return {}

    plaintext: dict[tuple[int, str], str] = {}

    if profile.get("kind") == "native":
        decryptor = profile["decryptor"]
        for filename, data in written:
            try:
                sites = strings_mod.call_sites(data, patterns, filename)
            except (struct.error, ValueError, IndexError):
                continue
            for index, descriptor, _label in sites:
                if (index, descriptor) in plaintext:
                    continue
                dotted = descriptor[1:-1].replace("/", ".") \
                    if descriptor.startswith("L") else descriptor
                try:
                    value = decryptor.decrypt(index, dotted)
                except Exception:
                    value = None
                if value is not None:
                    plaintext[(index, descriptor)] = value
        return plaintext

    if profile.get("kind") == "classic":
        entries = None
        wanted = profile.get("asset_sha256")
        ordered_blobs = list(blobs.values())
        if wanted:
            ordered_blobs.sort(
                key=lambda blob: hashlib.sha256(blob).hexdigest() != wanted
            )
        for blob in ordered_blobs:
            try:
                entries = strings_mod.classic_entries(blob)
            except (struct.error, ValueError):
                continue
            break
        if entries is None:
            report.warnings.append(
                "protected asset: classic string table not recognised"
            )
            return {}
        for filename, data in written:
            try:
                sites = strings_mod.call_sites(data, patterns, filename)
            except (struct.error, ValueError, IndexError):
                continue
            for index, descriptor, _label in sites:
                if index <= 0 or index >= len(entries) \
                        or (index, descriptor) in plaintext:
                    continue
                dotted = descriptor[1:-1].replace("/", ".") \
                    if descriptor.startswith("L") else descriptor
                try:
                    plaintext[(index, descriptor)] = (
                        strings_mod.classic_decrypt_entry(
                            entries[index], index, dotted,
                            profile["key"], profile["a"], profile["b"],
                        )
                    )
                except (IndexError, ValueError, UnicodeError):
                    continue
        return plaintext

    asset = None
    wanted = profile.get("asset_sha256")
    if wanted:
        for blob in blobs.values():
            if hashlib.sha256(blob).hexdigest() == wanted:
                asset = blob
                break
    else:
        for blob in blobs.values():
            if strings_mod.table_entries(blob, profile["table"]) is not None:
                asset = blob
                break
    if asset is None:
        report.warnings.append("protected asset: string table asset not found")
        return {}

    entries = strings_mod.table_entries(asset, profile["table"])
    if entries is None:
        report.warnings.append("protected asset: resource table not recognised")
        return {}
    found = strings_mod.find_string_table(asset, entries, profile["string"])
    if found is None:
        report.warnings.append("protected asset: string table not recognised")
        return {}
    _offset, _length, payload, items = found

    for filename, data in written:
        try:
            sites = strings_mod.call_sites(data, patterns, filename)
        except (struct.error, ValueError, IndexError):
            continue
        for index, descriptor, _label in sites:
            if index >= len(items) or (index, descriptor) in plaintext:
                continue
            dotted = descriptor[1:-1].replace("/", ".") \
                if descriptor.startswith("L") else descriptor
            try:
                plaintext[(index, descriptor)] = strings_mod.decrypt_entry(
                    payload, items[index], index, dotted, profile["string"]
                )
            except (IndexError, ValueError, UnicodeError):
                continue
    return plaintext


def _write_default_maps(context_apk: str, out_dir: str,
                        written: list[tuple[str, bytes]], report: Report,
                        plaintext: dict[tuple[int, str], str] | None = None,
                        positions: dict | None = None,
                        access_positions: dict | None = None,
                        pattern_paths: list[str] | None = None) -> None:
    """Write consolidated ``strings.tsv`` / ``access.tsv`` at the app root."""
    plaintext = plaintext or {}
    positions = positions or {}
    access_positions = access_positions or {}
    try:
        patterns = stub_mod.find_descriptors(pattern_paths or context_apk)
    except (OSError, ValueError, IndexError):
        patterns = {"strings": [], "access": []}
    if not patterns.get("strings") and not patterns.get("access"):
        return

    string_rows: dict[tuple[int, str], tuple] = {}
    access_rows: dict[tuple[int, str], tuple] = {}
    for filename, data in written:
        try:
            strings, access = dexmap_mod.scan(data, patterns, filename)
        except (struct.error, ValueError, IndexError):
            continue
        for value in strings.values():
            _literal, _c16, _c15, _i15, i32, label, caller = value
            index = int(i32, 16)
            descriptor = caller.split("->", 1)[0]
            string_rows.setdefault((index, descriptor),
                                   (label, caller, _literal))
        for key, value in access.items():
            label, caller = value
            descriptor = caller.split("->", 1)[0]
            access_rows.setdefault((int(key), descriptor), (label, caller))

    def clean(value: str) -> str:
        out = []
        for char in value:
            code = ord(char)
            if char == "\\":
                out.append("\\\\")
            elif char == "\t":
                out.append("\\t")
            elif char == "\n":
                out.append("\\n")
            elif char == "\r":
                out.append("\\r")
            elif code < 0x20 or 0x7F <= code <= 0x9F:
                out.append(f"\\x{code:02x}")
            elif 0xD800 <= code <= 0xDFFF:
                out.append(f"\\u{code:04x}")
            else:
                out.append(char)
        return "".join(out)

    def place(source: dict, key):
        item = source.get(key)
        if not item:
            return "", ""
        path, line = item
        try:
            path = os.path.relpath(path, out_dir)
        except ValueError:
            pass
        return path, str(line)

    strings_path = os.path.join(out_dir, "strings.tsv")
    access_path = os.path.join(out_dir, "access.tsv")

    with open(strings_path, "w", encoding="utf-8") as fh:
        fh.write(
            "index\tplaceholder\tplaintext\toriginal\tdex\tcaller\tfile\tline\n"
        )
        for key in sorted(string_rows):
            index, descriptor = key
            label, caller, original = string_rows[key]
            text = plaintext.get(key)
            file_name, line = place(positions, key)
            fh.write("\t".join([
                str(index),
                f"<STR:{index:04X}>",
                clean(text) if text is not None else "",
                reconstruct_mod.source_literal(original),
                label,
                caller,
                file_name,
                line,
            ]) + "\n")

    with open(access_path, "w", encoding="utf-8") as fh:
        fh.write("index\tdex\tcaller\tfile\tline\n")
        for key in sorted(access_rows):
            index, descriptor = key
            label, caller = access_rows[key]
            file_name, line = place(access_positions, key)
            fh.write("\t".join([
                str(index), label, caller, file_name, line,
            ]) + "\n")

    report.maps = {"strings": strings_path, "access": access_path}


def _write_jadx_project(out_dir: str, written: list[tuple[str, bytes]],
                        report: Report) -> None:
    """Write a jadx-gui project that opens the extracted DEX files."""
    if not written:
        return
    name = os.path.basename(os.path.normpath(out_dir))
    path = os.path.join(out_dir, name + ".jadx")
    files = [filename for filename, _data in written]
    project = {
        "projectVersion": 2,
        "files": files,
        "treeExpansionsV2": (
            ["t:Inputs", "t:Inputs/Files"]
            + [f"t:Inputs/Files/{filename}" for filename in files]
        ),
        "codeData": {"comments": [], "renames": []},
        "openTabs": [],
        "enableLiveReload": False,
        "searchHistory": [],
        "searchResourcesFilter": "$TEXT",
        "searchResourcesSizeLimit": 0,
        "pluginOptions": {},
    }
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(project, fh, indent=2)
            fh.write("\n")
    except OSError:
        return
    report.maps["jadx"] = path


def unprotect(apk_path: str, out_dir: str | None = None, *,
              header=None, keys_path: str | None = None,
              derive: bool | str = "auto",
              jadx: bool = False,
              max_ct: int | None = None,
              verbose: bool = False, base_apk: str | None = None,
              extra_apks: list[str] | None = None,
              table_header: bytes | None = None,
              string_header: bytes | None = None,
              progress=None) -> Report:
    context_apk = base_apk or apk_path
    pattern_paths = [context_apk] + [
        path for path in (extra_apks or []) if path != context_apk
    ]
    name = os.path.basename(apk_path)
    if out_dir is None:
        out_dir = os.path.join("dexunprotector_out", os.path.splitext(name)[0])
    os.makedirs(out_dir, exist_ok=True)

    report = Report(apk=os.path.abspath(apk_path), out_dir=os.path.abspath(out_dir))
    say = progress or (lambda _message: None)
    if not apk.protector_markers(pattern_paths):
        report.warnings.append(apk.NO_PROTECTOR_WARNING)
    blobs = {}
    for source in [apk_path] + [
        path for path in (extra_apks or []) if path != apk_path
    ]:
        blobs.update(apk.assets(source))
    report.assets = {asset: len(blob) for asset, blob in blobs.items()}
    say(f"assets: {len(blobs)}")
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
            say("deriving container header")
            try:
                derived = derive_mod.derive_header(
                    apk_path, blobs, base_apk=context_apk,
                    paths=pattern_paths,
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

    def add_plain(asset_name: str, offset: int, plain: bytes,
                  visibility: str = "decrypted") -> None:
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
                "visibility": visibility,
            })

    if header_bytes is not None:
        say(f"scanning {len(blobs)} asset(s) for container frames")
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

    recovered = len(candidates) > 0
    try:
        with zipfile.ZipFile(context_apk) as zf:
            plain_names = sorted(
                (name for name in zf.namelist()
                 if re.fullmatch(r"classes[0-9]*\.dex", name)),
                key=lambda name: (len(name), name),
            )
            for plain_name in plain_names:
                add_plain(plain_name, 0, zf.read(plain_name),
                          visibility="public")
        if not recovered:
            report.warnings.append(
                "no protected container DEX found; extracted public "
                "classes*.dex"
            )
    except (OSError, zipfile.BadZipFile) as exc:
        report.warnings.append(f"public DEX collection failed: {exc}")

    say(f"container DEX candidates: {len(candidates)}")
    app_pkg = apk.manifest_package(context_apk)
    flags, _ = _classify(candidates, app_pkg)

    used_names: set[str] = set()
    written: list[tuple[str, bytes]] = []
    for index, item in enumerate(candidates):
        kind = item["kind"]
        if item.get("visibility") == "public":
            stem = os.path.splitext(os.path.basename(item["asset"]))[0]
            base = f"public_{stem}"
        else:
            base = f"decrypted_{kind}"
        filename = f"{base}.dex"
        while filename in used_names:
            filename = f"{base}_{index}.dex"
        used_names.add(filename)

        say(f"writing {filename}")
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
            visibility=item.get("visibility", "decrypted"),
        ))

    string_profile = None
    if table_header is not None and string_header is not None:
        string_profile = {
            "kind": "aead",
            "table": table_header,
            "string": string_header,
        }
    elif written and derive is not False:
        try:
            string_profile = derive_mod.derive_string_profile(
                apk_path, blobs, base_apk=context_apk,
                paths=pattern_paths,
            )
        except ValueError as exc:
            string_profile = None
            report.warnings.append(f"string derivation failed: {exc}")

    plaintext: dict[tuple[int, str], str] = {}
    if string_profile:
        say("decrypting string table")
        plaintext = _collect_plain_strings(
            context_apk, blobs, written, string_profile, report,
            pattern_paths=pattern_paths,
        )
    elif written:
        report.warnings.append(
            "no static string profile for this build; "
            "string calls remain indexed"
        )

    if jadx:
        say(f"jadx: decompiling {len(report.dexes)} DEX")
        for item in report.dexes:
            say(f"jadx: {os.path.basename(item.path)}")
            try:
                _jadx(item.path, out_dir)
            except FileNotFoundError:
                report.warnings.append("jadx not found")
                break

    positions: dict = {}
    access_positions: dict = {}
    if written:
        say("annotating Java sources")
        try:
            patterns = stub_mod.find_patterns(pattern_paths)
            counts, positions, access_positions = reconstruct_mod.annotate_tree(
                out_dir, patterns, plaintext
            )
            if counts["strings"] or counts["access"]:
                report.warnings.append(
                    "annotated Java: "
                    f"{counts['strings']} literals resolved, "
                    f"{counts['unresolved']} unresolved, "
                    f"{counts['access']} access sites"
                )
        except OSError as exc:
            report.warnings.append(f"source annotation failed: {exc}")

    if written:
        say("writing maps and jadx project")
        _write_default_maps(context_apk, out_dir, written, report,
                            plaintext, positions, access_positions,
                            pattern_paths=pattern_paths)
        if jadx:
            _write_jadx_project(out_dir, written, report)

    report.ok = bool(report.dexes)
    return report


def unprotect_all(target: str, out_dir: str | None = None, *,
                  header=None, keys_path: str | None = None,
                  derive: bool | str = "auto",
                  jadx: bool = False,
                  max_ct: int | None = None,
                  verbose: bool = False,
                  table_header: bytes | None = None,
                  string_header: bytes | None = None,
                  progress=None) -> list[Report]:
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
        max_ct=max_ct,
        verbose=verbose,
        base_apk=base,
        extra_apks=extras,
        table_header=table_header,
        string_header=string_header,
        progress=progress,
    )]
