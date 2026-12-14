import hashlib
import json
import os
import sys
from importlib.resources import files
from pathlib import Path

from .apk import file_sha256, signer_cert_sha256


def load(path: str | None = None) -> list[dict]:
    if path:
        with open(path) as fh:
            data = json.load(fh)
    else:
        data = json.loads((files(__package__) / "keys.json").read_text())
    return data if isinstance(data, list) else data.get("keys", [])


def lookup(entries: list[dict], apk_path: str,
           asset=None) -> tuple[dict | None, str | None]:
    if isinstance(asset, dict):
        digests = {hashlib.sha256(blob).hexdigest() for blob in asset.values()}
    elif asset is not None:
        digests = {hashlib.sha256(asset).hexdigest()}
    else:
        digests = set()
    for entry in entries:
        if entry.get("assets_sha256") in digests:
            return entry, "assets_sha256"

    cert = signer_cert_sha256(apk_path)
    if cert:
        for entry in entries:
            if entry.get("cert_sha256") == cert:
                return entry, "cert_sha256"

    digest = file_sha256(apk_path)
    for entry in entries:
        if entry.get("apk_sha256") == digest:
            return entry, "apk_sha256"
    return None, None


def user_path() -> str:
    if os.name == "nt":
        root = os.environ.get("APPDATA") or str(Path.home())
    elif sys.platform == "darwin":
        root = str(Path.home() / "Library/Application Support")
    else:
        root = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local/share")
    return os.path.join(root, "dexunprotector", "keys.json")


def load_default() -> list[dict]:
    entries = load()
    path = user_path()
    if os.path.exists(path):
        entries = entries + load(path)

    seen = set()
    merged = []
    for entry in entries:
        key = (entry.get("assets_sha256"), entry.get("header"), entry.get("id"))
        if key in seen:
            continue
        seen.add(key)
        merged.append(entry)
    return merged
