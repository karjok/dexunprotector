"""Minimal index-based reconstruction of DexProtector output.

The decrypted DEX is valid bytecode, but DexProtector keeps two layers that
jadx cannot resolve offline:

* ``<Protected...>.s("<encoded>")`` - native string decryption.  The argument
  is an index (or index pair) into the DexProtector string pool, not the
  string.
* ``<Lib...>.a(<index>, ...)`` - Hide Access.  The real method/field is
  resolved at runtime from the mapping table.

The concrete class/method names are build-specific.  They are discovered from
the plaintext stub DEX by :mod:`dexunprotector.stub` and passed in as
``patterns``.  This module does not pretend to decrypt either layer; it
rewrites the jadx sources with stable, searchable placeholders and writes TSV
maps so the IDs can be resolved against the decrypted pools:

    ProtectedApp.s("...")    ->  "<STR:2C32:0001>"
    LibApp.a(5867, ...)      ->  LibApp.a(5867 /*HA*/, ...)
"""

from __future__ import annotations

import os
import re

_LEGACY = {
    "strings": [("ProtectedApp", "s")],
    "access": [("LibApp", "a")],
}

_ESCAPES = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "b": "\b",
    "f": "\f",
    "\\": "\\",
    '"': '"',
    "'": "'",
}


def units_of(value: str) -> list[int]:
    """Convert a Python string into Java UTF-16 code units."""
    units: list[int] = []
    for char in value:
        code = ord(char)
        if code > 0xFFFF:
            code -= 0x10000
            units.append(0xD800 + (code >> 10))
            units.append(0xDC00 + (code & 0x3FF))
        else:
            units.append(code)
    return units


def _decode_literal(body: str) -> list[int]:
    """Decode a Java string literal body into UTF-16 code units."""
    units: list[int] = []
    i = 0
    while i < len(body):
        char = body[i]
        if char == "\\" and i + 1 < len(body):
            nxt = body[i + 1]
            if nxt == "u" and i + 5 < len(body):
                try:
                    units.append(int(body[i + 2:i + 6], 16))
                except ValueError:
                    units.append(ord("?"))
                i += 6
                continue
            if nxt in _ESCAPES:
                units.append(ord(_ESCAPES[nxt]))
                i += 2
                continue
            if nxt in "01234567":
                value = 0
                j = i + 1
                for _ in range(3):
                    if j >= len(body) or body[j] not in "01234567":
                        break
                    value = value * 8 + int(body[j], 8)
                    j += 1
                units.append(value)
                i = j
                continue
            units.append(ord(nxt))
            i += 2
            continue

        code = ord(char)
        if code > 0xFFFF:
            code -= 0x10000
            units.append(0xD800 + (code >> 10))
            units.append(0xDC00 + (code & 0x3FF))
        else:
            units.append(code)
        i += 1
    return units


def _placeholder(units: list[int]) -> str:
    if not units:
        return "<STR:EMPTY>"
    return "<STR:" + ":".join(f"{unit:04X}" for unit in units) + ">"


def _candidates(units: list[int]) -> tuple[str, str, str, str]:
    low = units[0] if units else 0
    if len(units) > 1:
        index32 = units[0] | (units[1] << 16)
        index15 = (units[0] & 0x7FFF) | ((units[1] & 1) << 15)
    else:
        index32 = low
        index15 = low & 0x7FFF
    return (
        f"{low:04X}",
        f"{low & 0x7FFF:04X}",
        f"{index15:04X}",
        f"{index32:04X}",
    )


def _string_regex(class_name: str, method: str) -> re.Pattern:
    return re.compile(
        rf'\b{re.escape(class_name)}\.{re.escape(method)}'
        r'\("((?:[^"\\]|\\.)*)"\)'
    )


def _access_regex(class_name: str, method: str) -> re.Pattern:
    return re.compile(
        rf'\b{re.escape(class_name)}\.{re.escape(method)}\((\d+)(?=[,)])'
    )


def annotate_tree(root: str, map_dir: str | None = None,
                  patterns: dict | None = None) -> dict[str, int]:
    """Rewrite ``*.java`` under *root* and write ``strings.tsv`` / ``access.tsv``.

    ``patterns`` is the result of :func:`dexunprotector.stub.find_patterns`.
    When it is absent or empty, the legacy ``ProtectedApp.s`` / ``LibApp.a``
    names are used.
    """
    patterns = patterns or _LEGACY
    string_pairs = patterns.get("strings") or []
    access_pairs = patterns.get("access") or []
    if not string_pairs and not access_pairs:
        patterns = _LEGACY
        string_pairs = patterns["strings"]
        access_pairs = patterns["access"]

    map_dir = map_dir or os.path.join(root, "reconstructed")
    os.makedirs(map_dir, exist_ok=True)

    string_rows: list[str] = []
    access_rows: list[str] = []
    seen_strings: set[tuple[str, str]] = set()
    seen_access: set[str] = set()

    for dirpath, _dirs, files in os.walk(root):
        if os.path.relpath(dirpath, root).startswith("reconstructed"):
            continue
        for name in sorted(files):
            if not name.endswith(".java"):
                continue
            path = os.path.join(dirpath, name)
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    original = fh.read()
            except OSError:
                continue
            if "(" not in original:
                continue

            current = original

            def replace_string(match: re.Match) -> str:
                literal = match.group(1)
                units = _decode_literal(literal)
                holder = _placeholder(units)
                c16, c15, i15, i32 = _candidates(units)
                rel = os.path.relpath(path, root)
                line = current.count("\n", 0, match.start()) + 1
                key = (holder, literal)
                if key not in seen_strings:
                    seen_strings.add(key)
                    string_rows.append(
                        "\t".join([holder, literal, c16, c15, i15, i32, rel, str(line)])
                    )
                return f'"{holder}"'

            def make_access_replacer(class_name: str, method: str):
                def replace_access(match: re.Match) -> str:
                    index = match.group(1)
                    rel = os.path.relpath(path, root)
                    line = current.count("\n", 0, match.start()) + 1
                    key = f"{index}\t{rel}\t{line}"
                    if key not in seen_access:
                        seen_access.add(key)
                        access_rows.append(key)
                    return f"{class_name}.{method}({index} /*HA*/"

                return replace_access

            text = original
            for class_name, method in string_pairs:
                current = text
                text = _string_regex(class_name, method).sub(replace_string, text)
            for class_name, method in access_pairs:
                current = text
                text = _access_regex(class_name, method).sub(
                    make_access_replacer(class_name, method), text
                )
            if text != original:
                try:
                    with open(path, "w", encoding="utf-8") as fh:
                        fh.write(text)
                except OSError:
                    continue

    with open(os.path.join(map_dir, "strings.tsv"), "w", encoding="utf-8") as fh:
        fh.write("placeholder\tliteral\tunit0\tunit0_low15\tindex15\tindex32\tfile\tline\n")
        fh.write("\n".join(string_rows))
        if string_rows:
            fh.write("\n")
    with open(os.path.join(map_dir, "access.tsv"), "w", encoding="utf-8") as fh:
        fh.write("index\tfile\tline\n")
        fh.write("\n".join(access_rows))
        if access_rows:
            fh.write("\n")

    return {"strings": len(string_rows), "access": len(access_rows)}
