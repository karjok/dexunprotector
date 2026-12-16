"""Annotate jadx sources with DexProtector string/access information."""

from __future__ import annotations

import os
import re

from . import stub

_GENERIC_STRING_RE = re.compile(
    r'\bProtected[A-Za-z0-9_$]*\.s\("((?:[^"\\]|\\.)*)"\)'
)
_GENERIC_ACCESS_RE = re.compile(
    r'\bLib[A-Za-z0-9_$]*\.(?:a|i)\((\d+)(?=[,)])'
)

_ESCAPES = {
    "b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r",
    '"': '"', "'": "'", "\\": "\\",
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


def _token_index(units: list[int]) -> int | None:
    if not 1 <= len(units) <= 2:
        return None
    return units[0] | ((units[1] << 16) if len(units) == 2 else 0)


def _descriptor_of(path: str, root: str) -> str | None:
    rel = os.path.relpath(path, root).replace(os.sep, "/")
    if rel.startswith("sources/"):
        rel = rel[len("sources/"):]
    elif "/sources/" in rel:
        rel = rel.split("/sources/", 1)[1]
    if not rel.endswith(".java"):
        return None
    return "L" + rel[:-5] + ";"


def source_literal(text: str) -> str:
    """Escape *text* so it is readable as a Java string literal body."""
    out: list[str] = []
    for char in text:
        code = ord(char)
        if char == "\\":
            out.append("\\\\")
        elif char == '"':
            out.append('\\"')
        elif char == "\n":
            out.append("\\n")
        elif char == "\r":
            out.append("\\r")
        elif char == "\t":
            out.append("\\t")
        elif code < 0x20 or code > 0x7E or 0xD800 <= code <= 0xDFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(char)
    return "".join(out)


def token_literal(units: list[int]) -> str:
    """Return a canonical Java source form of a token's UTF-16 units."""
    return source_literal("".join(chr(unit) for unit in units))


def _java_literal(text: str) -> str:
    out: list[str] = []
    for char in text:
        code = ord(char)
        if char == "\\":
            out.append("\\\\")
        elif char == '"':
            out.append('\\"')
        elif char == "\n":
            out.append("\\n")
        elif char == "\r":
            out.append("\\r")
        elif char == "\t":
            out.append("\\t")
        elif code < 0x20 or code == 0x7F or 0xD800 <= code <= 0xDFFF:
            out.append(f"\\u{code:04x}")
        elif code > 0xFFFF:
            code -= 0x10000
            out.append(
                f"\\u{0xD800 + (code >> 10):04x}"
                f"\\u{0xDC00 + (code & 0x3FF):04x}"
            )
        else:
            out.append(char)
    return "".join(out)


def _string_regex(class_name: str, method: str) -> re.Pattern:
    return re.compile(
        rf'\b{re.escape(class_name)}\.{re.escape(method)}'
        r'\("((?:[^"\\]|\\.)*)"\)'
    )


def _access_regex(class_name: str, method: str) -> re.Pattern:
    return re.compile(
        rf'\b{re.escape(class_name)}\.{re.escape(method)}\((\d+)(?=[,)])'
    )


def annotate_tree(root: str, patterns: dict | None = None,
                  plaintext: dict[tuple[int, str], str] | None = None
                  ) -> tuple[dict[str, int], dict, dict]:
    """Rewrite ``*.java`` under *root*.

    ``plaintext`` maps ``(token_index, caller_descriptor)`` to the decrypted
    literal.  Resolved calls become
    ``"text" /* original: "<token>"; id: <STR:...> */``; unresolved calls keep
    their original code and get an ID comment.  The function returns
    ``(counts, string_positions, access_positions)`` where the position maps
    are keyed by ``(index, descriptor)`` and ``(index, descriptor)``.
    """
    plaintext = plaintext or {}
    patterns = patterns or {}
    string_pairs = patterns.get("strings") or []
    access_pairs = patterns.get("access") or []
    generic_strings = not string_pairs
    generic_access = not access_pairs

    string_positions: dict[tuple[int, str], tuple[str, int]] = {}
    access_positions: dict[tuple[int, str], tuple[str, int]] = {}
    resolved = 0
    unresolved = 0

    for dirpath, _dirs, files in os.walk(root):
        for name in sorted(files):
            if not name.endswith(".java"):
                continue
            path = os.path.join(dirpath, name)
            descriptor = _descriptor_of(path, root)
            if descriptor is None:
                continue
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    original = fh.read()
            except OSError:
                continue
            if "(" not in original:
                continue

            text = original

            def replace_string(match: re.Match) -> str:
                nonlocal resolved, unresolved
                literal = match.group(1)
                units = _decode_literal(literal)
                holder = _placeholder(units)
                line = text.count("\n", 0, match.start()) + 1
                index = _token_index(units)
                original = token_literal(units).replace("*/", "* /")
                if index is not None:
                    string_positions.setdefault(
                        (index, descriptor), (path, line)
                    )
                    value = plaintext.get((index, descriptor))
                    if value is not None:
                        resolved += 1
                        return (
                            f'"{_java_literal(value)}" /* original: '
                            f'"{original}"; id: {holder} */'
                        )
                unresolved += 1
                return f'"{literal}" /* id: {holder} */'

            if generic_strings:
                text = _GENERIC_STRING_RE.sub(replace_string, text)
            else:
                for class_name, method in string_pairs:
                    text = _string_regex(class_name, method).sub(
                        replace_string, text
                    )

            if generic_access:
                def replace_generic_access(match: re.Match) -> str:
                    index = int(match.group(1))
                    line = text.count("\n", 0, match.start()) + 1
                    access_positions[(index, descriptor)] = (path, line)
                    return match.group(0) + " /*HA*/"

                text = _GENERIC_ACCESS_RE.sub(replace_generic_access, text)
            else:
                for class_name, method in access_pairs:
                    def replace_access(match: re.Match,
                                       class_name=class_name,
                                       method=method) -> str:
                        index = int(match.group(1))
                        line = text.count("\n", 0, match.start()) + 1
                        access_positions[(index, descriptor)] = (path, line)
                        return f"{class_name}.{method}({index} /*HA*/"

                    text = _access_regex(class_name, method).sub(
                        replace_access, text
                    )

            if text != original:
                try:
                    with open(path, "w", encoding="utf-8") as fh:
                        fh.write(text)
                except OSError:
                    continue

    return (
        {"strings": resolved, "unresolved": unresolved,
         "access": len(access_positions)},
        string_positions,
        access_positions,
    )
