"""Annotate jadx sources with DexProtector string/access information."""

from __future__ import annotations

import bisect
import collections
import os
import re

from . import stub

_GENERIC_STRING_RE = re.compile(
    r'\bProtected[A-Za-z0-9_$]*\.s\("((?:[^"\\]|\\.)*)"\)'
)
_GENERIC_ACCESS_RE = re.compile(
    r'\bLib[A-Za-z0-9_$]*\.(?:a|i)\((\d+)(?=\s*(?:/\*HA\*/)?[,)])'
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


_JADX_RENAMED_RE = re.compile(
    r'/\*\s*JADX INFO: renamed from:\s*(.*?)\s*(?:,\s*reason:[^*]*)?\*/'
)
_JADX_FROM_CLASS_RE = re.compile(r'//\s*from class:\s*(\S+)')
_CLASS_DECL_RE = re.compile(
    r'(?m)^[ \t]*(?:(?:public|protected|private|static|final|abstract|'
    r'strictfp|open|sealed|non-sealed|data|record)\s+)*'
    r'(?:class|interface|enum|@interface)\s+([^\s<{]+)'
)
_PACKAGE_RE = re.compile(r'(?m)^\s*package\s+([\w.]+)\s*;')
_UNRESOLVED_ANNOTATION_RE = re.compile(
    r'"((?:[^"\\]|\\.)*)"\s*/\* id: (<STR:[^>]*>) \*/'
)


def _source_package(text: str) -> str:
    match = _PACKAGE_RE.search(text)
    return match.group(1) if match else ""


def _path_parts(path: str, root: str) -> tuple[str, str] | None:
    rel = os.path.relpath(path, root).replace(os.sep, "/")
    if rel.startswith("sources/"):
        rel = rel[len("sources/"):]
    elif "/sources/" in rel:
        rel = rel.split("/sources/", 1)[1]
    if not rel.endswith(".java"):
        return None
    parts = rel[:-5].split("/")
    return ".".join(parts[:-1]), parts[-1]


def _descriptor_of(path: str, root: str,
                   aliases: dict[str, str] | None = None) -> str | None:
    parts = _path_parts(path, root)
    if parts is None:
        return None
    source_pkg, stem = parts
    orig_pkg = (aliases or {}).get(source_pkg, source_pkg)
    prefix = orig_pkg.replace(".", "/") + "/" if orig_pkg else ""
    return "L" + prefix + stem + ";"


def _mask_java(text: str) -> str:
    """Blank comments and literals while preserving length and newlines."""
    out = list(text)
    n = len(text)
    i = 0
    while i < n:
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
            continue
        if text.startswith('"""', i):
            j = text.find('"""', i + 3)
            j = n if j < 0 else j + 3
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
            continue
        char = text[i]
        if char in "\"'":
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == char:
                    j += 1
                    break
                if text[j] == "\n":
                    break
                j += 1
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
            continue
        i += 1
    return "".join(out)


def _dotted_descriptor(name: str) -> str:
    name = name.strip()
    if name.startswith("L") and name.endswith(";"):
        return name
    if "/" in name:
        return "L" + name.strip("L;") + ";"
    return "L" + name.replace(".", "/") + ";"


def _class_rename_before(lines: list[str], line_index: int) -> str | None:
    """Return the nearest class-level JADX renamed-from comment."""
    j = line_index - 1
    while j >= 0:
        stripped = lines[j].strip()
        if not stripped or stripped.startswith("@") \
                or stripped.startswith(("/*", "*", "//")):
            match = _JADX_RENAMED_RE.search(lines[j])
            if match:
                return match.group(1).strip()
            j -= 1
            continue
        break
    return None


def _tree_key(path: str, root: str) -> str:
    rel = os.path.relpath(path, root).replace(os.sep, "/")
    if "/sources/" in rel:
        return rel.split("/sources/", 1)[0]
    if rel.startswith("sources/"):
        return ""
    return os.path.dirname(rel)


def _collect_package_aliases(java_paths: list[tuple[str, str]]
                             ) -> dict[str, dict[str, str]]:
    """Map JADX-renamed source packages back to original DEX packages.

    Aliases are scoped per JADX source tree (each decompiled DEX can assign a
    different original package to the same synthetic ``pNNN`` name).  Only
    class-level ``JADX INFO: renamed from`` comments are considered, so
    field/method rename comments cannot affect package mapping.
    """
    counts: dict[tuple[str, str], collections.Counter] = {}
    for path, root in java_paths:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        parts = _path_parts(path, root)
        package = _source_package(text)
        if not package and parts is not None:
            package = parts[0]
        if not package:
            continue
        tree = _tree_key(path, root)
        masked = _mask_java(text)
        lines = text.splitlines()
        for match in _CLASS_DECL_RE.finditer(masked):
            line_index = text.count("\n", 0, match.start())
            name = _class_rename_before(lines, line_index)
            if not name or "." not in name:
                continue
            original_package = name.rsplit(".", 1)[0]
            if original_package:
                counts.setdefault((tree, package), collections.Counter())[
                    original_package
                ] += 1
    result: dict[str, dict[str, str]] = {}
    for (tree, package), counter in counts.items():
        result.setdefault(tree, {})[package] = counter.most_common(1)[0][0]
    return result


def _parse_java_layout(text: str, path: str, root: str,
                       aliases: dict[str, str]) -> tuple[list[tuple[int, int, str]],
                                                         str]:
    """Return class scopes ``(start, end, original_dex_descriptor)``."""
    masked = _mask_java(text)
    lines = text.splitlines()
    parts = _path_parts(path, root)
    path_package = parts[0] if parts else ""
    package = _source_package(text) or path_package
    original_package = aliases.get(package, package)

    braces: dict[int, int] = {}
    stack: list[int] = []
    for index, char in enumerate(masked):
        if char == "{":
            stack.append(index)
        elif char == "}" and stack:
            braces[stack.pop()] = index

    declarations = []
    for match in _CLASS_DECL_RE.finditer(masked):
        simple = match.group(1)
        start = match.start()
        open_index = masked.find("{", match.end())
        if open_index < 0:
            continue
        if ";" in masked[match.end():open_index]:
            continue
        close_index = braces.get(open_index)
        if close_index is None:
            continue
        line_index = text.count("\n", 0, start)
        declarations.append({
            "start": start,
            "open": open_index,
            "close": close_index,
            "simple": simple,
            "original": _class_rename_before(lines, line_index),
        })

    declarations.sort(key=lambda item: item["start"])
    active: list[dict] = []
    scopes: list[tuple[int, int, str]] = []
    for declaration in declarations:
        while active and not (
                active[-1]["open"] < declaration["open"] < active[-1]["close"]):
            active.pop()
        parent = active[-1] if active else None
        original = declaration["original"]
        if original:
            if "." in original or "$" in original or "/" in original:
                descriptor = _dotted_descriptor(original)
            elif parent is not None:
                descriptor = parent["descriptor"][:-1] + "$" + original + ";"
            else:
                prefix = original_package.replace(".", "/") + "/" \
                    if original_package else ""
                descriptor = "L" + prefix + original + ";"
        elif parent is not None:
            descriptor = parent["descriptor"][:-1] + "$" \
                + declaration["simple"] + ";"
        else:
            prefix = original_package.replace(".", "/") + "/" \
                if original_package else ""
            descriptor = "L" + prefix + declaration["simple"] + ";"
        declaration["descriptor"] = descriptor
        active.append(declaration)
        scopes.append((declaration["open"], declaration["close"], descriptor))

    # Anonymous/local classes carry their original binary name in a comment.
    offset = 0
    for line in text.splitlines(keepends=True):
        for match in _JADX_FROM_CLASS_RE.finditer(line):
            comment_start = offset + match.start()
            open_index = masked.rfind("{", max(0, comment_start - 512),
                                      comment_start)
            if open_index < 0:
                continue
            close_index = braces.get(open_index)
            if close_index is None:
                continue
            descriptor = _dotted_descriptor(match.group(1))
            scopes.append((open_index, close_index, descriptor))
        offset += len(line)

    stem = parts[1] if parts else os.path.splitext(os.path.basename(path))[0]
    fallback = "L" + (
        original_package.replace(".", "/") + "/"
        if original_package else ""
    ) + stem + ";"
    return scopes, fallback


def _scope_descriptor(scopes: list[tuple[int, int, str]], offset: int,
                      fallback: str) -> str:
    matching = [scope for scope in scopes if scope[0] < offset < scope[1]]
    if not matching:
        return fallback
    return min(matching, key=lambda scope: scope[1] - scope[0])[2]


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
        rf'\b{re.escape(class_name)}\.{re.escape(method)}'
        r'\((\d+)(?=\s*(?:/\*HA\*/)?[,)])'
    )


def _infer_descriptor(descriptor: str, index: int,
                      known_descriptors: set[str],
                      by_index: dict[int, list[str]]) -> str:
    """Recover a package-only remap when no JADX class comment exists.

    If the source file resolves to a descriptor absent from the recovered
    plaintext keys, the unique plaintext descriptor with the same token index
    and same simple class/binary name is a safe substitute.
    """
    if descriptor in known_descriptors:
        return descriptor
    simple = descriptor.rsplit("/", 1)[-1]
    matches = [
        candidate for candidate in by_index.get(index, ())
        if candidate.rsplit("/", 1)[-1] == simple
    ]
    if len(matches) == 1:
        return matches[0]
    return descriptor


def annotate_tree(root: str, patterns: dict | None = None,
                  plaintext: dict[tuple[int, str], str] | None = None
                  ) -> tuple[dict[str, int], dict, dict]:
    """Rewrite ``*.java`` under *root*.

    ``plaintext`` maps ``(token_index, caller_descriptor)`` to the decrypted
    literal.  Resolved calls become
    ``"text" /* original: "<token>"; id: <STR:...> */``; unresolved calls keep
    their original code and get an ID comment.  JADX class/package renames and
    nested/anonymous class scopes are resolved from JADX ``renamed from`` and
    ``from class`` comments.  The function returns
    ``(counts, string_positions, access_positions)`` where the position maps
    are keyed by ``(index, descriptor)``.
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

    java_paths: list[tuple[str, str]] = []
    for dirpath, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(files):
            if name.endswith(".java"):
                java_paths.append((os.path.join(dirpath, name), root))
    package_aliases = _collect_package_aliases(java_paths)
    plaintext_descriptors = {descriptor for _index, descriptor in plaintext}
    by_index: dict[int, list[str]] = {}
    for index, descriptor in plaintext:
        by_index.setdefault(index, []).append(descriptor)

    string_regexes = ([_GENERIC_STRING_RE] if generic_strings else
                      [_string_regex(class_name, method)
                       for class_name, method in string_pairs])
    access_regexes = ([_GENERIC_ACCESS_RE] if generic_access else
                      [_access_regex(class_name, method)
                       for class_name, method in access_pairs])

    for path, _root in java_paths:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                source_text = fh.read()
        except OSError:
            continue
        tree_aliases = package_aliases.get(_tree_key(path, root), {})
        scopes, fallback = _parse_java_layout(
            source_text, path, root, tree_aliases
        )
        line_starts = [0]
        for index, char in enumerate(source_text):
            if char == "\n":
                line_starts.append(index + 1)

        def line_of(offset: int) -> int:
            return bisect.bisect_right(line_starts, offset)

        matches: list[tuple[int, int, int, str, object]] = []
        for regex in string_regexes:
            for match in regex.finditer(source_text):
                matches.append((match.start(), match.end(), 0,
                                match.group(1), None))
        for match in _UNRESOLVED_ANNOTATION_RE.finditer(source_text):
            matches.append((match.start(), match.end(), 1,
                            match.group(1), match.group(2)))
        for regex in access_regexes:
            for match in regex.finditer(source_text):
                matches.append((match.start(), match.end(), 2,
                                match.group(1), match.group(0)))
        matches.sort(key=lambda item: (item[0], item[2]))

        pieces: list[str] = []
        last_end = 0
        changed = False
        for start, end, kind, body, extra in matches:
            if start < last_end:
                continue
            descriptor = _scope_descriptor(scopes, start, fallback)
            line = line_of(start)
            replacement = source_text[start:end]

            if kind == 0:  # Protected*.s("...") call
                units = _decode_literal(body)
                holder = _placeholder(units)
                index = _token_index(units)
                token = token_literal(units).replace("*/", "* /")
                value = None
                if index is not None:
                    descriptor = _infer_descriptor(
                        descriptor, index, plaintext_descriptors, by_index
                    )
                    string_positions.setdefault(
                        (index, descriptor), (path, line)
                    )
                    value = plaintext.get((index, descriptor))
                if value is not None:
                    resolved += 1
                    replacement = (
                        f'"{_java_literal(value)}" /* original: '
                        f'"{token}"; id: {holder} */'
                    )
                else:
                    unresolved += 1
                    replacement = f'"{body}" /* id: {holder} */'
            elif kind == 1:  # previously emitted unresolved annotation
                units = _decode_literal(body)
                holder = extra if isinstance(extra, str) else _placeholder(units)
                index = _token_index(units)
                token = token_literal(units).replace("*/", "* /")
                if index is not None:
                    descriptor = _infer_descriptor(
                        descriptor, index, plaintext_descriptors, by_index
                    )
                    string_positions.setdefault(
                        (index, descriptor), (path, line)
                    )
                    value = plaintext.get((index, descriptor))
                else:
                    value = None
                if value is not None:
                    resolved += 1
                    replacement = (
                        f'"{_java_literal(value)}" /* original: '
                        f'"{token}"; id: {holder} */'
                    )
                else:
                    unresolved += 1
            else:  # Hide-Access call
                index = int(body)
                access_positions[(index, descriptor)] = (path, line)
                base = extra if isinstance(extra, str) else source_text[start:end]
                if source_text[end:end + 7] != " /*HA*/":
                    replacement = base + " /*HA*/"

            if replacement != source_text[start:end]:
                pieces.append(source_text[last_end:start])
                pieces.append(replacement)
                last_end = end
                changed = True

        if changed:
            pieces.append(source_text[last_end:])
            new_text = "".join(pieces)
            try:
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(new_text)
            except OSError:
                continue

    return (
        {"strings": resolved, "unresolved": unresolved,
         "access": len(access_positions)},
        string_positions,
        access_positions,
    )
