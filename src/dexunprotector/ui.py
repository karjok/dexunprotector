from __future__ import annotations

import os
import sys

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
GREY = "\033[90m"
GREEN = "\033[32m"
CYAN = "\033[36m"
YELLOW = "\033[33m"
RED = "\033[31m"


def _utf8() -> bool:
    encoding = (sys.stdout.encoding or "").lower().replace("-", "")
    return encoding.startswith("utf")


def format_size(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{int(value)} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{size} B"


class Printer:
    def __init__(self, color=None, quiet=False, show_banner=True):
        if color is None:
            color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
        self.color = color
        self.quiet = quiet
        self.show_banner = show_banner and not quiet
        self._reports = 0

    def _paint(self, text, code):
        if not self.color or not code:
            return text
        return code + text + RESET

    def _line(self, prefix, message, code):
        if not self.quiet:
            print(f"{self._paint(prefix, code)} {message}")

    def banner(self, version):
        if not self.show_banner:
            return
        bar = self._paint("│" if _utf8() else "|", CYAN)
        title = (
            self._paint("dex", BOLD)
            + self._paint("(un)", BOLD + CYAN)
            + self._paint("protector", BOLD)
        )
        ver = self._paint(f"v{version}", DIM)
        print()
        print(f"{bar}  {title}  {ver}")
        print(bar)
        print(f"{bar}  {self._paint('offline DEX extractor for DexProtector APKs', DIM)}")
        print(f"{bar}  {self._paint('by Karjok Pangesty', GREY)}")
        print()
        print()

    def step(self, message):
        self._line("[*]", message, CYAN)

    def item(self, message):
        if not self.quiet:
            print(f"    {self._paint(message, DIM)}")

    def ok(self, message):
        self._line("[+]", message, GREEN)

    def warn(self, message):
        self._line("[!]", message, YELLOW)

    def error(self, message):
        print(f"{self._paint('[-]', RED)} {message}")

    def heading(self, message):
        if not self.quiet:
            print(self._paint(message, BOLD))

    def kv(self, key, value):
        if not self.quiet:
            print(f"  {self._paint(key.ljust(10), DIM)} {value}")

    def table(self, headers, rows, aligns=None):
        if not rows:
            return
        aligns = aligns or ["left"] * len(headers)
        data = [[str(cell) for cell in row] for row in rows]
        widths = [len(str(header)) for header in headers]
        for row in data:
            for index, cell in enumerate(row):
                widths[index] = max(widths[index], len(cell))

        border = "+" + "+".join("-" * (width + 2) for width in widths) + "+"

        def render(values, style=None):
            cells = []
            for value, width, align in zip(values, widths, aligns):
                text = value.rjust(width) if align == "right" else value.ljust(width)
                cells.append(" " + (self._paint(text, style) if style else text) + " ")
            print("|" + "|".join(cells) + "|")

        print(border)
        render([str(header) for header in headers], BOLD)
        print(border)
        for row in data:
            render(row)
        print(border)

    def report(self, report, verbose=False):
        if self._reports and not self.quiet:
            print()
        self._reports += 1
        self.heading(f"Target  {os.path.basename(report.apk)}")
        forced = [warning for warning in report.warnings
                  if warning.startswith("no DexProtector artifacts found")]
        if report.error:
            self.error(report.error)
            for warning in forced:
                self.warn(warning)
            return
        if report.key_source:
            self.kv("Key", report.key_source)
        for item in report.containers:
            self.kv("Container", f"{item.asset} @ 0x{item.offset:x}  "
                                 f"{format_size(item.plaintext_size)}")
        rows = [
            [
                item.visibility,
                "APP" if item.kind == "app" else item.kind,
                f"{item.classes:,}",
                f"{item.strings:,}",
                format_size(item.file_size),
                item.sha256[:12],
                os.path.basename(item.path),
            ]
            for item in report.dexes
        ]
        self.table(
            ["VIS", "KIND", "CLASSES", "STRINGS", "SIZE", "SHA-256", "FILE"],
            rows,
            ["left", "left", "right", "right", "right", "left", "left"],
        )
        if not report.dexes:
            self.warn("no DEX found in the container")
        for label, path in report.maps.items():
            self.kv("Map", f"{label}: {path}")
        for warning in forced:
            self.warn(warning)
        if verbose:
            for warning in report.warnings:
                if warning in forced:
                    continue
                self.warn(warning)

    def rule(self):
        if not self.quiet:
            print(self._paint(("─" if _utf8() else "-") * 64, DIM))

    def summary(self, reports, elapsed, note=None):
        total = sum(len(report.dexes) for report in reports)
        targets = len(reports)
        target_word = "target" if targets == 1 else "targets"
        separator = " · " if _utf8() else " | "
        line = f"{total} DEX{separator}{targets} {target_word}{separator}{elapsed:.1f}s"
        if note:
            line += f"{separator}{note}"
        self.rule()
        print(self._paint("Summary  ", BOLD) + line)
        outputs = []
        for report in reports:
            if report.dexes and report.out_dir not in outputs:
                outputs.append(report.out_dir)
        for output in outputs:
            print(self._paint("Output   ", DIM) + output)
