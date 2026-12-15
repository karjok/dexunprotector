import argparse
import os
import re
import shutil
import sys
import time

from . import __version__, apk, chacha, derive
from .core import unprotect, unprotect_all
from .keys import user_path
from .runtime import capture, save_keys
from .ui import Printer, format_size


def _looks_like_package(value):
    if os.path.exists(value):
        return False
    if value.lower().endswith((".apk", ".apks", ".xapk", ".apkm", ".aab", ".zip")):
        return False
    return bool(re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+", value))


def _pull_target(package, args, ui):
    ui.step(f"Pulling {package}")
    dest = os.path.join(args.out or "dexunprotector_out", "_apk", package)
    pulled = apk.pull_package(package, args.serial, dest)
    for path in pulled:
        ui.item(f"{os.path.basename(path)}  {format_size(os.path.getsize(path))}")
    return pulled


def _package_and_apk(target):
    paths = list(apk.iter_apks(target))
    if not paths:
        return None, None
    base = apk.base_apk(paths) or paths[0]
    package = apk.manifest_package(base)
    for path in paths:
        if apk.assets(path):
            return package, path
    return package, base


def main(argv=None):
    parser = argparse.ArgumentParser(prog="dexunprotector")
    parser.add_argument("apk", nargs="*",
                        help="APK file, split-APK directory, "
                             ".apks/.xapk/.apkm bundle, or installed package")
    parser.add_argument("--capture", metavar="PACKAGE",
                        help="capture the container header at runtime (root required)")
    parser.add_argument("--capture-wait", type=int, default=10000,
                        help="milliseconds to wait for the app and core")
    parser.add_argument("--capture-duration", type=int, default=8000,
                        help="milliseconds to capture after the core is found")
    parser.add_argument("--derive", action="store_true",
                        help="force strict offline header derivation "
                             "(fails when the build has no profile)")
    parser.add_argument("--no-derive", action="store_true",
                        help="disable automatic static derivation")
    parser.add_argument("--runtime", action="store_true",
                        help="allow runtime capture on a key miss "
                             "(root + connected device; off by default)")
    parser.add_argument("--serial", help="adb device serial")
    parser.add_argument("-o", "--out", default=None, help="output directory")
    parser.add_argument("--header", help="44-byte header as 88 hex chars")
    parser.add_argument("--table-header", metavar="HEX",
                        help="44-byte resource-table header (hex)")
    parser.add_argument("--string-header", metavar="HEX",
                        help="66-byte string-table header (hex)")
    parser.add_argument("--keys", default=None, help="custom key database JSON")
    parser.add_argument("--max-ct", type=int, default=None,
                        help="maximum ciphertext bytes per container frame")
    parser.add_argument("--jadx", action="store_true",
                        help="decompile extracted DEX with jadx")
    parser.add_argument("--reconstruct", action="store_true",
                        help="deprecated alias for --jadx; annotation is "
                             "automatic when jadx sources are produced")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="show extraction warnings and details")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="suppress the banner and status messages")
    parser.add_argument("--no-color", action="store_true",
                        help="disable ANSI colors")
    parser.add_argument("--no-banner", action="store_true",
                        help="hide the banner")
    parser.add_argument("--selftest", action="store_true",
                        help="run built-in self-tests")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)

    def _hex_header(value, size, label):
        if value is None:
            return None
        try:
            raw = bytes.fromhex(value)
        except ValueError:
            parser.error(f"{label} is not hex")
        if len(raw) != size:
            parser.error(f"{label} must be {size} bytes ({size * 2} hex chars)")
        return raw

    table_header = _hex_header(args.table_header, 44, "--table-header")
    string_header = _hex_header(args.string_header, 66, "--string-header")
    if (table_header is None) != (string_header is None):
        parser.error("--table-header and --string-header must be used together")

    ui = Printer(
        color=False if args.no_color else None,
        quiet=args.quiet,
        show_banner=not args.no_banner,
    )
    started = time.monotonic()
    progress = None if args.quiet else ui.step

    if args.selftest:
        ui.banner(__version__)
        ok = True
        if chacha.selftest():
            ui.ok("ChaCha8 selftest passed")
        else:
            ui.error("ChaCha8 selftest failed")
            ok = False
        if derive.selftest():
            ui.ok("Derivation selftest passed")
        else:
            ui.error("Derivation selftest failed")
            ok = False
        return 0 if ok else 1

    if args.header and args.derive:
        parser.error("use either --header or --derive")
    if args.derive and args.no_derive:
        parser.error("use either --derive or --no-derive")
    if args.capture and args.runtime:
        parser.error("use either --capture or --runtime")
    if args.capture and args.header:
        parser.error("use either --capture or --header")
    if args.capture and (args.derive or args.no_derive):
        parser.error("--capture does not combine with --derive/--no-derive")
    if args.derive and args.runtime:
        parser.error("use either --derive or --runtime")
    if args.capture and args.apk:
        parser.error("--capture does not take positional APK arguments")

    ui.banner(__version__)

    if args.no_derive:
        derive_mode = False
    elif args.derive:
        derive_mode = True
    else:
        derive_mode = "auto"
    jadx_mode = args.jadx or args.reconstruct
    if jadx_mode and shutil.which("jadx") is None:
        ui.warn("jadx not found on PATH; Java sources will not be generated")

    if args.capture:
        ui.step(f"Capturing container header for {args.capture}")
        dest = os.path.join(args.out or "dexunprotector_out", "_apk", args.capture)
        try:
            result = capture(
                args.capture,
                args.serial,
                dest=dest,
                wait_ms=args.capture_wait,
                capture_ms=args.capture_duration,
            )
        except Exception as exc:
            ui.error(f"capture failed: {exc}")
            return 1
        if args.verbose and result.log:
            print(result.log)
        if not result.keys:
            if result.headers:
                ui.warn(f"Captured {len(result.headers)} header(s), "
                        f"but none decrypt a DEX container")
            else:
                ui.error("no valid container header captured")
            return 1

        best = result.best
        keys_path = args.keys or user_path()
        save_keys(keys_path, result.keys)
        ui.ok(f"Captured key  {best.header[:16]}...")
        ui.item(f"saved to {keys_path}")

        if not args.out:
            ui.summary([], time.monotonic() - started, note="1 key captured")
            return 0

        reports = []
        for apk_path in result.apk_paths:
            out_dir = os.path.join(args.out, os.path.splitext(os.path.basename(apk_path))[0])
            report = unprotect(
                apk_path,
                out_dir,
                header=best.header,
                jadx=jadx_mode,
                reconstruct=args.reconstruct,
                max_ct=args.max_ct,
                verbose=args.verbose,
                table_header=table_header,
                string_header=string_header,
                progress=progress,
            )
            if not report.assets and not args.verbose:
                continue
            ui.report(report, args.verbose)
            reports.append(report)
        ui.summary(reports, time.monotonic() - started)
        return 0 if any(report.ok for report in reports) else 1

    targets = []
    for target in args.apk:
        if os.path.exists(target):
            targets.append({"path": target, "package": None, "protector": [target]})
        elif _looks_like_package(target):
            try:
                pulled = _pull_target(target, args, ui)
            except Exception as exc:
                ui.error(f"pull failed for {target}: {exc}")
                continue
            if pulled:
                path = pulled[0] if len(pulled) == 1 else os.path.dirname(pulled[0])
                targets.append({"path": path, "package": target,
                                "protector": pulled})
        else:
            ui.error(f"not found: {target}")

    unique = {}
    for item in targets:
        unique.setdefault(item["path"], item)
    targets = list(unique.values())
    if not targets:
        parser.error("at least one APK, split directory, or package is required")

    reports = []
    for item in targets:
        target = item["path"]
        try:
            current = unprotect_all(
                target,
                args.out,
                header=args.header,
                keys_path=args.keys,
                derive=derive_mode,
                jadx=jadx_mode,
                reconstruct=args.reconstruct,
                max_ct=args.max_ct,
                verbose=args.verbose,
                table_header=table_header,
                string_header=string_header,
                progress=progress,
            )
        except Exception as exc:
            ui.error(f"{target}: {exc}")
            continue

        missing = any(
            (report.error and "no key" in report.error)
            or any("no key" in warning for warning in report.warnings)
            for report in current
        )
        protected = any(apk.has_protector(path) for path in item["protector"])
        if missing and args.runtime and not args.header and protected:
            package = item["package"]
            apk_path = target
            if package is None:
                package, apk_path = _package_and_apk(target)
            if package:
                ui.step(f"No key for {package}; capturing from device")
                try:
                    result = capture(
                        package,
                        args.serial,
                        apk_path=apk_path,
                        wait_ms=args.capture_wait,
                        capture_ms=args.capture_duration,
                    )
                except Exception as exc:
                    ui.error(f"runtime capture failed: {exc}")
                    result = None
                if result and result.best:
                    keys_path = args.keys or user_path()
                    save_keys(keys_path, result.keys)
                    ui.ok(f"Captured key  {result.best.header[:16]}...")
                    ui.item(f"saved to {keys_path}")
                    current = unprotect_all(
                        target,
                        args.out,
                        header=result.best.header,
                        keys_path=args.keys,
                        derive=False,
                        jadx=jadx_mode,
                        reconstruct=args.reconstruct,
                        max_ct=args.max_ct,
                        verbose=args.verbose,
                        progress=progress,
                    )
                elif result and result.headers:
                    ui.warn(f"Captured {len(result.headers)} header(s), "
                            f"but no DEX container was found")

        for report in current:
            if not report.assets and not args.verbose:
                continue
            ui.report(report, args.verbose)
            reports.append(report)

    ui.summary(reports, time.monotonic() - started)
    return 0 if any(report.ok for report in reports) else 1


if __name__ == "__main__":
    sys.exit(main())
