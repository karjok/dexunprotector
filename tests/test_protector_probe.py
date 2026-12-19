import zipfile

from dexunprotector import apk, core, derive as derive_mod, keys as keys_mod
from dexunprotector.ui import Printer


def _zip(path, entries):
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return str(path)


def test_protector_marker_probe(tmp_path):
    plain = _zip(tmp_path / "plain.apk", {
        "AndroidManifest.xml": b"x",
        "classes.dex": b"dex\n039\0",
    })
    assert apk.protector_markers(plain) == []
    assert apk.has_protector(plain) is False

    with_lib = _zip(tmp_path / "lib.apk", {
        "AndroidManifest.xml": b"x",
        "lib/arm64-v8a/libdexprotector.so": b"x",
    })
    assert apk.has_protector(with_lib) is True
    assert any("libdexprotector.so" in name
               for name in apk.protector_markers(with_lib))

    with_asset = _zip(tmp_path / "asset.apk", {
        "AndroidManifest.xml": b"x",
        "assets/se.dat": b"x",
    })
    assert apk.has_protector(with_asset) is True
    assert "assets/se.dat" in apk.protector_markers(with_asset)

    with_plain_dat = _zip(tmp_path / "plain_dat.apk", {
        "AndroidManifest.xml": b"x",
        "assets/assets.dat": b"x",
    })
    assert apk.protector_markers(with_plain_dat) == []

    with_dexprotector_dat = _zip(tmp_path / "dexprotector_dat.apk", {
        "AndroidManifest.xml": b"x",
        "assets/assets.dat": b"x",
        "classes.dex": b"dex\n039\0Lcom/dexprotector/example;",
    })
    assert apk.protector_markers(with_dexprotector_dat) == ["assets/assets.dat"]


def test_unprotected_warning_in_report_and_cli(tmp_path, monkeypatch, capsys):
    path = _zip(tmp_path / "plain.apk", {"AndroidManifest.xml": b"x"})
    monkeypatch.setattr(core.apk, "assets",
                        lambda _p: {"DebugProbesKt.bin": b"x" * 64})
    monkeypatch.setattr(core.apk, "manifest_package", lambda _p: None)
    monkeypatch.setattr(derive_mod, "derive_header", lambda *a, **k: None)
    monkeypatch.setattr(keys_mod, "load_default", lambda: [])
    monkeypatch.setattr(keys_mod, "lookup", lambda *a, **k: (None, None))

    report = core.unprotect(path, out_dir=str(tmp_path / "out"), derive="auto")
    assert apk.NO_PROTECTOR_WARNING in report.warnings

    ui = Printer(color=False, show_banner=False)
    ui.report(report, verbose=False)
    assert apk.NO_PROTECTOR_WARNING in capsys.readouterr().out


def test_protected_marker_suppresses_unprotected_warning(tmp_path, monkeypatch):
    path = _zip(tmp_path / "protected.apk", {
        "AndroidManifest.xml": b"x",
        "assets/assets.dat": b"x",
        "classes.dex": b"dex\n039\0Lcom/dexprotector/example;",
    })
    monkeypatch.setattr(core.apk, "assets",
                        lambda _p: {"assets/assets.dat": b"x" * 64})
    monkeypatch.setattr(core.apk, "manifest_package", lambda _p: None)
    monkeypatch.setattr(derive_mod, "derive_header", lambda *a, **k: None)
    monkeypatch.setattr(keys_mod, "load_default", lambda: [])
    monkeypatch.setattr(keys_mod, "lookup", lambda *a, **k: (None, None))

    report = core.unprotect(path, out_dir=str(tmp_path / "out"), derive="auto")
    assert apk.NO_PROTECTOR_WARNING not in report.warnings
