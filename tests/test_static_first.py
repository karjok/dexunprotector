import zipfile

from dexunprotector import core, derive as derive_mod, keys as keys_mod


def _fake_apk(path):
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"x")
    return str(path)


def test_auto_derive_miss_is_not_an_error(tmp_path, monkeypatch):
    path = _fake_apk(tmp_path / "base.apk")
    monkeypatch.setattr(core.apk, "assets", lambda p: {"assets/assets.dat": b"A" * 64})
    monkeypatch.setattr(core.apk, "manifest_package", lambda p: None)
    monkeypatch.setattr(derive_mod, "derive_header", lambda *a, **k: None)
    monkeypatch.setattr(keys_mod, "load_default", lambda: [])
    monkeypatch.setattr(keys_mod, "lookup", lambda *a, **k: (None, None))

    report = core.unprotect(path, derive="auto")
    assert report.error is None
    assert any("no key" in warning for warning in report.warnings)


def test_strict_derive_miss_is_an_error(tmp_path, monkeypatch):
    path = _fake_apk(tmp_path / "base.apk")
    monkeypatch.setattr(core.apk, "assets", lambda p: {"assets/assets.dat": b"A" * 64})
    monkeypatch.setattr(derive_mod, "derive_header", lambda *a, **k: None)

    report = core.unprotect(path, derive=True)
    assert report.error and "no key" in report.error


def test_split_set_merges_all_apks(tmp_path, monkeypatch):
    base = _fake_apk(tmp_path / "base.apk")
    split = _fake_apk(tmp_path / "split.apk")
    captured = {}

    def fake_unprotect(apk_path, out_dir=None, **kwargs):
        captured["path"] = apk_path
        captured["base"] = kwargs.get("base_apk")
        captured["extra"] = kwargs.get("extra_apks")
        captured["derive"] = kwargs.get("derive")
        return core.Report(apk=apk_path, out_dir=out_dir or "")

    monkeypatch.setattr(core, "unprotect", fake_unprotect)
    reports = core.unprotect_all(str(tmp_path), derive="auto")
    assert len(reports) == 1
    assert captured["path"] == base
    assert captured["base"] == base
    assert captured["extra"] == [split]
    assert captured["derive"] == "auto"
