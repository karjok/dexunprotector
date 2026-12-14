import zipfile
from pathlib import Path

from dexunprotector.apk import iter_apks


def _apk(path):
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"x")


def test_directory(tmp_path):
    _apk(tmp_path / "base.apk")
    _apk(tmp_path / "split_config.apk")
    names = [Path(p).name for p in iter_apks(str(tmp_path))]
    assert names == ["base.apk", "split_config.apk"]


def test_bundle(tmp_path):
    _apk(tmp_path / "base.apk")
    _apk(tmp_path / "split.apk")
    bundle = tmp_path / "app.apks"
    with zipfile.ZipFile(bundle, "w") as zf:
        zf.write(tmp_path / "base.apk", "base.apk")
        zf.write(tmp_path / "split.apk", "split_config.arm64_v8a.apk")
    paths = list(iter_apks(str(bundle)))
    assert len(paths) == 2
    assert {Path(p).name for p in paths} == {"base.apk", "split_config.arm64_v8a.apk"}
    assert all(Path(p).is_file() for p in paths)


def _apk_entries(path, names):
    with zipfile.ZipFile(path, "w") as zf:
        for name in names:
            zf.writestr(name, b"x")


def test_nested_directory(tmp_path):
    nested = tmp_path / "splits"
    nested.mkdir()
    _apk(tmp_path / "base.apk")
    _apk(nested / "split.apk")
    names = [Path(p).name for p in iter_apks(str(tmp_path))]
    assert names == ["base.apk", "split.apk"]


def test_base_apk_prefers_manifest_and_classes(tmp_path):
    from dexunprotector.apk import base_apk

    base = tmp_path / "base.apk"
    split = tmp_path / "split.apk"
    _apk_entries(base, ["AndroidManifest.xml", "classes.dex"])
    _apk_entries(split, ["assets/assets.dat"])
    assert Path(base_apk([str(split), str(base)])).name == "base.apk"

