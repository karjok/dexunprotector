import json
import os

from dexunprotector import core


def test_jadx_project_lists_and_expands_each_dex(tmp_path):
    written = [
        ("decrypted_app.dex", b"app"),
        ("decrypted_classes1.dex", b"classes"),
        ("public_classes.dex", b"public"),
    ]
    report = core.Report(apk="app.apk", out_dir=str(tmp_path))
    core._write_jadx_project(str(tmp_path), written, report)

    path = os.path.join(
        str(tmp_path), os.path.basename(os.path.normpath(str(tmp_path))) + ".jadx"
    )
    project = json.loads(open(path, encoding="utf-8").read())
    assert project["files"] == [name for name, _ in written]
    assert "t:Inputs" in project["treeExpansionsV2"]
    assert "t:Inputs/Files" in project["treeExpansionsV2"]
    for name, _ in written:
        assert f"t:Inputs/Files/{name}" in project["treeExpansionsV2"]
