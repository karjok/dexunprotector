import json

from dexunprotector.runtime import HELPER, CapturedKey, parse_hits, save_keys


def test_parse_hits():
    header = "ab" * 44
    log = (
        "core 1000 5dfbc 123\n"
        f"hit {header} 133160 7293727b20 b40000761a1317d0 72a8fd1fbc\n"
        "done 1\n"
    )
    assert parse_hits(log) == [header]


def test_helper_present():
    assert HELPER.exists()
    assert HELPER.stat().st_size > 100_000


def test_save_keys_deduplicates(tmp_path):
    header = "cd" * 44
    key = CapturedKey(
        package="com.example.app",
        header=header,
        asset="assets/assets.dat",
        assets_sha256="ef" * 32,
        apk_path="/tmp/app.apk",
        apk_sha256="01" * 32,
        cert_sha256="23" * 32,
        dexes=2,
    )
    path = tmp_path / "nested" / "keys.json"
    save_keys(str(path), [key])
    save_keys(str(path), [key])
    data = json.loads(path.read_text())
    assert len(data["keys"]) == 1
    assert data["keys"][0]["header"] == header
    assert data["keys"][0]["id"] == "com.example.app"


def test_save_keys_accepts_list_database(tmp_path):
    header = "cd" * 44
    key = CapturedKey(
        package="com.example.app",
        header=header,
        asset="assets/assets.dat",
        assets_sha256="ef" * 32,
        apk_path="/tmp/app.apk",
        apk_sha256="01" * 32,
        cert_sha256="23" * 32,
        dexes=2,
    )
    path = tmp_path / "keys.json"
    path.write_text(json.dumps([{"id": "old", "header": "ab" * 44}]))
    save_keys(str(path), [key])
    data = json.loads(path.read_text())
    assert len(data["keys"]) == 2
    assert data["keys"][1]["header"] == header
