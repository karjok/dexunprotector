from dexunprotector.keys import load


def test_bundled_keys_empty():
    assert load() == []


def test_user_db_merge(tmp_path, monkeypatch):
    from dexunprotector import keys

    path = tmp_path / "keys.json"
    path.write_text('{"keys": [{"id": "x", "header": "ab"}]}')
    monkeypatch.setattr(keys, "user_path", lambda: str(path))
    assert any(item.get("id") == "x" for item in keys.load_default())
