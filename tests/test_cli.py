import pytest

from dexunprotector import cli
from dexunprotector.cli import _looks_like_package


def test_package_detection(tmp_path):
    assert _looks_like_package("com.example.app")
    assert not _looks_like_package("missing.apk")
    assert not _looks_like_package("some/dir")

    apk = tmp_path / "app.apk"
    apk.write_bytes(b"x")
    assert not _looks_like_package(str(apk))


def test_jadx_warns_when_jadx_is_missing(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli.shutil, "which", lambda _name: None)
    with pytest.raises(SystemExit):
        cli.main([
            "--no-banner",
            "--jadx",
            str(tmp_path / "missing.apk"),
        ])
    assert "jadx not found on PATH" in capsys.readouterr().out


def test_keyboard_interrupt_returns_130(tmp_path, monkeypatch, capsys):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"x")

    def interrupt(*_args, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "unprotect_all", interrupt)
    code = cli.main(["--no-banner", str(apk)])
    captured = capsys.readouterr()
    assert code == 130
    assert "interrupted by user" in captured.err
