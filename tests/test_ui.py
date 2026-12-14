from dexunprotector.ui import Printer, format_size


def test_format_size():
    assert format_size(512) == "512 B"
    assert format_size(1536) == "1.5 KB"
    assert format_size(5 * 1024 * 1024) == "5.0 MB"


def test_table(capsys):
    ui = Printer(color=False, show_banner=False)
    ui.table(["KIND", "CLASSES"], [["APP", "1,234"]], ["left", "right"])
    output = capsys.readouterr().out
    assert "KIND" in output
    assert "APP" in output
    assert "1,234" in output


def test_quiet_hides_banner(capsys):
    ui = Printer(color=False, quiet=True)
    ui.banner("1.0.0")
    assert capsys.readouterr().out == ""


def test_banner_contains_version(capsys):
    ui = Printer(color=False, show_banner=True)
    ui.banner("1.0.0")
    output = capsys.readouterr().out
    assert any(f"{bar}  dex(un)protector  v1.0.0" in output for bar in ("│", "|"))
    assert any(f"\n{bar}\n" in output for bar in ("│", "|"))
    assert any(
        f"{bar}  offline DEX extractor for DexProtector APKs" in output
        for bar in ("│", "|")
    )
    assert any(f"{bar}  by Karjok Pangesty" in output for bar in ("│", "|"))
    assert "╭" not in output
    assert "╰" not in output


def test_banner_colors_bar_un_and_author(capsys):
    ui = Printer(color=True, show_banner=True)
    ui.banner("1.0.0")
    output = capsys.readouterr().out
    assert any(
        f"\033[36m{bar}\033[0m  " in output for bar in ("│", "|")
    )
    assert "\033[36m(un)" in output
    assert "\033[90mby Karjok Pangesty" in output
