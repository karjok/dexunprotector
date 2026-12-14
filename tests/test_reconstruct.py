from pathlib import Path

from dexunprotector import reconstruct


SOURCE = r'''
class A {
    String a = ProtectedApp.s("\uf7dd");
    String b = ProtectedApp.s("ⰲ\u0001");
    String c = ProtectedApp.s("plain");
    void call() {
        LibApp.a(5867, this);
        LibApp.a(1234);
    }
}
'''


def test_annotate_tree(tmp_path):
    src = tmp_path / "sources" / "a"
    src.mkdir(parents=True)
    java = src / "A.java"
    java.write_text(SOURCE, encoding="utf-8")

    counts = reconstruct.annotate_tree(str(tmp_path))
    assert counts["strings"] == 3
    assert counts["access"] == 2

    text = java.read_text(encoding="utf-8")
    assert '"<STR:F7DD>"' in text
    assert '"<STR:2C32:0001>"' in text
    assert '"<STR:0070:006C:0061:0069:006E>"' in text
    assert "LibApp.a(5867 /*HA*/" in text
    assert "LibApp.a(1234 /*HA*/" in text

    strings = (tmp_path / "reconstructed" / "strings.tsv").read_text()
    assert "F7DD" in strings and "2C32:0001" in strings
    access = (tmp_path / "reconstructed" / "access.tsv").read_text()
    assert "5867" in access and "1234" in access

    # idempotent
    reconstruct.annotate_tree(str(tmp_path))
    text2 = java.read_text(encoding="utf-8")
    assert text2 == text


def test_decode_java_escapes():
    assert reconstruct._decode_literal(r"\uf7dd") == [0xF7DD]
    assert reconstruct._decode_literal("ⰲ\\u0001") == [0x2C32, 0x0001]
    assert reconstruct._decode_literal(r"a\nb") == [ord("a"), 0x0A, ord("b")]


def test_generic_patterns(tmp_path):
    src = tmp_path / "sources"
    src.mkdir()
    java = src / "B.java"
    java.write_text(
        'ProtectedApplication.s("\\uf7dd"); '
        'LibApplication.i(42, x); '
        'ProtectedApp.s("untouched");',
        encoding="utf-8",
    )
    counts = reconstruct.annotate_tree(
        str(tmp_path),
        patterns={
            "strings": [("ProtectedApplication", "s")],
            "access": [("LibApplication", "i")],
        },
    )
    assert counts == {"strings": 1, "access": 1}
    text = java.read_text(encoding="utf-8")
    assert '"<STR:F7DD>"' in text
    assert "LibApplication.i(42 /*HA*/" in text
    assert 'ProtectedApp.s("untouched")' in text
