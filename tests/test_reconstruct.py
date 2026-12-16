from pathlib import Path

from dexunprotector import reconstruct


SOURCE = r'''
class A {
    String a = ProtectedApp.s("\uf7dd");
    String b = ProtectedApp.s("\u2c32\u0001");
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

    counts, positions, access_positions = reconstruct.annotate_tree(str(tmp_path))
    assert counts["strings"] == 0
    assert counts["unresolved"] == 3
    assert counts["access"] == 2
    assert (0xF7DD, "La/A;") in positions
    assert (0x12C32, "La/A;") in positions

    text = java.read_text(encoding="utf-8")
    assert '"\\uf7dd" /* id: <STR:F7DD> */' in text
    assert '"\\u2c32\\u0001" /* id: <STR:2C32:0001> */' in text
    assert '"plain" /* id: <STR:0070:006C:0061:0069:006E> */' in text
    assert "LibApp.a(5867 /*HA*/" in text
    assert "LibApp.a(1234 /*HA*/" in text

    assert (tmp_path / "reconstructed").exists() is False

    # idempotent
    reconstruct.annotate_tree(str(tmp_path))
    text2 = java.read_text(encoding="utf-8")
    assert text2 == text


def test_annotate_plaintext(tmp_path):
    src = tmp_path / "sources" / "a"
    src.mkdir(parents=True)
    java = src / "A.java"
    java.write_text(SOURCE, encoding="utf-8")

    plaintext = {
        (0xF7DD, "La/A;"): "Hello, world",
        (0x12C32, "La/A;"): 'quote " and \\ slash',
    }
    counts, positions, _access = reconstruct.annotate_tree(
        str(tmp_path), plaintext=plaintext
    )
    assert counts["strings"] == 2
    assert counts["unresolved"] == 1
    assert positions[(0xF7DD, "La/A;")][1] == 3

    text = java.read_text(encoding="utf-8")
    assert ('"Hello, world" /* original: "\\uf7dd"; '
            'id: <STR:F7DD> */') in text
    assert ('"quote \\" and \\\\ slash" /* original: '
            '"\\u2c32\\u0001"; id: <STR:2C32:0001> */') in text
    assert '"plain" /* id: <STR:0070:006C:0061:0069:006E> */' in text


def test_decode_java_escapes():
    assert reconstruct._decode_literal(r"\uf7dd") == [0xF7DD]
    assert reconstruct._decode_literal("\\u2c32\\u0001") == [0x2C32, 0x0001]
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
    counts, _positions, _access = reconstruct.annotate_tree(
        str(tmp_path),
        patterns={
            "strings": [("ProtectedApplication", "s")],
            "access": [("LibApplication", "i")],
        },
    )
    assert counts["unresolved"] == 1
    assert counts["access"] == 1
    text = java.read_text(encoding="utf-8")
    assert '"\\uf7dd" /* id: <STR:F7DD> */' in text
    assert "LibApplication.i(42 /*HA*/" in text
    assert 'ProtectedApp.s("untouched")' in text


def test_java_literal_escapes_surrogates():
    assert reconstruct._java_literal("\uD800") == "\\ud800"
    assert reconstruct._java_literal("\U00010000") == "\\ud800\\udc00"


def test_annotate_lone_surrogate_plaintext(tmp_path):
    src = tmp_path / "sources" / "a"
    src.mkdir(parents=True)
    java = src / "A.java"
    java.write_text('class A { String a = ProtectedApp.s("\\uf7dd"); }',
                    encoding="utf-8")

    plaintext = {(0xF7DD, "La/A;"): "\uD800x"}
    reconstruct.annotate_tree(str(tmp_path), plaintext=plaintext)
    text = java.read_text(encoding="utf-8")
    assert ('"\\ud800x" /* original: "\\uf7dd"; '
            'id: <STR:F7DD> */') in text


def test_generic_protected_and_lib_names(tmp_path):
    src = tmp_path / "sources"
    src.mkdir()
    java = src / "C.java"
    java.write_text(
        'ProtectedStarkVPN.s("\\u0003"); LibStarkVPN.i(42, x);',
        encoding="utf-8",
    )
    reconstruct.annotate_tree(str(tmp_path))
    text = java.read_text(encoding="utf-8")
    assert '"\\u0003" /* id: <STR:0003> */' in text
    assert "LibStarkVPN.i(42 /*HA*/" in text
