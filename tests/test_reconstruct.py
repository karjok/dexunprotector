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
        'ProtectedApp.s("\\u0003"); LibApp.i(42, x);',
        encoding="utf-8",
    )
    reconstruct.annotate_tree(str(tmp_path))
    text = java.read_text(encoding="utf-8")
    assert '"\\u0003" /* id: <STR:0003> */' in text
    assert "LibApp.i(42 /*HA*/" in text


def test_annotate_renamed_and_nested_classes(tmp_path):
    src = tmp_path / "sources" / "p001"
    src.mkdir(parents=True)
    java = src / "C0001.java"
    java.write_text(
        'package p001;\n'
        '/* JADX INFO: renamed from: com.orig.Outer, '
        'reason: contains not printable characters */\n'
        'public class C0001 {\n'
        '    /* JADX INFO: renamed from: com.orig.Outer$Inner, '
        'reason: contains not printable characters */\n'
        '    public static class C0002 {\n'
        '        String a = ProtectedMainApplication.s("\\u0086");\n'
        '    }\n'
        '    public static class C0003 {\n'
        '        String b = ProtectedMainApplication.s("\\u0087");\n'
        '    }\n'
        '    String c = ProtectedMainApplication.s("\\u0088");\n'
        '}\n',
        encoding="utf-8",
    )
    plaintext = {
        (0x86, "Lcom/orig/Outer$Inner;"): "inner literal",
        (0x87, "Lcom/orig/Outer$C0003;"): "nested literal",
        (0x88, "Lcom/orig/Outer;"): "outer literal",
    }
    counts, positions, _access = reconstruct.annotate_tree(
        str(tmp_path), plaintext=plaintext
    )
    assert counts == {"strings": 3, "unresolved": 0, "access": 0}
    for index, descriptor in plaintext:
        assert (index, descriptor) in positions
        assert positions[(index, descriptor)][0] == str(java)
    text = java.read_text(encoding="utf-8")
    assert ('"inner literal" /* original: "\\u0086"; '
            'id: <STR:0086> */') in text
    assert ('"nested literal" /* original: "\\u0087"; '
            'id: <STR:0087> */') in text
    assert ('"outer literal" /* original: "\\u0088"; '
            'id: <STR:0088> */') in text


def test_annotate_package_alias_without_class_rename(tmp_path):
    src = tmp_path / "sources" / "p091"
    src.mkdir(parents=True)
    (src / "C0001.java").write_text(
        'package p091;\n'
        '/* JADX INFO: renamed from: com.orig.Helper, '
        'reason: contains not printable characters */\n'
        'public class C0001 {}\n',
        encoding="utf-8",
    )
    java = src / "O.java"
    java.write_text(
        'package p091;\n'
        'public class O {\n'
        '    String s = ProtectedMainApplication.s("\\u0242");\n'
        '}\n',
        encoding="utf-8",
    )
    plaintext = {
        (0x242, "Lcom/orig/O;"): "Operation is not supported",
    }
    counts, positions, _access = reconstruct.annotate_tree(
        str(tmp_path), plaintext=plaintext
    )
    assert counts == {"strings": 1, "unresolved": 0, "access": 0}
    assert (0x242, "Lcom/orig/O;") in positions
    assert positions[(0x242, "Lcom/orig/O;")][1] == 3
    assert ('"Operation is not supported" /* original: "\\u0242"; '
            'id: <STR:0242> */') in java.read_text(encoding="utf-8")


def test_annotate_package_alias_inferred_from_plaintext(tmp_path):
    src = tmp_path / "sources" / "p091"
    src.mkdir(parents=True)
    java = src / "O.java"
    java.write_text(
        'package p091;\n'
        'public class O {\n'
        '    String s = ProtectedMainApplication.s("\\u11c0");\n'
        '}\n',
        encoding="utf-8",
    )
    plaintext = {
        (0x11C0, "Lcom/orig/O;"): "Exception while handling",
    }
    counts, positions, _access = reconstruct.annotate_tree(
        str(tmp_path), plaintext=plaintext
    )
    assert counts == {"strings": 1, "unresolved": 0, "access": 0}
    assert positions[(0x11C0, "Lcom/orig/O;")][1] == 3
    assert ('"Exception while handling" /* original: "\\u11c0"; '
            'id: <STR:11C0> */') in java.read_text(encoding="utf-8")


def test_annotate_repairs_existing_placeholders(tmp_path):
    src = tmp_path / "sources" / "a"
    src.mkdir(parents=True)
    java = src / "A.java"
    java.write_text(
        'class A {\n'
        '    String a = "\\uf7dd" /* id: <STR:F7DD> */;\n'
        '    String b = "\\u2c32\\u0001" /* id: <STR:2C32:0001> */;\n'
        '}\n',
        encoding="utf-8",
    )
    plaintext = {(0xF7DD, "La/A;"): "Hello, repaired"}
    counts, positions, _access = reconstruct.annotate_tree(
        str(tmp_path), plaintext=plaintext
    )
    assert counts == {"strings": 1, "unresolved": 1, "access": 0}
    assert (0xF7DD, "La/A;") in positions
    assert (0x12C32, "La/A;") in positions
    text = java.read_text(encoding="utf-8")
    assert ('"Hello, repaired" /* original: "\\uf7dd"; '
            'id: <STR:F7DD> */') in text
    assert '"\\u2c32\\u0001" /* id: <STR:2C32:0001> */' in text
    reconstruct.annotate_tree(str(tmp_path), plaintext=plaintext)
    assert java.read_text(encoding="utf-8") == text


def test_annotate_anonymous_class_scope(tmp_path):
    src = tmp_path / "sources" / "com" / "orig"
    src.mkdir(parents=True)
    java = src / "Outer.java"
    java.write_text(
        'package com.orig;\n'
        '/* JADX INFO: renamed from: com.orig.Outer, '
        'reason: contains not printable characters */\n'
        'public class Outer {\n'
        '    Runnable r = new Runnable() { // from class: com.orig.Outer$1\n'
        '        public void run() {\n'
        '            ProtectedMainApplication.s("\\u0089");\n'
        '        }\n'
        '    };\n'
        '}\n',
        encoding="utf-8",
    )
    plaintext = {(0x89, "Lcom/orig/Outer$1;"): "anonymous literal"}
    counts, positions, _access = reconstruct.annotate_tree(
        str(tmp_path), plaintext=plaintext
    )
    assert counts == {"strings": 1, "unresolved": 0, "access": 0}
    assert positions[(0x89, "Lcom/orig/Outer$1;")][1] == 6
    assert ('"anonymous literal" /* original: "\\u0089"; '
            'id: <STR:0089> */') in java.read_text(encoding="utf-8")
