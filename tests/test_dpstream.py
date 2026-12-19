from dexunprotector import dpstream

TABLE_HEX = (
    "bcb74793ceb296cbc99c46b6d489fa18"
    "407a98844abf4060ef77eefb5a7b4203"
    "1024954b172f2654681833db2a5c1c42"
    "600ac6c7ca5f70a4311a89329bee28f1"
    "775a8434f2b5b73cb1b9a0aa40b15b06"
    "b5cc2963748c369a41893db69c3763da"
    "740cff6ae5f59e07532afda5"
)

# Decoded from the core with this table; both are true JNI strings.
SIGNATURE_BLOB = bytes.fromhex(
    "cb149ebb49217ffa325f13fb9b5104e1d6f99339583dccd7d30944d6dcae9d"
    "af55e70c553b55805aa710dcfab2d19a"
)
NAME_BLOB = bytes.fromhex("38dedacc5aeb36be3803fbb01a80942b0399be18")


def test_table_shape():
    table = dpstream.table_from_hex(TABLE_HEX)
    assert len(table) == 27
    assert table[0] == 0x9347B7BC


def test_decrypt_jni_signature():
    table = dpstream.table_from_hex(TABLE_HEX)
    assert dpstream.decrypt(SIGNATURE_BLOB, table) == \
        b"(Ljava/lang/String;)Ljava/lang/String;\x00"


def test_decrypt_jni_name():
    table = dpstream.table_from_hex(TABLE_HEX)
    assert dpstream.decrypt(NAME_BLOB, table) == b"classes.dex\x00"
