from dexunprotector.chacha import keystream


def test_keystream_vector():
    key = bytes(range(32))
    nonce = bytes(range(12))
    expected = (
        "2e214501d03825e75ac476151531939d"
        "6db48e04588d91cb6cac080f87cdf6a9"
        "5c6a0245e0333a970bb8e8c373a0ca81"
        "e2592224712b8002d3aa52835df513f5"
    )
    assert keystream(key, nonce, 64).hex() == expected


def test_roundtrip():
    from dexunprotector.chacha import decrypt

    key = bytes(range(32))
    nonce = bytes(range(12))
    data = b"dex\n037\x00" + b"\x00" * 64
    assert decrypt(key, nonce, decrypt(key, nonce, data)) == data
