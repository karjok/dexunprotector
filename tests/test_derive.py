import hashlib
import hmac

from dexunprotector import derive

ASSET_HEADER = bytes.fromhex(
    "460455a9796a2df5688f9359b950fd030a548ae512ff32b658b382e697244454"
    "2a76d9b7674b13d02cde888a40d43121"
)

FINAL_KEY = bytes.fromhex(
    "e0737bcf3667af5efb9051d0e2c29b47"
    "9d9c005b7e175db5336503646a733cbe"
)

EXPECTED_KEY_BLOCK = FINAL_KEY + bytes.fromhex("b401cc0000000000")


def _hmac(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def test_java_key():
    assert derive._java_key().hex() == (
        "9c8e94dbef3418f0eb17ac68fb71d1c3"
        "8e4055f4c4ac502936ed99237b844360"
    )


def test_prf_l1():
    seed = bytes.fromhex(
        "b663d23a07c555131ca6275744f27d35"
        "c31ba4c25ea427f234ed9fd5be85a107"
    )
    out = derive._prf(seed, derive._L1)
    assert out[:32] == derive._EXPECTED_L1_B1
    assert out[32:64] == derive._EXPECTED_L1_B2


def test_dp_decrypt_asset_key_block():
    stream_key = _hmac(derive._EXPECTED_L1_B2, b"\x01")
    assert derive._dp_decrypt(stream_key, ASSET_HEADER) == EXPECTED_KEY_BLOCK


def test_profile2_ladder():
    seed = derive._mix(derive._PROFILE2_PRE_SEED, derive._PROFILE2_LOADER_KEY)
    assert seed.hex() == (
        "56b9a26a58a6a20e72b74d4282e4b7c9"
        "3ab1597c4be5266ce6b3f3bd3e09156b"
    )
    l1 = derive._prf(seed, derive._L1)
    assert l1[:32].hex() == (
        "f6605e3804ced820fae0b71252309c9b"
        "aa031ca843aed9d70d7e547905b77b15"
    )
    assert l1[32:64].hex() == (
        "c65d85d0f80a12e095c216c21940d67a"
        "e1e28663c032d94a862e30687ea7126e"
    )
    header = derive._prf_no_label(l1[32:64], 44)
    assert header.hex() == (
        "026c0fccfc5ae6fceb4bf6742a60b6f3"
        "4630edc48ee15b4cd2fff7b0d9da1916"
        "65b4724caca0f97308e72c14"
    )
