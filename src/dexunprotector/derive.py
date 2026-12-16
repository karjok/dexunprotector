"""Offline header derivation for a supported DexProtector build.

The derivation reproduces the native core's key ladder using only data that is
already inside the APK (plus the static profile constants in
:mod:`dexunprotector.derive_profile`).

Chain (verified against the live L1 output and the known outer-DEX key)::

    X      = HMAC-SHA256(key32 @ core+0x89799, const64 @ core+0x8972c)
    seed   = mix(X, pin_blob @ core+0x89452)              # 0xf0 bytes
    K      = SHA256(SHA256(signing certificate DER))
    seed   = mix(seed, dp_decrypt(K, pin_record[3]))      # valid pin
    seed   = mix(seed, classes.dex[0:0x400])
    seed   = mix(seed, dp_decrypt(SHA256(normalised core), core_key_block))
    seed   = mix(seed, java_key())                        # eqixs + map + iq
    L1     = PRF(seed, L1_label)
    header = dp_decrypt(HMAC(L1.block2, 0x01), asset[0:0x30])[:32]
             || asset[0x30:0x3c]

``mix`` is ``HMAC(HMAC(seed, L0 || 0x01), data)``; ``dp_decrypt`` is the native
key-block cipher (AES-256-ECB as the round function, six passes over the
8-byte blocks).
"""

from __future__ import annotations

import hashlib
import hmac
import struct
import zipfile

from Crypto.Cipher import AES

from . import apk
from .derive_profile import (
    _CORE_HASH,
    _CORE_KEY_BLOCK,
    _EQIXS,
    _MK_A,
    _MK_B,
    _PIN_BLOB,
    _X_CONST,
    _X_KEY,
    PROFILE_ASSET_SHA256,
    PROFILE_CERT_SHA256,
)

_L0 = 0x7FFCFC433E03432
_L1 = 0x873552BC11E8FF0E

_EXPECTED_L1_B1 = bytes.fromhex(
    "8b05b7e7783ff4937846057a866e6a5b"
    "80df71932c4b10cf4f6e363a5714cf6b"
)
_EXPECTED_L1_B2 = bytes.fromhex(
    "74e43f32685c5235edc0f6c17ffbc549"
    "8928aadbd30df36712d38024613e4cc4"
)

_PIN_RECORD_INDEX = 3

# 17.x string layer: the ladder continues past the resource-5 header and the
# final levels feed the resource table and the string table.
_PROFILE2_L2_LABEL = 0xF9A939C6FCAE9717
_PROFILE2_L3_LABEL = 0xE196DE1BC97AB57A
_PROFILE2_TABLE_LABEL = 0x5D4E7CCFF0335568

# Second supported profile (17.x ChaCha20-Poly1305 build).  The pin/self-hash
# stage collapses to a constant pre-L1 seed; the loader then mixes in the
# 32-byte provider key before running the L1/L2 PRF ladder.
_PROFILE2_ASSET_SHA256 = (
    "56f34d9dfdf58753209726f2f1948de24aa022a03d3ccdddd0539d2b7acc874c"
)
_PROFILE2_CERT_SHA256 = (
    "f5834276e629897e375ffc4fc49c6996687de2ddc92b336666f27e9718a1c50a"
)
_PROFILE2_PRE_SEED = bytes.fromhex(
    "1aa69df7442201f2e7a67875888a843bca7932543c22a06c5f4ef5c6c5e586dc"
)
_PROFILE2_LOADER_KEY = bytes.fromhex(
    "847255da41c7349966365c71d8fc37ea98b304464e2708353c264996e13ffffb"
)


def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _mix(seed: bytes, data: bytes) -> bytes:
    """Native FUN_00015e24: keyed two-stage HMAC."""
    inner = _hmac(seed, struct.pack("<Q", _L0) + b"\x01")
    return _hmac(inner, data)


def _prf(seed: bytes, label: int, size: int = 64) -> bytes:
    """Native FUN_00028b44 / FUN_00015ec8 32-byte-block counter PRF."""
    label_le = struct.pack("<Q", label)
    out = bytearray()
    prev = b""
    counter = 1
    while len(out) < size:
        if counter == 1:
            block = _hmac(seed, label_le + b"\x01")
        else:
            block = _hmac(seed, prev + label_le + bytes([counter]))
        out += block
        prev = block
        counter += 1
        if counter > 255:
            raise ValueError("PRF output too long")
    return bytes(out[:size])


def _prf_no_label(key: bytes, size: int = 44) -> bytes:
    """Slot-9 PRF with a zero-length label (header stream)."""
    out = bytearray()
    prev = b""
    counter = 1
    while len(out) < size:
        if counter == 1:
            block = _hmac(key, b"\x01")
        else:
            block = _hmac(key, prev + bytes([counter]))
        out += block
        prev = block
        counter += 1
        if counter > 255:
            raise ValueError("PRF output too long")
    return bytes(out[:size])


def _dp_decrypt(key: bytes, data: bytes) -> bytes:
    """Native FUN_000160fc key-block cipher.

    The native code walks the payload backward in 8-byte blocks, repeatedly
    applying AES-256-ECB to ``(chaining_value || block)`` and keeping the two
    halves.  There are six passes over the blocks.  The first 8 bytes of the
    input are the initial chaining value and are not part of the output.
    """
    if len(key) != 32:
        raise ValueError("dp key must be 32 bytes")
    if len(data) < 0x18 or len(data) % 8:
        raise ValueError("dp payload must be >= 0x18 bytes and 8-byte aligned")

    chaining = data[:8]
    out = bytearray(data[8:])
    ptr = len(out) - 8
    rounds = (len(data) // 8 - 1) * 6
    aes = AES.new(key, AES.MODE_ECB)

    for counter in range(rounds, 0, -1):
        mixed = bytes(a ^ b for a, b in zip(chaining, struct.pack(">Q", counter)))
        block = aes.decrypt(mixed + bytes(out[ptr:ptr + 8]))
        chaining = block[:8]
        out[ptr:ptr + 8] = block[8:16]
        ptr -= 8
        if ptr < 0:
            ptr = len(out) - 8

    return bytes(out)


def _rol32(value: int, count: int) -> int:
    return ((value << count) | (value >> (32 - count))) & 0xFFFFFFFF


def _ror32(value: int, count: int) -> int:
    return ((value >> count) | (value << (32 - count))) & 0xFFFFFFFF


def _java_key() -> bytes:
    """Reimplementation of the inner DEX's mkJgnFxsp() + iq()."""
    mapped = bytes(_MK_A[_MK_B[value]] for value in _EQIXS)
    words = list(struct.unpack("<8I", mapped))

    def f(value: int) -> int:
        return value & 0xFFFFFFFF

    i7 = f((words[0] ^ 2070871302) + 1063999311)
    i8 = f((_rol32(i7, 1) ^ -239462881) + 1201818156)
    i9 = f((_ror32(i8, 26) ^ -722484501) + 1706766510)
    words[0] = f(f((_ror32(i9, 19) ^ 279765365) + 255496508) ^ 452727164)

    i10 = f((words[1] ^ -885639111) + 1995302686)
    i11 = f((_ror32(i10, 6) ^ 1961949563) + 7096282)
    i12 = f((_ror32(i11, 18) ^ -1675860728) + 792516971)
    words[1] = f(f((_ror32(i12, 23) ^ 196759277) + 793393981) ^ -259648865)

    i13 = f((words[2] ^ -1856376635) + 921393450)
    i14 = f((_ror32(i13, 24) ^ -1226977454) + 1805828693)
    i15 = f((_ror32(i14, 9) ^ -425257263) + 704343272)
    words[2] = f(f((_rol32(i15, 11) ^ -2079052788) + 2067023907) ^ -744631543)

    i16 = f((words[3] ^ 2133424068) + 207536168)
    i17 = f((_rol32(i16, 13) ^ 277624227) + 1256172846)
    i18 = f((_rol32(i17, 9) ^ 2015150793) + 513844719)
    words[3] = f(f((_rol32(i18, 25) ^ -871493639) + 707658401) ^ 559143959)

    i19 = f((words[4] ^ 1176399195) + 1369413446)
    i20 = f((_rol32(i19, 6) ^ 1111173118) + 619576806)
    i21 = f((_rol32(i20, 21) ^ 2135988382) + 1218018506)
    words[4] = f(f((_rol32(i21, 29) ^ -378769019) + 984251265) ^ -1894187174)

    i22 = f((words[5] ^ -1103849388) + 2085184861)
    i23 = f((_rol32(i22, 12) ^ -1763569502) + 212863451)
    i24 = f((_ror32(i23, 21) ^ -1592253958) + 926261588)
    words[5] = f(f((_ror32(i24, 12) ^ 742763019) + 1783779591) ^ 1471875992)

    i25 = f((words[6] ^ -1082180090) + 2063630825)
    i26 = f((_ror32(i25, 28) ^ -1007082253) + 902019533)
    i27 = f((_ror32(i26, 8) ^ 127937233) + 2091377346)
    words[6] = f(f((_rol32(i27, 12) ^ -295187258) + 2026688109) ^ -2136386894)

    i28 = f((words[7] ^ -739648842) + 30533547)
    i29 = f((_rol32(i28, 25) ^ 757393888) + 1157464886)
    i30 = f((_rol32(i29, 9) ^ 105617092) + 705456030)
    words[7] = f(f((_rol32(i30, 13) ^ 1230344161) + 481820900) ^ 870373568)

    return struct.pack("<8I", *words)


def selftest() -> bool:
    """Check the profile primitives against known vectors."""
    try:
        if _java_key().hex() != (
            "9c8e94dbef3418f0eb17ac68fb71d1c3"
            "8e4055f4c4ac502936ed99237b844360"
        ):
            return False
        seed = bytes.fromhex(
            "b663d23a07c555131ca6275744f27d35"
            "c31ba4c25ea427f234ed9fd5be85a107"
        )
        l1 = _prf(seed, _L1)
        if l1[:32] != _EXPECTED_L1_B1 or l1[32:64] != _EXPECTED_L1_B2:
            return False
        asset_header = bytes.fromhex(
            "460455a9796a2df5688f9359b950fd030a548ae512ff32b658b382e697244454"
            "2a76d9b7674b13d02cde888a40d43121"
        )
        stream_key = _hmac(_EXPECTED_L1_B2, b"\x01")
        key_block = _dp_decrypt(stream_key, asset_header)
        return key_block[:32].hex() == (
            "e0737bcf3667af5efb9051d0e2c29b47"
            "9d9c005b7e175db5336503646a733cbe"
        )
    except Exception:
        return False


def _profile1_seed(context: str, cert: bytes) -> bytes:
    """Recompute the full Profile 1 pre-L1 seed from the base APK."""
    try:
        with zipfile.ZipFile(context) as zf:
            classes_dex = zf.read("classes.dex")
    except (KeyError, OSError, zipfile.BadZipFile) as exc:
        raise ValueError(
            f"cannot read classes.dex from the base APK: {exc}"
        ) from exc

    cert_key = hashlib.sha256(hashlib.sha256(cert).digest()).digest()
    seed = _mix(_hmac(_X_KEY, _X_CONST), _PIN_BLOB)

    pin_record = _PIN_BLOB[_PIN_RECORD_INDEX * 0x28:
                          (_PIN_RECORD_INDEX + 1) * 0x28]
    seed = _mix(seed, _dp_decrypt(cert_key, pin_record))

    seed = _mix(seed, classes_dex[:0x400])
    seed = _mix(seed, _dp_decrypt(_CORE_HASH, _CORE_KEY_BLOCK))
    return _mix(seed, _java_key())


def derive_header(apk_path: str, blobs: dict[str, bytes],
                  base_apk: str | None = None) -> bytes | None:
    """Return the 44-byte container header for a recognised profile.

    ``None`` means this APK is not the profiled build.  A recognised build
    whose certificate or data does not match raises :class:`ValueError`.

    ``base_apk`` supplies the signing certificate and ``classes.dex`` when the
    protected container lives in a split APK.
    """
    context = base_apk or apk_path
    asset = None
    asset_sha = None
    for blob in blobs.values():
        digest = hashlib.sha256(blob).hexdigest()
        if digest in (PROFILE_ASSET_SHA256, _PROFILE2_ASSET_SHA256):
            asset = blob
            asset_sha = digest
            break
    if asset is None:
        return None

    cert = apk.signer_cert_der(context)
    if cert is None:
        raise ValueError("no APK signing certificate found")
    cert_sha = hashlib.sha256(cert).hexdigest()

    if asset_sha == _PROFILE2_ASSET_SHA256:
        if cert_sha != _PROFILE2_CERT_SHA256:
            raise ValueError(
                "signing certificate does not match the derivation profile: "
                + cert_sha
            )
        seed = _mix(_PROFILE2_PRE_SEED, _PROFILE2_LOADER_KEY)
        l1 = _prf(seed, _L1)
        return _prf_no_label(l1[32:64], 44)

    if cert_sha != PROFILE_CERT_SHA256:
        raise ValueError(
            "signing certificate does not match the derivation profile: "
            + cert_sha
        )

    seed = _profile1_seed(context, cert)

    l1 = _prf(seed, _L1)
    b1, b2 = l1[:32], l1[32:64]
    if b1 != _EXPECTED_L1_B1 or b2 != _EXPECTED_L1_B2:
        raise ValueError(
            "derivation profile matched the asset but the core seed chain "
            "did not verify (unsupported build)"
        )

    stream_key = _hmac(b2, b"\x01")
    key_block = _dp_decrypt(stream_key, asset[:0x30])
    return key_block[:32] + asset[0x30:0x3C]


_PROFILE2_STRING = {
    "asset_sha256": _PROFILE2_ASSET_SHA256,
    "cert_sha256": _PROFILE2_CERT_SHA256,
    "pre_seed": _PROFILE2_PRE_SEED,
    "loader_key": _PROFILE2_LOADER_KEY,
    "labels": (_L1, _PROFILE2_L2_LABEL, _PROFILE2_L3_LABEL),
    "table_label": _PROFILE2_TABLE_LABEL,
}

# Add one entry per build profile whose string-layer headers are known.
_STRING_PROFILES = (_PROFILE2_STRING,)


def derive_string_headers(apk_path: str, blobs: dict[str, bytes],
                          base_apk: str | None = None) -> dict | None:
    """Return the string-layer headers for a recognised build.

    The result contains the 44-byte resource-table header, the 66-byte
    string-table header and the SHA-256 of the container asset.  ``None``
    means no profile matched; a matched profile with the wrong certificate
    raises :class:`ValueError`.  Adding a build profile only requires an entry
    in ``_STRING_PROFILES`` with its pre-seed, loader key and PRF labels.
    """
    context = base_apk or apk_path
    digests = {hashlib.sha256(blob).hexdigest() for blob in blobs.values()}
    profile = next(
        (item for item in _STRING_PROFILES if item["asset_sha256"] in digests),
        None,
    )
    if profile is None:
        return None

    cert = apk.signer_cert_der(context)
    if cert is None:
        raise ValueError("no APK signing certificate found")
    cert_sha = hashlib.sha256(cert).hexdigest()
    if cert_sha != profile["cert_sha256"]:
        raise ValueError(
            "signing certificate does not match the derivation profile: "
            + cert_sha
        )

    seed = _mix(profile["pre_seed"], profile["loader_key"])
    l1 = _prf(seed, profile["labels"][0])
    l2 = _prf(l1[:32], profile["labels"][1])
    l3 = _prf(l2[:32], profile["labels"][2])
    return {
        "asset_sha256": profile["asset_sha256"],
        "table": _prf(profile["pre_seed"], profile["table_label"], 44),
        "string": _prf_no_label(l3[32:64], 66),
    }


def derive_string_profile(apk_path: str, blobs: dict[str, bytes],
                          base_apk: str | None = None) -> dict | None:
    """Return the string-layer profile for a recognised build.

    Two layouts are supported:

    ``aead``
        The 17.x resource/string tables.  The result carries the 44-byte
        resource-table header and the 66-byte string-table header.
    ``classic``
        The ``se.dat`` table.  The result carries the AES-128 key plus the
        two counter words ``a`` and ``b`` derived from the same L3 seed.

    ``None`` means no profile matched.  A matched profile with the wrong
    certificate or a failed seed check raises :class:`ValueError`.
    """
    context = base_apk or apk_path
    digests = {hashlib.sha256(blob).hexdigest() for blob in blobs.values()}

    cert = None
    cert_sha = None

    def certificate_sha() -> str:
        nonlocal cert, cert_sha
        if cert is None:
            cert = apk.signer_cert_der(context)
            if cert is None:
                raise ValueError("no APK signing certificate found")
            cert_sha = hashlib.sha256(cert).hexdigest()
        return cert_sha

    if _PROFILE2_ASSET_SHA256 in digests:
        if certificate_sha() != _PROFILE2_CERT_SHA256:
            raise ValueError(
                "signing certificate does not match the derivation profile: "
                + cert_sha
            )
        seed = _mix(_PROFILE2_PRE_SEED, _PROFILE2_LOADER_KEY)
        l1 = _prf(seed, _L1)
        l2 = _prf(l1[:32], _PROFILE2_L2_LABEL)
        l3 = _prf(l2[:32], _PROFILE2_L3_LABEL)
        return {
            "kind": "aead",
            "asset_sha256": _PROFILE2_ASSET_SHA256,
            "table": _prf(_PROFILE2_PRE_SEED, _PROFILE2_TABLE_LABEL, 44),
            "string": _prf_no_label(l3[32:64], 66),
        }

    if PROFILE_ASSET_SHA256 in digests:
        if certificate_sha() != PROFILE_CERT_SHA256:
            raise ValueError(
                "signing certificate does not match the derivation profile: "
                + cert_sha
            )
        seed = _profile1_seed(context, cert)
        l1 = _prf(seed, _L1)
        if l1[:32] != _EXPECTED_L1_B1 or l1[32:64] != _EXPECTED_L1_B2:
            raise ValueError(
                "derivation profile matched the asset but the core seed chain "
                "did not verify (unsupported build)"
            )
        l2 = _prf(l1[:32], _PROFILE2_L2_LABEL)
        l3 = _prf(l2[:32], _PROFILE2_L3_LABEL)
        block1 = hmac.new(l3[32:64], b"\x01", hashlib.sha256).digest()
        block2 = hmac.new(l3[32:64], b"\x02", hashlib.sha256).digest()
        blob = block1 + block2[:6]
        return {
            "kind": "classic",
            "asset_sha256": PROFILE_ASSET_SHA256,
            "key": blob[:16],
            "a": int.from_bytes(blob[16:20], "little"),
            "b": int.from_bytes(blob[20:22], "little"),
        }

    return None
