"""Static profile constants for a supported DexProtector build.

Generated from the decrypted native core and the stub ``classes.dex``:

* ``_X_KEY`` / ``_X_CONST`` / ``_PIN_BLOB`` / ``_CORE_KEY_BLOCK`` / ``_EQIXS``
  are copied from core image offsets 0x89799, 0x8972c, 0x89452, 0x89543 and
  0x89778 (the RW/constant segment).
* ``_CORE_HASH`` is SHA256 of the core RX image with the loader-consumed
  metadata range 0x218..0xa4c zeroed.
* ``_MK_A`` / ``_MK_B`` are the two 256-byte substitution tables from the
  stub ``ProtectedApplication.mkJgnFxsp`` method.
"""

PROFILE_ASSET_SHA256 = "1fa149af4f33145d0ae922758eb88425e2cce47eb59f3c9dfa6910627c40bdea"
PROFILE_CERT_SHA256 = "a2e504659bb67c4c80b84e38aa4a61e0d24496f32d82f3cce294502c1da6d90a"

_X_KEY = bytes.fromhex(
    "adcfac9a5d0e1e4ae5436fce53ab6ae1a01a5983093332f6d375d7397c3af833"
)

_X_CONST = bytes.fromhex(
    "8ff15769b5210eb54fe596583faed54964a92a1dae3c5e1c719358c309a48bbc"
    "ac46f2dda1a0df2286df9fefe042ebbfb98906e666f6ba5810c78531dd600270"
)

_PIN_BLOB = bytes.fromhex(
    "1cf0917fedd98840c41d48ce17292dd8af157850c3665579f55f3262b4c62a0a"
    "c5412c2910ac497286c273dea6179fe8ebcb99750e9f16a6361466c9222817d5"
    "2010fe2c60a7285c44d4fa3007573d7e11e276be2f01d95f13e0667fdb15ccc6"
    "8e4563c1ab52d18986dbcc0d45cf66e1a550aeb97c67e0a1d03c0207630f0cdc"
    "ccb39d5cb84a07e83fb75cdac5771586dcf0775e09d9d4fe5b4cfe488964e9bd"
    "577f90180cae34a3da24e990fe226182fca8eebfc54816b5592fe71c3ade6f25"
    "95652e26ffbb06f33dced6b56d70232467c8a3e9c839552b07cfbeeaf68c2115"
    "f2f916d276f54b9d24da900714123302"
)

_CORE_KEY_BLOCK = bytes.fromhex(
    "1ae3961cead4e90273df00875eb4cd0584f838cca5fad422d7bdbd2ae87df333"
    "028586e9d505edbd"
)

_CORE_HASH = bytes.fromhex(
    "9802b3892d2fd35304231f1ae9284122a44d71bd321986468a52b989a0f56dcb"
)

_EQIXS = bytes.fromhex(
    "e11e44ef92ce0873341a3594378c66f4b2c6b05ff97725f0ea279bb87652851d"
)

_MK_A = bytes.fromhex(
    "8feecbabd7be8ee7bc448cbcdbc83a47c4cd0a94500176cf3f6bc3b40202a9d1"
    "a2e829c67dbb568884e2119a4e582e4dd5a32cf888f9c86580faa875d11c1ec2"
    "972f0d1248afd522c1db33c36671b05a4833ac43e73398b9b114284f3a85936b"
    "5a6105c257ce8e8df067eac1ab99887bf1990cd1c3e3b9a7739ddd94bab18e7b"
    "a7f5cabe120d74f9ef0d79f9b8fb25d34fa59b0c547c4717ccfb42af0a82b2d5"
    "5be96124fff415035babcc73f49dfc87c8a4bd7b17892bb3279e916cb52ed5d3"
    "dec00ee610bcea774ada03f500b098d15f65b839c3139a163b75ec50f78d7317"
    "6bb46bc0b06fe040d0b6c558087dfeae3931b986bcb5e12d415448c1f9a31da0"
)

_MK_B = bytes.fromhex(
    "d801626c0cd0017c4e25ea12d47bab6fb2abc561f12e67668d43effc7fc0fc05"
    "71ded3cc3063709766bf40d732bc07dedd339e710f50a214dfd14563345727d6"
    "81cf6f10fb2bcc8f17bb81fd55c8db11ab55c73c481a179710fc4f6817e2ed1b"
    "47227ddf389bea2ce15927986c86e567ff9f770e0b2ecfdc114100b38bd9e262"
    "1cad555ba28438cefa3fec1f15250869972708a411f70d22a63a2f6c10e5d558"
    "e10a6783286b8dd0188b194c4c86aad3a51357c394d08d4c91c20b436542c75c"
    "d86b7ffaa5e2e58604b762988a06f2a1a0582a14a370c730973b632875ca20fa"
    "bebe1ca8d5482c21778ed86e3c1092479a5ec203a9c18ac5e7200a76f7da8f20"
)
