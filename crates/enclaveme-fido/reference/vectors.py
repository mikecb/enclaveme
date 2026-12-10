"""Test vectors for enclaveme-fido, made with Yubico's python-fido2.

python-fido2 (BSD-2-Clause) is an independent implementation of the CTAP2
client; it is used here only to work out the expected values, and is not a
dependency. Run with python-fido2 2.x installed:

    python3 reference/vectors.py
"""

from cryptography.hazmat.primitives.asymmetric import ec
from fido2 import cbor
from fido2.ctap2.pin import PinProtocolV1, PinProtocolV2
from fido2.utils import int2bytes, sha256


def key(scalar):
    sk = ec.derive_private_key(scalar, ec.SECP256R1())
    pn = sk.public_key().public_numbers()
    cose = {1: 2, 3: -25, -1: 1, -2: int2bytes(pn.x, 32), -3: int2bytes(pn.y, 32)}
    return sk, cose


platform, platform_cose = key(0x1111)
authenticator, authenticator_cose = key(0x2222)
z = platform.exchange(ec.ECDH(), authenticator.public_key())

print("platform key   ", cbor.encode(platform_cose).hex())
print("authenticator  ", cbor.encode(authenticator_cose).hex())
salt = bytes(range(32))
token = bytes(range(100, 132))
for protocol in (PinProtocolV1(), PinProtocolV2()):
    v = protocol.VERSION
    secret = protocol.kdf(z)
    print(f"v{v} secret      ", secret.hex())
    if v == 1:
        salt_enc = protocol.encrypt(secret, salt)
    else:
        # Python picks a random IV; this one is fixed so Rust can match it.
        iv = bytes(16)
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        e = Cipher(algorithms.AES(secret[32:]), modes.CBC(iv)).encryptor()
        salt_enc = iv + e.update(salt) + e.finalize()
        assert protocol.decrypt(secret, salt_enc) == salt
    print(f"v{v} salt enc    ", salt_enc.hex())
    print(f"v{v} salt auth   ", protocol.authenticate(secret, salt_enc).hex())
    print(f"v{v} token auth  ", protocol.authenticate(token, sha256(b"cdh")).hex())

request = {
    1: "example.org",
    2: sha256(b"cdh"),
    3: [{"type": "public-key", "id": b"\x07" * 16}],
    4: {"hmac-secret": {1: platform_cose, 2: b"\x01" * 48, 3: b"\x02" * 32, 4: 2}},
    6: b"\x03" * 32,
    7: 2,
}
print("getAssertion   ", (b"\x02" + cbor.encode(request)).hex())
