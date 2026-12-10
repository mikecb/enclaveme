"""Test certificates and a packed attestation for enclaveme-fido.

Writes src/testdata/: a made-up attestation PKI (P-256 root and
intermediate, an RSA root as older Yubico keys use, an unrelated root) and
an attestation certificate with an AAGUID, then prints a registration and an
assertion made here, independently of the Rust code, and checked with
python-fido2's own verifier. Run from the crate's directory with
python-fido2 2.x and cryptography installed:

    python3 reference/attestation.py
"""

import datetime
import hashlib
import struct

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from fido2 import cbor
from fido2.attestation import PackedAttestation
from fido2.utils import int2bytes

OUT = "src/testdata/"
AAGUID = bytes.fromhex("0123456789abcdef0123456789abcdef")
START = datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc)
END = datetime.datetime(2060, 1, 1, tzinfo=datetime.timezone.utc)


def ec_key(scalar):
    return ec.derive_private_key(scalar, ec.SECP256R1())


def name(cn, ou=None):
    parts = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if ou:
        # What WebAuthn asks of an attestation certificate's subject.
        parts = [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "SE"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou),
        ] + parts
    return x509.Name(parts)


def cert(subject, key, issuer, issuer_key, ca, serial, aaguid=None):
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(START)
        .not_valid_after(END)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if aaguid:
        # id-fido-gen-ce-aaguid: an OCTET STRING holding the 16 bytes.
        builder = builder.add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4"), b"\x04\x10" + aaguid
            ),
            critical=False,
        )
    return builder.sign(issuer_key, hashes.SHA256())


def save(filename, certificate):
    with open(OUT + filename, "wb") as f:
        f.write(certificate.public_bytes(serialization.Encoding.DER))


root_key = ec_key(0x5001)
root = cert(name("Test FIDO Root"), root_key, name("Test FIDO Root"), root_key, True, 1)
inter_key = ec_key(0x5002)
inter = cert(name("Test FIDO Intermediate"), inter_key, root.subject, root_key, True, 2)
leaf_key = ec_key(0x5003)
leaf_name = name("Test Attestation", "Authenticator Attestation")
leaf = cert(leaf_name, leaf_key, inter.subject, inter_key, False, 3, AAGUID)
rsa_root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
rsa_root = cert(name("Test U2F Root"), rsa_root_key, name("Test U2F Root"), rsa_root_key, True, 4)
rsa_leaf = cert(leaf_name, leaf_key, rsa_root.subject, rsa_root_key, False, 5, AAGUID)
other_key = ec_key(0x5004)
other = cert(name("Other Root"), other_key, name("Other Root"), other_key, True, 6)
for filename, c in [
    ("root.der", root),
    ("intermediate.der", inter),
    ("leaf.der", leaf),
    ("rsa-root.der", rsa_root),
    ("rsa-leaf.der", rsa_leaf),
    ("other-root.der", other),
]:
    save(filename, c)
with open(OUT + "leaf-key.bin", "wb") as f:
    f.write(int2bytes(0x5003, 32))

# A registration: authenticator data with a P-256 credential key, and a
# packed attestation over it and a client data hash.
credential_key = ec_key(0x6001)
pn = credential_key.public_key().public_numbers()
cose = {1: 2, 3: -7, -1: 1, -2: int2bytes(pn.x, 32), -3: int2bytes(pn.y, 32)}
credential_id = bytes(range(16))
rp_hash = hashlib.sha256(b"enclaveme.example").digest()
flags = 0x01 | 0x04 | 0x40 | 0x80
auth_data = (
    rp_hash
    + bytes([flags])
    + struct.pack(">I", 1)
    + AAGUID
    + struct.pack(">H", len(credential_id))
    + credential_id
    + cbor.encode(cose)
    + cbor.encode({"hmac-secret": True})
)
cdh = hashlib.sha256(b"registration").digest()
signature = leaf_key.sign(auth_data + cdh, ec.ECDSA(hashes.SHA256()))
statement = {
    "alg": -7,
    "sig": signature,
    "x5c": [
        leaf.public_bytes(serialization.Encoding.DER),
        inter.public_bytes(serialization.Encoding.DER),
    ],
}
from fido2.webauthn import AuthenticatorData

PackedAttestation().verify(statement, AuthenticatorData(auth_data), cdh)
save_bytes = lambda filename, data: open(OUT + filename, "wb").write(data)
save_bytes("python-registration-auth-data.bin", auth_data)
save_bytes("python-registration-statement.cbor", cbor.encode(statement))

# An assertion by that credential, with the user verified.
assertion_data = rp_hash + bytes([0x05]) + struct.pack(">I", 7)
assertion_cdh = hashlib.sha256(b"assertion").digest()
assertion_sig = credential_key.sign(assertion_data + assertion_cdh, ec.ECDSA(hashes.SHA256()))
save_bytes("python-assertion-auth-data.bin", assertion_data)
save_bytes("python-assertion-signature.der", assertion_sig)
print("written to", OUT)
