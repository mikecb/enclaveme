#!/usr/bin/env python3
"""Reference for the parts of SPEC.md sections 3 and 5 that two implementations
must compute alike: the channel's transcript digest, keys and records, and a
group's id.

Written from the specification and independent of the Rust code, to check one
against the other. It needs the `cryptography` package for AES-GCM.

Run it to print the test vectors in SPEC.md sections 3.8 and 5.8.
"""

import hashlib
import hmac

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def H(*parts):
    return hashlib.sha512(b"".join(parts)).digest()


def hkdf(salt, secret, info, length=32):
    """HKDF-SHA-512 (RFC 5869) for an output of at most one hash block."""
    assert length <= 64
    prk = hmac.new(salt, secret, hashlib.sha512).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha512).digest()[:length]


class Stream:
    """The test stream of section 3.8."""

    def __init__(self, label):
        self.label = label
        self.block = 0
        self.buffer = b""

    def take(self, length):
        while len(self.buffer) < length:
            self.buffer += H(self.label, self.block.to_bytes(8, "big"))
            self.block += 1
        out, self.buffer = self.buffer[:length], self.buffer[length:]
        return out


def record(key, counter, message):
    nonce = bytes(4) + counter.to_bytes(8, "big")
    ciphertext = AESGCM(key).encrypt(nonce, message, None)
    return len(ciphertext).to_bytes(4, "big") + ciphertext


def show(name, data):
    print(f"{name}:\n")
    print("```")
    text = data.hex()
    for start in range(0, len(text), 64):
        print(text[start : start + 64])
    print("```\n")


def channel_vector():
    stream = Stream(b"enclaveme/v1/channel/test")
    kem_public = stream.take(1665)
    ciphertext = stream.take(1665)
    responder = stream.take(2592)
    shared = stream.take(32)

    hello = b"\x01\x00" + kem_public
    th = H(b"enclaveme/v1/channel/handshake", hello, ciphertext, responder)
    k_i = hkdf(th, shared, b"enclaveme/v1/channel/key/initiator")
    k_r = hkdf(th, shared, b"enclaveme/v1/channel/key/responder")

    show("Transcript digest th", th)
    show("Initiator's key", k_i)
    show("Responder's key", k_r)
    show('The initiator\'s first record, carrying "enclaveme" (ASCII)', record(k_i, 0, b"enclaveme"))
    show("The responder's second record, carrying an empty message", record(k_r, 1, b""))


def group_vector():
    group = b"\x01\x02\x03" + b"".join(bytes([i]) * 2592 for i in (1, 2, 3))
    show("Group id", H(b"enclaveme/v1/group/id", group))


if __name__ == "__main__":
    channel_vector()
    group_vector()
