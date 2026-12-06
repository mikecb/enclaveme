#!/usr/bin/env python3
"""Reference implementation of SPEC.md section 1 (verifiable secret sharing, version 1).

Written from the specification and independent of the Rust code, to check one
against the other. Not constant-time; never use it on a real secret.

Run it to print the test vector in SPEC.md section 1.12.
"""

import hashlib

Q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
VERSION = 1


def H(*parts):
    return hashlib.sha512(b"".join(parts)).digest()


def element(value):
    return value.to_bytes(48, "big")


def evaluate(coefficients, x):
    result = 0
    for coefficient in reversed(coefficients):
        result = (result * x + coefficient) % Q
    return result


def header(t, n, context):
    assert 2 <= t <= n <= 255 and len(context) <= 255
    return bytes([VERSION, t, n, len(context)]) + context


def commitment(head, i, s, m, salt):
    return H(b"enclaveme/v1/sharing/commit", head, bytes([i]), element(s), element(m), salt)


def challenge(head, commitments):
    digest = H(b"enclaveme/v1/sharing/challenge", head, *commitments)
    return int.from_bytes(digest[:48], "big") % Q


def deal(secret, t, n, context, random):
    """`random(length)` returns that many random bytes."""
    assert len(secret) == 32
    head = header(t, n, context)
    a = [int.from_bytes(secret, "big")]
    a += [int.from_bytes(random(48), "big") % Q for _ in range(t - 1)]
    b = [int.from_bytes(random(48), "big") % Q for _ in range(t)]
    salts = [random(32) for _ in range(n)]
    shares, commitments = [], []
    for i in range(1, n + 1):
        s, m, salt = evaluate(a, i), evaluate(b, i), salts[i - 1]
        commitments.append(commitment(head, i, s, m, salt))
        shares.append(bytes([VERSION, i]) + element(s) + salt)
    d = challenge(head, commitments)
    z = [(b[k] + d * a[k]) % Q for k in range(t)]
    dealing = head + b"".join(commitments) + b"".join(element(c) for c in z)
    return dealing, shares


def parse(dealing):
    version, t, n, length = dealing[:4]
    assert version == VERSION and 2 <= t <= n
    assert len(dealing) == 4 + length + 64 * n + 48 * t
    head, rest = dealing[: 4 + length], dealing[4 + length :]
    commitments = [rest[64 * i : 64 * i + 64] for i in range(n)]
    rest = rest[64 * n :]
    z = [int.from_bytes(rest[48 * k : 48 * k + 48], "big") for k in range(t)]
    assert all(c < Q for c in z)
    return head, t, n, commitments, z


def check(dealing, share):
    head, _, n, commitments, z = parse(dealing)
    if len(share) != 82 or share[0] != VERSION:
        return False
    i, s, salt = share[1], int.from_bytes(share[2:50], "big"), share[50:]
    if not 1 <= i <= n or s >= Q:
        return False
    d = challenge(head, commitments)
    m = (evaluate(z, i) - d * s) % Q
    return commitment(head, i, s, m, salt) == commitments[i - 1]


def combine(dealing, shares):
    _, t, _, _, _ = parse(dealing)
    assert all(check(dealing, share) for share in shares)
    points = {share[1]: int.from_bytes(share[2:50], "big") for share in shares}
    assert len(points) >= t
    points = list(points.items())[:t]
    secret = 0
    for xi, si in points:
        weight = 1
        for xj, _ in points:
            if xj != xi:
                weight = weight * xj * pow(xj - xi, -1, Q) % Q
        secret = (secret + si * weight) % Q
    assert secret < 2**256
    return secret.to_bytes(32, "big")


def dealing_id(dealing):
    return H(b"enclaveme/v1/sharing/id", dealing)


def test_stream():
    """The byte stream of SPEC.md section 1.12. For tests only."""
    state = {"block": 0, "buffer": b""}

    def random(length):
        while len(state["buffer"]) < length:
            state["buffer"] += H(b"enclaveme/v1/sharing/test", state["block"].to_bytes(8, "big"))
            state["block"] += 1
        out, state["buffer"] = state["buffer"][:length], state["buffer"][length:]
        return out

    return random


def wrapped(label, data):
    text = data.hex()
    lines = [text[i : i + 64] for i in range(0, len(text), 64)]
    return f"{label}:\n\n```\n" + "\n".join(lines) + "\n```\n"


if __name__ == "__main__":
    secret = bytes(range(32))
    dealing, shares = deal(secret, 2, 3, b"test vector", test_stream())
    for share in shares:
        assert check(dealing, share)
    for pair in ([0, 1], [0, 2], [1, 2], [2, 0], [0, 1, 2]):
        assert combine(dealing, [shares[i] for i in pair]) == secret
    assert not check(dealing, shares[0][:-1] + bytes([shares[0][-1] ^ 1]))
    print(wrapped("Dealing", dealing))
    for index, share in enumerate(shares, start=1):
        print(wrapped(f"Share {index}", share))
    print(wrapped("Dealing id", dealing_id(dealing)))
