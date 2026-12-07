#!/usr/bin/env python3
"""Reference for SPEC.md section 5.2: a group's encoding and its id.

Written from the specification and independent of the Rust code, to check one
against the other.

Run it to print the test vector in SPEC.md section 5.8.
"""

import hashlib

IDENTITY_KEY_LEN = 2592


def group(threshold, keys):
    assert 2 <= threshold <= len(keys) <= 255
    assert all(len(key) == IDENTITY_KEY_LEN for key in keys)
    assert len(set(keys)) == len(keys)
    return bytes([1, threshold, len(keys)]) + b"".join(keys)


def group_id(encoded):
    return hashlib.sha512(b"enclaveme/v1/group/id" + encoded).digest()


if __name__ == "__main__":
    keys = [bytes([i]) * IDENTITY_KEY_LEN for i in (1, 2, 3)]
    text = group_id(group(2, keys)).hex()
    print("Group id:\n")
    print("```")
    for start in range(0, len(text), 64):
        print(text[start : start + 64])
    print("```")
