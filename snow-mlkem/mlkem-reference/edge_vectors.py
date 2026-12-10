#!/usr/bin/env python3
"""Write test vectors whose DH keys and outputs sit at the edges of their encodings.

Random inputs seldom give an x-coordinate that starts with zero bytes, or a scalar at an end of
its range, and those are the values that fixed-length encodings get wrong. This script searches
for inputs that do, runs the handshakes with the code in noise_mlkem.py, and writes the result
in the format of the other vector file. The search is deterministic and takes a minute or two.

Usage:
    python3 edge_vectors.py path/to/NoiseMLKEM.md path/to/mlkem_edge.json
"""

import hashlib
import itertools
import json
import sys

from cryptography.hazmat.primitives.asymmetric import ec

import noise_mlkem as ref

# Group orders (FIPS 186-4, D.1.2).
ORDERS = {
    "P384": int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
                "581a0db248b0a77aecec196accc52973", 16),
    "P521": int("01" + "ff" * 32 + "fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6f"
                "b71e91386409", 16),
}

# For each DH function, how many high-order zero bytes to look for: in the harder searches and
# in the easier ones. A P521 value always starts with seven zero bits.
ZERO_BYTES = {"P384": (2, 1), "P521": (3, 2), "448": (2, 1), "25519": (2, 1)}


def randomness(label, length):
    return hashlib.shake_256(label.encode()).digest(length)


class Search:
    def __init__(self, dh_name):
        self.name = dh_name
        self.dh = ref.DH_FUNCTIONS[dh_name]
        self.order = ORDERS.get(dh_name)

    def scalar(self, value):
        return value.to_bytes(self.dh.length, "big")

    def private_keys(self, label):
        for i in itertools.count():
            private = bytearray(randomness(f"{label}/{i}", self.dh.length))
            if self.order:
                if self.name == "P521":
                    private[0] &= 0x01
                if not 0 < int.from_bytes(private, "big") < self.order:
                    continue
            yield bytes(private)

    def zero_bytes(self, value):
        """High-order zero bytes: leading for a big-endian value, trailing for little-endian."""
        digits = value if self.order else value[::-1]
        return len(digits) - len(digits.lstrip(b"\0"))

    def public_with_zeros(self, label, count):
        """A private key whose public key has at least `count` high-order zero bytes."""
        return next(private for private in self.private_keys(label)
                    if self.zero_bytes(self.dh.public(private)) >= count)

    def output_with_zeros(self, label, peer_public, count):
        """A private key whose DH output with `peer_public` has that many."""
        if self.order:
            point = self.dh._point(peer_public)
            output = lambda private: self.dh._private(private).exchange(ec.ECDH(), point)
        else:
            output = lambda private: self.dh.dh(private, peer_public)
        return next(private for private in self.private_keys(label)
                    if self.zero_bytes(output(private)) >= count)


def vector(table, protocol_name, comment, init_static, resp_static, init_ephemeral,
           init_encaps, resp_encaps):
    """Run an X1X1 handshake with these inputs and return it as a test vector."""
    pattern = ref.handshake_pattern(table, protocol_name.split("_")[1])
    prologue = b"edge cases"
    init = ref.Party(True, protocol_name, pattern, prologue, static=init_static,
                     ephemeral=init_ephemeral, encaps_randomness=init_encaps)
    resp = ref.Party(False, protocol_name, pattern, prologue, static=resp_static,
                     encaps_randomness=resp_encaps)
    messages = []
    for i in range(len(pattern[2])):
        sender, receiver = (init, resp) if i % 2 == 0 else (resp, init)
        payload = f"handshake message {i}".encode()
        ciphertext = sender.write_message(payload)
        assert receiver.read_message(ciphertext) == payload
        messages.append({"payload": payload.hex(), "ciphertext": ciphertext.hex()})
    keys = init.ss.split()
    assert keys == resp.ss.split()
    for j in range(4):  # two from each party, alternating, the initiator first
        payload = f"transport message {j}".encode()
        ciphertext = init.ss.cipher.encrypt(keys[j % 2], j // 2, b"", payload)
        messages.append({"payload": payload.hex(), "ciphertext": ciphertext.hex()})
    result = {
        "protocol_name": protocol_name,
        "comment": comment,
        "init_prologue": prologue.hex(),
        "init_static": init_static.hex(),
        "init_ephemeral": init_ephemeral.hex(),
        "init_encaps_randomness": [r.hex() for r in init_encaps],
        "resp_prologue": prologue.hex(),
        "resp_static": resp_static.hex(),
        "resp_encaps_randomness": [r.hex() for r in resp_encaps],
        "handshake_hash": init.ss.h.hex(),
        "messages": messages,
    }
    ref.check_vector(table, result)
    return result


def zeros_vector(table, kem_name):
    """High-order zero bytes in every public key, in the DH part of a ciphertext and in two DH
    outputs. In X1X1 the responder encapsulates to the initiator's ephemeral key and then its
    static key, and the initiator to the responder's static key."""
    dh_name = kem_name.split("+")[1]
    search = Search(dh_name)
    kem = ref.Kem(kem_name)
    many, some = ZERO_BYTES[dh_name]
    label = f"zeros/{kem_name}"
    dh_public = lambda private: search.dh.public(private)

    init_static = search.public_with_zeros(f"{label}/init static", many)
    resp_static = search.public_with_zeros(f"{label}/resp static", some)
    init_ephemeral = search.public_with_zeros(f"{label}/init ephemeral", some)
    to_ephemeral = search.public_with_zeros(f"{label}/ciphertext", many)
    to_resp_static = search.output_with_zeros(f"{label}/output 1", dh_public(resp_static), many)
    to_init_static = search.output_with_zeros(f"{label}/output 2", dh_public(init_static), some)

    counts = [search.zero_bytes(dh_public(key))
              for key in (init_static, resp_static, init_ephemeral, to_ephemeral)]
    counts += [search.zero_bytes(search.dh.dh(to_resp_static, dh_public(resp_static))),
               search.zero_bytes(search.dh.dh(to_init_static, dh_public(init_static)))]
    comment = ("High-order zero bytes in the DH parts: {} in the initiator's static public key, "
               "{} in the responder's, {} in the ephemeral public key, {} in the first "
               "ciphertext, {} in the DH output of the initiator's encapsulation, {} in that of "
               "the responder's second.").format(*counts)
    print(f"{kem_name}: {comment}")
    seed = lambda name, length: randomness(f"{label}/{name}", length)
    return vector(
        table, f"Noise_X1X1mlkem_{kem_name}_AESGCM_SHA512", comment,
        seed("init seed", 64) + init_static, seed("resp seed", 64) + resp_static,
        seed("ephemeral seed", 64) + init_ephemeral,
        [seed("m 1", 32) + to_resp_static],
        [seed("m 2", 32) + to_ephemeral, seed("m 3", 32) + to_init_static])


def scalars_vector(table, kem_name):
    """The smallest and largest private scalars. With the scalar 1 the public key is the base
    point, and with n - 1 it has the same x-coordinate."""
    search = Search(kem_name.split("+")[1])
    n = search.order
    label = f"scalars/{kem_name}"
    seed = lambda name, length: randomness(f"{label}/{name}", length)
    comment = ("DH private scalars at the ends of their range: 1 for the initiator's static key "
               "and its encapsulation, n - 1 for the responder's static key and its first "
               "encapsulation, 2 for the ephemeral key and n - 2 for the last encapsulation.")
    print(f"{kem_name}: {comment}")
    return vector(
        table, f"Noise_X1X1mlkem_{kem_name}_AESGCM_SHA512", comment,
        seed("init seed", 64) + search.scalar(1), seed("resp seed", 64) + search.scalar(n - 1),
        seed("ephemeral seed", 64) + search.scalar(2),
        [seed("m 1", 32) + search.scalar(1)],
        [seed("m 2", 32) + search.scalar(n - 1), seed("m 3", 32) + search.scalar(n - 2)])


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    table = ref.read_pattern_table(sys.argv[1])
    vectors = [zeros_vector(table, kem_name) for kem_name in
               ("MLKEM768+P384", "MLKEM1024+P521", "MLKEM1024+448", "MLKEM768+25519")]
    vectors += [scalars_vector(table, kem_name) for kem_name in
                ("MLKEM768+P384", "MLKEM1024+P521")]
    with open(sys.argv[2], "w", encoding="utf-8") as f:
        json.dump({"vectors": vectors}, f, indent=2)
        f.write("\n")
    print(f"{len(vectors)} vectors written")


if __name__ == "__main__":
    main()
