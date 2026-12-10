#!/usr/bin/env python3
"""An independent recomputation of the NoiseMLKEM test vectors.

This is written from NoiseMLKEM.md and the Noise specification, not from the Rust code, and uses
different cryptographic libraries (kyber-py for ML-KEM, pyca/cryptography for the rest). It takes
the handshake patterns straight from the table in NoiseMLKEM.md, where the Rust code derives them
from the Noise patterns by the draft's rules, so agreement also checks the table against the rules.

It shares the Rust code's reading of everything the draft leaves open (see TOTHINK in the README),
so it catches implementation mistakes, not misreadings of the draft.

Usage:
    pip install kyber-py cryptography
    python3 noise_mlkem.py path/to/NoiseMLKEM.md path/to/mlkem.json
"""

import hashlib
import hmac
import json
import re
import sys

from cryptography.hazmat.primitives.asymmetric import ec, x448, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from kyber_py.ml_kem import ML_KEM_768, ML_KEM_1024

# ---------------------------------------------------------------------------------------------
# Patterns


def read_pattern_table(markdown_path):
    """Read the left-hand column of the pattern table in NoiseMLKEM.md.

    Returns {name: (initiator pre-message, responder pre-message, [(sender, tokens), ...])}.
    """
    patterns = {}
    name, lines = None, []
    in_table = False
    with open(markdown_path, encoding="utf-8") as f:
        for line in f:
            if line.startswith("```"):
                in_table = not in_table
                continue
            if not in_table:
                continue
            left = line[:34].strip()  # the right-hand column starts at column 34
            if left.endswith(":"):
                name, lines = left[:-1], []
                patterns[name] = lines
            elif left and name:
                lines.append(left)

    parsed = {}
    for name, lines in patterns.items():
        pre = {"->": [], "<-": []}
        if "..." in lines:
            split = lines.index("...")
            for line in lines[:split]:
                arrow, tokens = line.split(None, 1)
                pre[arrow] += [t.strip() for t in tokens.split(",")]
            lines = lines[split + 1:]
        messages = []
        for i, line in enumerate(lines):
            arrow, tokens = line.split(None, 1)
            assert arrow == ("->" if i % 2 == 0 else "<-"), (name, line)
            messages.append([t.strip() for t in tokens.split(",")])
        parsed[name] = (pre["->"], pre["<-"], messages)
    return parsed


def handshake_pattern(table, handshake):
    """Apply the psk modifiers of a name such as "NX1psk0+mlkem" to the table's pattern."""
    base, rest = re.fullmatch(r"([A-Z][A-Z0-9]*)(.*)", handshake).groups()
    modifiers = rest.split("+")
    assert modifiers[-1] == "mlkem", "mlkem must be the last modifier"
    noss = "noss" in modifiers
    pre_i, pre_r, messages = table[base + ("noss+" if noss else "") + "mlkem"]
    messages = [list(tokens) for tokens in messages]

    psks = [int(m[3:]) for m in modifiers if m.startswith("psk")]
    for n in psks:
        # Noise section 9: psk0 goes at the start of the first message, pskN at the end of
        # message N.
        if n == 0:
            messages[0].insert(0, "psk")
        else:
            messages[n - 1].append("psk")
    # NoiseMLKEM: an "r" after any "psk".
    with_nonces = []
    for tokens in messages:
        with_nonces.append([])
        for token in tokens:
            with_nonces[-1].append(token)
            if token == "psk":
                with_nonces[-1].append("r")
    return pre_i, pre_r, with_nonces


# ---------------------------------------------------------------------------------------------
# Crypto functions

HASHES = {
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
    "BLAKE2s": hashlib.blake2s,
    "BLAKE2b": hashlib.blake2b,
}


class Cipher:
    """The Noise cipher functions, with a 32-byte key and a 64-bit counter nonce."""

    def __init__(self, name):
        self.name = name

    def _aead(self, key, n):
        if self.name == "ChaChaPoly":
            return ChaCha20Poly1305(key), bytes(4) + n.to_bytes(8, "little")
        if self.name == "AESGCM":
            return AESGCM(key), bytes(4) + n.to_bytes(8, "big")
        raise ValueError(self.name)

    def encrypt(self, key, n, ad, plaintext):
        aead, nonce = self._aead(key, n)
        return aead.encrypt(nonce, plaintext, ad)

    def decrypt(self, key, n, ad, ciphertext):
        aead, nonce = self._aead(key, n)
        return aead.decrypt(nonce, ciphertext, ad)


class MontgomeryDh:
    """X25519 or X448 (RFC 7748). Keys and outputs are all `length` bytes."""

    def __init__(self, length, private_type, public_type):
        self.length, self.private_type, self.public_type = length, private_type, public_type

    def public(self, private):
        return self.private_type.from_private_bytes(private).public_key().public_bytes_raw()

    def dh(self, private, public):
        return self.private_type.from_private_bytes(private).exchange(
            self.public_type.from_public_bytes(public))


class NistDh:
    """ECDH on a NIST prime curve. A private key is a big-endian scalar. A public key is the
    x-coordinate of its point alone, big-endian (the compact representation of RFC 6090), and
    so is the output. All three are `length` bytes."""

    def __init__(self, curve, p, b):
        self.curve, self.p, self.b = curve, p, b
        self.length = (p.bit_length() + 7) // 8
        assert p % 4 == 3  # so that a square root is one exponentiation

    def _private(self, private):
        assert len(private) == self.length
        return ec.derive_private_key(int.from_bytes(private, "big"), self.curve)

    def public(self, private):
        x = self._private(private).public_key().public_numbers().x
        return x.to_bytes(self.length, "big")

    def _point(self, public):
        # Two points have this x-coordinate, one the negation of the other. Both give the same
        # output, so either root will do.
        assert len(public) == self.length
        x = int.from_bytes(public, "big")
        assert x < self.p, "x-coordinate is not below the field prime"
        y_squared = (pow(x, 3, self.p) - 3 * x + self.b) % self.p
        y = pow(y_squared, (self.p + 1) // 4, self.p)
        assert y * y % self.p == y_squared, "no point on the curve has this x-coordinate"
        return ec.EllipticCurvePublicNumbers(x, y, self.curve).public_key()

    def dh(self, private, public):
        return self._private(private).exchange(ec.ECDH(), self._point(public))


DH_FUNCTIONS = {
    "25519": MontgomeryDh(32, x25519.X25519PrivateKey, x25519.X25519PublicKey),
    "448": MontgomeryDh(56, x448.X448PrivateKey, x448.X448PublicKey),
    # The curve equation is y^2 = x^3 - 3x + b over the field of p elements (FIPS 186-4, D.1.2).
    "P384": NistDh(
        ec.SECP384R1(), 2**384 - 2**128 - 2**96 + 2**32 - 1,
        int("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875a"
            "c656398d8a2ed19d2a85c8edd3ec2aef", 16)),
    "P521": NistDh(
        ec.SECP521R1(), 2**521 - 1,
        int("0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e1"
            "56193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00", 16)),
}


class Kem:
    """ML-KEM, or ML-KEM followed by a DH function. Every value is the ML-KEM part followed by
    the DH part."""

    def __init__(self, name):
        kem_name, _, dh_name = name.partition("+")
        self.mlkem = {"MLKEM768": ML_KEM_768, "MLKEM1024": ML_KEM_1024}[kem_name]
        self.dh = DH_FUNCTIONS[dh_name] if dh_name else None
        self.mlkem_pub_len = {"MLKEM768": 1184, "MLKEM1024": 1568}[kem_name]
        self.mlkem_ct_len = {"MLKEM768": 1088, "MLKEM1024": 1568}[kem_name]
        dh_len = self.dh.length if self.dh else 0
        self.pub_len = self.mlkem_pub_len + dh_len
        self.ct_len = self.mlkem_ct_len + dh_len

    def public_key(self, private):
        """A private key is the ML-KEM seed d || z, then the DH private key."""
        ek, _ = self.mlkem.key_derive(private[:64])
        return ek + (self.dh.public(private[64:]) if self.dh else b"")

    def encapsulate(self, public, randomness):
        """Randomness is the ML-KEM value m, then the private key of a fresh DH key pair.
        Returns (ciphertext, shared secret)."""
        secret, ciphertext = self.mlkem._encaps_internal(public[:self.mlkem_pub_len],
                                                         randomness[:32])
        if self.dh:
            ciphertext += self.dh.public(randomness[32:])
            secret += self.dh.dh(randomness[32:], public[self.mlkem_pub_len:])
        return ciphertext, secret

    def decapsulate(self, private, ciphertext):
        _, dk = self.mlkem.key_derive(private[:64])
        secret = self.mlkem.decaps(dk, ciphertext[:self.mlkem_ct_len])
        if self.dh:
            secret += self.dh.dh(private[64:], ciphertext[self.mlkem_ct_len:])
        return secret


# ---------------------------------------------------------------------------------------------
# Noise SymmetricState (Noise specification, section 5.2)


class SymmetricState:
    def __init__(self, protocol_name, hash_name, cipher):
        self.hash = HASHES[hash_name]
        self.hashlen = self.hash().digest_size
        self.cipher = cipher
        name = protocol_name.encode()
        self.h = name.ljust(self.hashlen, b"\0") if len(name) <= self.hashlen else self._hash(name)
        self.ck = self.h
        self.k, self.n = None, 0

    def _hash(self, data):
        return self.hash(data).digest()

    def _hkdf(self, ikm, outputs):
        temp_key = hmac.new(self.ck, ikm, self.hash).digest()
        out, previous = [], b""
        for i in range(1, outputs + 1):
            previous = hmac.new(temp_key, previous + bytes([i]), self.hash).digest()
            out.append(previous)
        return out

    def mix_hash(self, data):
        self.h = self._hash(self.h + data)

    def mix_key(self, ikm):
        self.ck, temp_k = self._hkdf(ikm, 2)
        self.k, self.n = temp_k[:32], 0

    def mix_key_and_hash(self, ikm):
        self.ck, temp_h, temp_k = self._hkdf(ikm, 3)
        self.mix_hash(temp_h)
        self.k, self.n = temp_k[:32], 0

    def encrypt_and_hash(self, plaintext):
        if self.k is None:
            ciphertext = plaintext
        else:
            ciphertext = self.cipher.encrypt(self.k, self.n, self.h, plaintext)
            self.n += 1
        self.mix_hash(ciphertext)
        return ciphertext

    def decrypt_and_hash(self, ciphertext):
        if self.k is None:
            plaintext = ciphertext
        else:
            plaintext = self.cipher.decrypt(self.k, self.n, self.h, ciphertext)
            self.n += 1
        self.mix_hash(ciphertext)
        return plaintext

    def encrypted_len(self, plaintext_len):
        return plaintext_len + (16 if self.k is not None else 0)

    def split(self):
        temp_k1, temp_k2 = self._hkdf(b"", 2)
        return temp_k1[:32], temp_k2[:32]


# ---------------------------------------------------------------------------------------------
# NoiseMLKEM handshake


class Party:
    def __init__(self, initiator, protocol_name, pattern, prologue, psk=None, static=None,
                 ephemeral=None, remote_static=None, nonces=(), encaps_randomness=()):
        _, _, kem_name, cipher_name, hash_name = protocol_name.split("_")
        self.kem = Kem(kem_name)
        self.initiator = initiator
        self.psk = psk
        self.s, self.e = static, ephemeral  # private keys
        self.rs, self.re = remote_static, None  # public keys
        self.nonces = list(nonces)
        self.encaps_randomness = list(encaps_randomness)

        self.ss = SymmetricState(protocol_name, hash_name, Cipher(cipher_name))
        self.ss.mix_hash(prologue)
        pre_i, pre_r, self.messages = pattern
        for tokens, key_is_initiators in ((pre_i, True), (pre_r, False)):
            for token in tokens:
                assert token == "s"
                mine = key_is_initiators == initiator
                self.ss.mix_hash(self.kem.public_key(self.s) if mine else self.rs)
        self.position = 0

    def write_message(self, payload):
        out = b""
        for token in self.messages[self.position]:
            if token == "e":
                public = self.kem.public_key(self.e)
                out += public
                self.ss.mix_hash(public)
            elif token == "s":
                out += self.ss.encrypt_and_hash(self.kem.public_key(self.s))
            elif token == "ekem":
                ciphertext, secret = self.kem.encapsulate(self.re, self.encaps_randomness.pop(0))
                out += ciphertext
                self.ss.mix_hash(ciphertext)
                self.ss.mix_key(secret)
            elif token == "skem":
                ciphertext, secret = self.kem.encapsulate(self.rs, self.encaps_randomness.pop(0))
                out += self.ss.encrypt_and_hash(ciphertext)
                self.ss.mix_key(secret)
            elif token == "r":
                nonce = self.nonces.pop(0)
                assert len(nonce) == 16
                out += nonce
                self.ss.mix_hash(nonce)
                self.ss.mix_key(nonce)
            elif token == "psk":
                self.ss.mix_key_and_hash(self.psk)
            else:
                raise ValueError(token)
        out += self.ss.encrypt_and_hash(payload)
        self.position += 1
        return out

    def read_message(self, message):
        def take(n):
            nonlocal message
            head, message = message[:n], message[n:]
            assert len(head) == n, "message too short"
            return head

        for token in self.messages[self.position]:
            if token == "e":
                self.re = take(self.kem.pub_len)
                self.ss.mix_hash(self.re)
            elif token == "s":
                self.rs = self.ss.decrypt_and_hash(take(self.ss.encrypted_len(self.kem.pub_len)))
            elif token == "ekem":
                ciphertext = take(self.kem.ct_len)
                self.ss.mix_hash(ciphertext)
                self.ss.mix_key(self.kem.decapsulate(self.e, ciphertext))
            elif token == "skem":
                ciphertext = self.ss.decrypt_and_hash(
                    take(self.ss.encrypted_len(self.kem.ct_len)))
                self.ss.mix_key(self.kem.decapsulate(self.s, ciphertext))
            elif token == "r":
                nonce = take(16)
                self.ss.mix_hash(nonce)
                self.ss.mix_key(nonce)
            elif token == "psk":
                self.ss.mix_key_and_hash(self.psk)
            else:
                raise ValueError(token)
        payload = self.ss.decrypt_and_hash(message)
        self.position += 1
        return payload

    def finished(self):
        return self.position == len(self.messages)


# ---------------------------------------------------------------------------------------------
# Test vectors


def check_vector(table, vector):
    name = vector["protocol_name"]
    get = lambda key: bytes.fromhex(vector[key]) if key in vector else None
    pattern = handshake_pattern(table, name.split("_")[1])
    assert vector.get("init_psks") == vector.get("resp_psks")
    psk = bytes.fromhex(vector["init_psks"][0]) if "init_psks" in vector else None

    unhex_list = lambda key: [bytes.fromhex(value) for value in vector.get(key, [])]
    init = Party(True, name, pattern, get("init_prologue"), psk, get("init_static"),
                 get("init_ephemeral"), get("init_remote_static"), unhex_list("init_nonces"),
                 unhex_list("init_encaps_randomness"))
    resp = Party(False, name, pattern, get("resp_prologue"), psk, get("resp_static"), None,
                 get("resp_remote_static"), unhex_list("resp_nonces"),
                 unhex_list("resp_encaps_randomness"))

    messages = [(bytes.fromhex(m["payload"]), bytes.fromhex(m["ciphertext"]))
                for m in vector["messages"]]
    handshake_len = len(pattern[2])
    for i, (payload, expected) in enumerate(messages[:handshake_len]):
        sender, receiver = (init, resp) if i % 2 == 0 else (resp, init)
        ciphertext = sender.write_message(payload)
        assert ciphertext == expected, f"{name}: handshake message {i} differs"
        assert receiver.read_message(ciphertext) == payload, f"{name}: message {i} payload"

    assert init.finished() and resp.finished()
    assert init.ss.h == resp.ss.h == get("handshake_hash"), f"{name}: handshake hash differs"
    assert not init.encaps_randomness and not resp.encaps_randomness, f"{name}: unused randomness"
    assert not init.nonces and not resp.nonces, f"{name}: unused nonces"
    # Static keys sent during the handshake arrived intact.
    for sender, receiver in ((init, resp), (resp, init)):
        if sender.s is not None and receiver.rs is not None:
            assert receiver.rs == sender.kem.public_key(sender.s), f"{name}: static key"

    # Transport messages. The first key is for the initiator's messages, the second for the
    # responder's; in a one-way pattern only the initiator sends.
    k1, k2 = init.ss.split()
    assert (k1, k2) == resp.ss.split()
    oneway = handshake_len == 1
    counters = {k1: 0, k2: 0}
    cipher = init.ss.cipher
    for j, (payload, expected) in enumerate(messages[handshake_len:]):
        key = k1 if oneway or j % 2 == 0 else k2
        ciphertext = cipher.encrypt(key, counters[key], b"", payload)
        counters[key] += 1
        assert ciphertext == expected, f"{name}: transport message {j} differs"


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    table = read_pattern_table(sys.argv[1])
    assert len(table) == 13, f"expected 13 patterns in the table, found {len(table)}"
    with open(sys.argv[2], encoding="utf-8") as f:
        vectors = json.load(f)["vectors"]
    for vector in vectors:
        check_vector(table, vector)
    print(f"{len(vectors)} vectors recomputed, all identical")


if __name__ == "__main__":
    main()
