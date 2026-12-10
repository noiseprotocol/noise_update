# snow with the "mlkem" modifier

This is a fork of the Rust Noise library [snow](https://github.com/mcginty/snow), version 0.10.3
(commit `54ef76ab8dd8d73f59d41cc85cc2ae35fceb3acd`), that implements the draft in
[`../NoiseMLKEM.md`](../NoiseMLKEM.md). It exists to produce test vectors and to find the places
where the draft is not yet specific enough to implement. It is an experiment, not something to
deploy.

Everything new is behind the `mlkem` Cargo feature. Without it the crate builds and tests as
upstream does.

```text
cargo test --features mlkem
```

## What is here

| Path | Contents |
| --- | --- |
| `tests/vectors/mlkem.json` | 600 test vectors |
| `tests/mlkem_vectors.rs` | Generates the vectors and checks the library against them |
| `tests/mlkem.rs` | Handshake tests: every pattern and PSK placement, message sizes, rejection cases |
| `mlkem-reference/noise_mlkem.py` | Independent recomputation of the vectors in Python |
| `tests/vectors/mlkem_edge.json` | 6 more vectors, at the edges of the DH encodings |
| `mlkem-reference/edge_vectors.py` | Finds the inputs for those and writes them |
| `src/mlkem.rs` | Handshake processing for `e`, `s`, `ekem`, `skem`, `r`, `psk` |
| `src/resolvers/mlkem.rs` | ML-KEM (libcrux), the hybrid construction, X448, P-384, P-521 |
| `src/params/patterns.rs` | The `mlkem` and `noss` modifiers as rewrites of the Noise patterns |
| `src/params/mod.rs` | Protocol names such as `Noise_NX1mlkem_MLKEM1024+448_ChaChaPoly_SHA512` |

Smaller changes are in `Cargo.toml`, `src/builder.rs`, `src/constants.rs`, `src/error.rs`,
`src/handshakestate.rs`, `src/lib.rs`, `src/resolvers/default.rs`, `src/resolvers/mod.rs` and
`src/types.rs`. To see all of them, compare with a checkout of the upstream commit above.

## Test vectors

`tests/vectors/mlkem.json` is in the Cacophony format that the Noise wiki describes and that
snow's other vector files use: a `vectors` list whose entries have `protocol_name`,
`init_prologue`, `init_psks`, `init_static`, `init_ephemeral`, `init_remote_static`, the `resp_`
counterparts, `handshake_hash`, and `messages` with a `payload` and `ciphertext` each. All values
are hex. The last four messages of each vector are transport messages. The parties alternate,
the initiator first, so each sends two and each key is used with the nonces 0 and 1. In the
one-way pattern N the initiator sends all four.

ML-KEM needs more inputs than DH, so three things differ:

* Private keys (`init_static`, `resp_static`, `init_ephemeral`) are in seed form: the 64-byte
  ML-KEM seed `d || z` of FIPS 203, followed by the DH private key for a hybrid. For P-384 and
  P-521 that is a big-endian scalar of 48 or 66 bytes.
* `init_encaps_randomness` and `resp_encaps_randomness` list the randomness of each
  encapsulation that party performs, in order. Each is the 32-byte ML-KEM value `m`, followed for
  a hybrid by the private key of the fresh DH key pair.
* `init_nonces` and `resp_nonces` list the 16-byte `r` values that party sends, in order. Each
  is present only when that party sends a message with a `psk` token: the initiator for `psk0`,
  `psk1` and `psk3`, the responder for `psk2` and `psk4`.

There is no `resp_ephemeral`, because the responder never sends an `e` in these patterns.

The vectors cover all 13 patterns and all 47 placements of a single PSK, with each of ten KEM
choices: `MLKEM768` and `MLKEM1024`, alone and followed by `25519`, `448`, `P384` or `P521`.
That is 60 vectors for each choice and 600 in all, in a file of about 9.5 MB. Ciphers and hashes
rotate through ChaChaPoly, AESGCM, SHA256, SHA512, BLAKE2s and BLAKE2b.

The first 146 vectors are the ones the file had before P-384 and P-521 were added, unchanged
and in the same order. A vector's inputs depend only on its protocol name.

To write the file again after changing the draft or the code:

```text
SNOW_MLKEM_WRITE_VECTORS=1 cargo test --features mlkem --test mlkem_vectors
```

### Independent check

`mlkem-reference/noise_mlkem.py` recomputes every message, handshake hash and transport message
from the inputs in the vector file and requires them to be identical. It is written from the
draft and the Noise specification, uses different libraries (kyber-py for ML-KEM,
pyca/cryptography for the rest), and reads the 13 patterns from the table in `NoiseMLKEM.md`,
where the Rust code derives them from the Noise patterns by the draft's rules.

```text
pip install kyber-py cryptography
python3 mlkem-reference/noise_mlkem.py ../NoiseMLKEM.md tests/vectors/mlkem.json
```

The two implementations share one reading of the open questions below, so their agreement shows
that the vectors follow that reading, not that the reading is what the draft intends.

### Edge cases

Random inputs seldom give an x-coordinate that starts with zero bytes, or a scalar at an end
of its range, and those are the values that fixed-length encodings get wrong.
`tests/vectors/mlkem_edge.json` has six X1X1 vectors that do, in the same format with a
`comment` added to each:

* One each for `MLKEM768+P384`, `MLKEM1024+P521`, `MLKEM1024+448` and `MLKEM768+25519` with
  high-order zero bytes in the DH part of every public key, of a ciphertext, and of two DH
  outputs. A P-384 value has one or two such bytes and a P-521 value two or three, counting
  the byte that holds its top bit.
* One each for `MLKEM768+P384` and `MLKEM1024+P521` with the private scalars 1, 2, n - 2 and
  n - 1.

All use AESGCM and SHA512 with no PSK, so that every implementation below can run them. These
go the other way from the main file: the Python script finds the inputs and computes the
transcripts, and the library is the check.

```text
python3 mlkem-reference/edge_vectors.py ../NoiseMLKEM.md tests/vectors/mlkem_edge.json
```

### Other implementations

The library can check a vector file that another implementation wrote in this format:

```text
SNOW_MLKEM_CHECK_VECTORS=/path/to/vectors.json cargo test --features mlkem --test mlkem_vectors
```

On 2026-12-10 the vectors here were replayed with two other implementations, and theirs with
this one and with the Python script. Every vector an implementation could run came out
identical.

* [flynn/noise pull request 66](https://github.com/flynn/noise/pull/66) (Go, commit `3e5802d`)
  has ML-KEM alone and with P-384 or P-521, and takes X448 from a test-only module. It replayed
  480 of the 600 vectors here, all but the `25519` hybrids. Its own 360 vectors, which are in
  this format, pass here.
* [noise-hybrid](https://github.com/moxie0/noise-hybrid) 0.3.0 (Java, TypeScript, Rust) has
  hybrids with X448, P-384 or P-521, only AESGCM with SHA512, and no PSKs. That leaves 14 of the
  vectors here that it can run. Its own 78 vectors, converted to this format, pass here and in
  the Go implementation.

The six edge-case vectors were replayed the same day: all six here and in the Python script,
the five without `25519` in the Go implementation and in noise-hybrid's three.

### Invalid and unusual inputs

Also on 2026-12-10, 221 handshakes with one bad or unusual value each were run in this
library, the Python script, the Go implementation and noise-hybrid's three. The value was put
in an `e` or a clear `s` in the first message, in the DH part of an `ekem` ciphertext, in a
configured remote static key, or in a static private key. Every implementation that could run
a case made the same decision:

| Value | Decision |
| --- | --- |
| P-384 or P-521 x of p, all one bits, off the curve, or a valid x plus p | Refused |
| P-521 x with any of its seven unused bits set | Refused |
| P-384 or P-521 x of 0, which is on both curves | Accepted |
| X448 or X25519 u of small order, reduced or not | Refused |
| X448 or X25519 u of a valid point, not reduced | Accepted |
| ML-KEM public key with a coefficient of q or more, in any position | Refused |
| ML-KEM public key with a coefficient of q - 1 | Accepted |
| ML-KEM public key whose matrix takes 576 bytes of SHAKE-128 output to sample | Accepted |
| ML-KEM ciphertext with bytes replaced | Fails at the next AEAD check |
| P-384 or P-521 private scalar of 0, n or more, or with unused bits set | Refused |
| P-384 or P-521 private scalar of 1 or n - 1 | Accepted |

They differ in when they refuse. The Go implementation refuses a bad public key when it reads
or is configured with it. This library does that for the ML-KEM part only, and refuses a bad
DH part at the encapsulation, which is the receiver's next message. noise-hybrid and the
Python script refuse both parts at the encapsulation. None of this shows on the wire, because
the party that refuses sends nothing more either way.

The DH functions alone were also run on Project Wycheproof's ECDH vectors, taking the
x-coordinate of each NIST point: 789 cases for P-384, 660 for P-521 and 498 for X448 in all
six implementations, and 518 for X25519 in this library and the Python script. They agree on
every case, and with the listed output wherever the vector is a valid one. The one difference
is that outside a hybrid this library's `448` and `25519` return an all-zero output for a
point of small order, as upstream snow's `25519` does. In a hybrid that is an error.

## Open questions

Each of these is marked `TOTHINK` in the code where a decision had to be made.

1. **`noss` is not defined.** The code removes every `ss` token and accepts the modifier only
   for interactive patterns that have one, which among Noise's patterns means KK and IK. `Knoss`
   and `Xnoss` are rejected. (`src/params/patterns.rs`)
2. **Two PSKs in the first message.** `psk0+psk1` yields `psk, r, ..., psk, r`: two nonces in
   one message, where one would do. The rule is implemented as written. No vector covers this
   case, or any other with more than one PSK. (`src/params/patterns.rs`)
3. **The DH names `P384` and `P521`.** The draft uses `P521` in its second example name, but
   neither Noise nor the draft defines it. The code follows flynn/noise and noise-hybrid: a
   public key is the x-coordinate of its point alone, big-endian, 48 bytes for P-384 and 66 for
   P-521 (the compact representation of RFC 6090), with no prefix byte and no y-coordinate. A
   private key is a big-endian scalar of the same length, and the DH output is the x-coordinate
   of the shared point. A receiver uses either of the two points with that x-coordinate, since
   both give the same output. `P256` is still snow's own, with 65-byte uncompressed public keys,
   and is untested with this modifier. (`src/resolvers/mlkem.rs`, `src/params/mod.rs`)
4. **Bad DH public keys in a hybrid.** With `25519` or `448` a peer can force the DH half of a
   hybrid secret to zero with a low-order public key. The ML-KEM half still randomizes the
   secret, but implementations must agree on whether to continue. The code aborts. With `P384`
   or `P521` the DH fails if the public key is not below the field prime, or if no point on the
   curve has it as an x-coordinate. In both cases the failure comes at the encapsulation or
   decapsulation, not when the key is received. (`src/resolvers/mlkem.rs`)
5. **Public key validation.** The draft does not say when a received ML-KEM public key is
   checked or what happens when the check fails. The code applies the FIPS 203 section 7.2
   modulus check when a key is received, and when one is configured, and aborts the handshake on
   failure. (`src/mlkem.rs`)
6. **Key reuse rule for PSKs.** Noise section 9.3 forbids sending encrypted data after a `psk`
   unless the sender has sent an ephemeral public key. Under this modifier the responder never
   sends one. The party that sends a `psk` token's message now always sends an `r` with it; the
   party that receives it sends no nonce of its own. The draft does not restate the rule in
   these terms. Nothing is enforced here beyond the `r` rule.

One more thing is left unsaid in the draft. It does not say that `r` is sent in clear. It has
to be: with `psk0` the only key at that point is the one `r` is there to randomize. The code
sends every `r` in clear.

These choices are not in the draft and only affect the vector format, not the wire format:
private keys as seeds, and the layout of the encapsulation randomness.

## Behaviour worth knowing

* A `psk` modifier after `mlkem` is rejected, as is any other modifier: `NNpsk0+mlkem` is a
  protocol and `NNmlkem+psk0` is not. Applied in that order the pattern would get no `r`, and
  its first message would be encrypted under a key that depends only on the PSK. The draft does
  not state this rule yet.
* Every `psk` token is followed by an `r`, in whichever message it falls. `NNpsk2+mlkem` is
  `-> e` / `<- ekem, psk, r`, and `X1Npsk3+mlkem` is `-> e` / `<- ekem` / `-> s, psk, r` /
  `<- skem`.
* `ekem` ciphertexts are always sent in clear. `skem` ciphertexts and `s` public keys go through
  `EncryptAndHash`, so they are encrypted once a key exists.
* `e` is `MixHash` only, also in PSK handshakes. This differs from Noise section 9.2.
* A hybrid value is the ML-KEM part followed by the DH part. The DH part of a ciphertext is the
  public key of a key pair made for that ciphertext alone, and the DH part of the secret is the
  DH output of that key and the recipient's DH public key.
* A pre-message `s` is one `MixHash` of the whole public key.
* ML-KEM decapsulation does not fail on a tampered ciphertext. It returns a different secret, and
  the handshake fails at the next AEAD check.
* The default resolver gains X448, P-384 and P-521, through the `x448`, `p384` and `p521`
  crates, only when `mlkem` is enabled. All three also work as the DH function of an ordinary
  Noise protocol, for example `Noise_XX_P384_AESGCM_SHA512`.
* A P-384 or P-521 private key that is zero or not below the group order is rejected. When the
  library draws one, it clears the seven unused bits at the top of a P-521 scalar and draws
  again in the unlikely case that the result is out of range.
