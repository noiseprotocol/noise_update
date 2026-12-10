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
| `tests/vectors/mlkem.json` | 146 test vectors |
| `tests/mlkem_vectors.rs` | Generates the vectors and checks the library against them |
| `tests/mlkem.rs` | Handshake tests: every pattern and PSK placement, message sizes, rejection cases |
| `mlkem-reference/noise_mlkem.py` | Independent recomputation of the vectors in Python |
| `src/mlkem.rs` | Handshake processing for `e`, `s`, `ekem`, `skem`, `r`, `psk` |
| `src/resolvers/mlkem.rs` | ML-KEM-768 and ML-KEM-1024 (libcrux), the hybrid construction, X448 |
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
are hex. The last two messages of each vector are transport messages.

ML-KEM needs more inputs than DH, so three things differ:

* Private keys (`init_static`, `resp_static`, `init_ephemeral`) are in seed form: the 64-byte
  ML-KEM seed `d || z` of FIPS 203, followed by the DH private key for a hybrid.
* `init_encaps_randomness` and `resp_encaps_randomness` list the randomness of each
  encapsulation that party performs, in order. Each is the 32-byte ML-KEM value `m`, followed for
  a hybrid by the private key of the fresh DH key pair.
* `init_nonces` and `resp_nonces` list the 16-byte `r` values that party sends, in order. Each
  is present only when that party sends a message with a `psk` token: the initiator for `psk0`,
  `psk1` and `psk3`, the responder for `psk2` and `psk4`.

There is no `resp_ephemeral`, because the responder never sends an `e` in these patterns.

The vectors cover all 13 patterns with each of `MLKEM768`, `MLKEM1024`, `MLKEM768+25519` and
`MLKEM1024+448` (52 vectors), and all 47 placements of a single PSK with one ML-KEM-only and one
hybrid choice each (94 vectors). Ciphers and hashes rotate through ChaChaPoly, AESGCM, SHA256,
SHA512, BLAKE2s and BLAKE2b.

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

## Open questions

Each of these is marked `TOTHINK` in the code where a decision had to be made.

1. **`noss` is not defined.** The code removes every `ss` token and accepts the modifier only
   for interactive patterns that have one, which among Noise's patterns means KK and IK. `Knoss`
   and `Xnoss` are rejected. (`src/params/patterns.rs`)
2. **Two PSKs in the first message.** `psk0+psk1` yields `psk, r, ..., psk, r`: two nonces in
   one message, where one would do. The rule is implemented as written. No vector covers this
   case, or any other with more than one PSK. (`src/params/patterns.rs`)
3. **The DH name `P521`** in the draft's second example name is not defined by Noise. The code
   accepts the DH functions snow knows: `25519` and `448`, which the vectors cover, and `P256`
   with that feature, which is untested.
   (`src/params/mod.rs`)
4. **All-zero DH output in a hybrid.** A peer can force the DH half of a hybrid secret to zero
   with a low-order public key. The ML-KEM half still randomizes the secret, but implementations
   must agree on whether to continue. The code aborts. (`src/resolvers/mlkem.rs`)
5. **Public key validation.** The draft does not say when a received ML-KEM public key is
   checked or what happens when the check fails. The code applies the FIPS 203 section 7.2
   modulus check when a key is received, and when one is configured, and aborts the handshake on
   failure. (`src/mlkem.rs`)
6. **Key reuse rule for PSKs.** Noise section 9.3 forbids sending encrypted data after a `psk`
   unless the sender has sent an ephemeral public key. Under this modifier the responder never
   sends one. The party that sends a `psk` token's message now always sends an `r` with it; the
   party that receives it sends no nonce of its own. The draft does not restate the rule in
   these terms. Nothing is enforced here beyond the `r` rule.

Two more things in the draft do not match what its own rules give, or are left unsaid:

* The example name `Noise_IKnoss+psk0+mlkem_MLKEM768+P521_AESGCM_SHA256` does not parse, because
  of `P521`.
* The draft does not say that `r` is sent in clear. It has to be: with `psk0` the only key at
  that point is the one `r` is there to randomize. The code sends every `r` in clear.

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
* The default resolver gains X448, through the `x448` crate, only when `mlkem` is enabled.
