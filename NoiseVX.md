# NoiseVX

## Overview: Differences from Noise

NoiseVX is an experimental modification of the Noise Protocol Framework to support KEMs instead of DH.  NoiseVX also modifies hashing of keys and handshake transcript using a simpler, more efficient design based on a single **Stateful Hash Object**.

In more detail, NoiseVX has these differences:

  - Replaces DH patterns with KEM equivalents
    - The patterns are similar except for small tweaks: swapping "e, skem" order in 4 patterns to allow for encrypting ephemerals (as in PQ-Noise), and removing "ss"
    - Hybrid KEMs support combining DH with other KEMs (e.g. lattice KEMs + curve DH)

  - Simpler and more consistent handling of ephemeral public keys:
    - In Noise, ephemeral public keys are sometimes hashed via MixKey to provide nonces, e.g. with PSKs; otherwise the shared secrets derived from them are assumed to provide nonce randomization.  In NoiseVX, explicit nonces are added to remove this fragile dependency on DH properties.
    - In Noise, these values were not encrypted; in NoiseVX they are, if a key exists (e.g. the 4 patterns mentioned above).

  - Noise had separate key and hash chains.  NoiseVX has a single **Stateful Hash Object** that hashes all inputs, maintained as a running hash within each message and a ratcheted chaining value between messages.  This provides simpler security properties (all keys and transcript affect all future outputs) and is more efficient.

## Symmetric Cryptography

The NoiseVX SymmetricState is build on a StatefulHashObject (SHO) API which abstracts the properties of a stateful hashing layer with initialization and ratcheting.  In turn, SHO is build on an underlying XofHashObject which abstracts the idea of a stateful XOF object.  An XOF like SHAKE128 with a new/update/finalize API directly fits this API; a Merkle-Damgard hash like SHA256 needs some adaptation to fit.

```
XofHashObject(XOF):
  - Constants: BLOCK_LENGTH, DIGEST_LENGTH
    - E.g. SHAKE128 has BLOCK_LENGTH 168 and DIGEST_LENGTH 32
  - API: 
    - new(data) -> new XofHashObject(data)
    - update(data)
    - finalize_digest() -> bytes[DIGEST_LENGTH]
    - finalize(length) -> bytes[length]
    - clone() -> XofHashObject

XofHashObject(MerkleDamgard):
  - Constants: BLOCK_LENGTH, DIGEST_LENGTH
    - E.g. SHA256 has BLOCK_LENGTH 64 and DIGEST_LENGTH 32
  - State
    - md : MerkleDamgard object with new(data), update(data), finalize() -> bytes[DIGEST_LENGTH]
  - API: 
    - new(data) -> new XofHashObject(data)
      - self.md = new MD(data)
    - update(data)
      - self.md.update(data)
    - finalize_digest() -> bytes[DIGEST_LENGTH]:
      - return self.md.finalize() # DIGEST_LENGTH
    - finalize(length) -> bytes[length]:
      - cv = self.md.finalize()  # DIGEST_LENGTH
      - output = bytes()
      - while output.length() < length:
        - output += MD.new(cv ||"X").finalize()
        - cv = MD.new(cv || "N").finalize()
      return output[..length]
    - clone() -> XofHashObject

StatefulHashObject
  - State:
    - xho: XofHashObject 
  - API: 
    - new(protocol_name):
      - iv = XHO.new(ZEROS[XHO.BLOCK_LENGTH-1] || 0x01 || protocol_name).finalize_digest()
      - self.xho = XHO.new(iv || ZEROS[XHO.BLOCK_LENGTH - XHO.DIGEST_LENGTH])
    - input(data):
      - self.xho.update(data)
    - output(length):
      - return self.xho.clone().finalize(length)
    - ratchet()
      - cv = self.xho.finalize(XHO.DIGEST_LENGTH)
      - self.xho = XHO.new(cv)
    - output_and_ratchet(length)
      - output, cv = self.xho.finalize(length + XHO.DIGEST_LENGTH)
      - self.xho = XHO.new(cv)
      - return output

SymmetricState(Cipher, StatefulHashObject: types)
  - State
    - sho: StatefulHashObject
    - has_key: boolean, set to false
  - API: 
    - new(protocol_name) -> new SymmetricState:
      - self.sho = StatefulHashObject.new(protocol_name)
    - set_key()
      - self.has_key = true 
    - hash(data):
      - self.sho.input(data)
    - process(data):
      - if self.has_key:
        - key = self.sho.output(32)
        - data = Cipher.encrypt(key, data, 0)
      - self.hash(data)
    - ratchet():
      - self.sho.ratchet()
    - finish():
      - key1, key2, handshake_hash = self.sho.output_and_ratchet(64 + XHO.DIGEST_LENGTH)
      - return key1, key2, handshake_hash
```

## Patterns

The NoiseVX patterns are shown below (left column), next to the Noise patterns they derive from (right column).  The main differences are omitting the "ss" token and "noss" modifier and the reordering of e,skem in NK, KK, X1K, and IK. 

```
  N:                              N:
    <- s                            <- s
    ...                             ...
    -> skem                         -> e, es

  NN:                             NN:
    -> e                            -> e
    <- ekem                         <- e, ee

  NK:                             NK:
    <- s                            <- s
    ...                             ...
    -> skem, e                      -> e, es
    <- ekem                         <- e, ee

  NX1:                            NX1:
    -> e                            -> e
    <- ekem, s                      <- e, ee, s
    -> skem                         -> es

  X1N:                            X1N:
    -> e                            -> e
    <- ekem                         <- e, ee
    -> s                            -> s
    <- skem                         <- se

  X1K:                            X1K:
    <- s                            <- s
    ...                             ...
    -> skem, e                      -> e, es
    <- ekem                         <- e, ee
    -> s                            -> s
    <- skem                         <- se

  X1X1:                           X1X1:
    -> e                            -> e
    <- ekem, s                      <- e, ee, s
    -> skem, s                      -> es, s
    <- skem                         <- se

  KN:                             KN:
    -> s                            -> s
    ...                             ...
    -> e                            -> e
    <- ekem, skem                   <- e, ee, se

  KK:                             KKnoss:
    -> s                            -> s
    <- s                            <- s
    ...                             ...
    -> skem, e                      -> e, es
    <- ekem, skem                   <- e, ee, se

  KX1:                            KX1:
    -> s                            -> s
    ...                             ...
    -> e                            -> e
    <- ekem, skem, s                <- e, ee, se, s
    -> skem                         -> es

  IN:                             IN:
    -> e, s                         -> e, s
    <- ekem, skem                   <- e, ee, se

  IK:                             IKnoss:
    <- s                            <- s
    ...                             ...
    -> skem, e, s                   -> e, es, s
    <- ekem, skem                   <- e, ee, se

  IX1:                            IX1:
    -> e, s                         -> e, s
    <- ekem, skem, s                <- e, ee, se, s
    -> skem                         -> es
```

## Handshake State Machine:

```
HandshakeState:
  - State:
    - sym: SymmetricState
    - initiator: bool
    - message_patterns: a sequence of message patterns
  - Initialize(protocol_name, initiator, prologue, s, e, rs, re)
    - self.sym = SymmetricState.new(protocol_name)
    - self.sym.hash(prologue)
    - self.sym.ratchet()
    - self.sym.hash(public_key) ... # for each premessage public key
  - WriteMessage(payload):
    -If first message sent from this party:
      - self.sym.hash(RANDOM(16))
    - For each token:
      - e: self.sym.process(ephemeral public key)
      - s: self.sym.process(static public key)
      - ekem:
        - self.sym.process(ciphertext)
        - self.sym.hash(shared secret)
        - self.sym.set_key()
      - skem:
        - self.sym.process(ciphertext)
        - self.sym.hash(shared secret)
        - self.sym.set_key()
    - self.sym.process(payload)
    - if last_message:
      - return initiator_enc_key, responder_enc_key, handshake_hash = self.sym.finish()
    - else:
      - self.sym.ratchet()
```

## Crypto Algorithms

KEMs
  - "MLKEM1024"

Hybrid KEMs
  - Concatenate public keys, ciphertexts/ephemerals, and shared secrets in the listed order before passing them to the SymmetricState:
    - "MLKEM1024+X448"
    - "MLKEM1024+P521"
  - Note that NoiseVX always generates a fresh DH ephemeral as part of the KEM ciphertext, rather than reusing ephemerals as in Noise

Ciphers
  - "AES256GCM"
  - "ChaChaPoly"

Hashes
  - "SHA256" (MerkleDamgard, DIGEST_LENGTH=32, BLOCK_LENGTH=64)
  - "SHA512" (MerkleDamgard, DIGEST_LENGTH=64, BLOCK_LENGTH=128)
  - "SHAKE128" (XOF, DIGEST_LENGTH=32, BLOCK_LENGTH=168)
  - "SHAKE256" (XOF, DIGEST_LENGTH=64, BLOCK_LENGTH=136)

Naming
  - The naming convention concatenates pattern and algorithm names in the same way as noise, e.g. "NoiseVX_X1X1_MLKEM1024+X448_AES256GCM_SHAKE128"
