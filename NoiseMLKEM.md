# MLKEM for Noise

We describe an "mlkem" modifier which can be added to Noise patterns to add MLKEM security.

The "mlkem" modifier does the following:
  - Disallows any patterns with "ss"
  - Disallows any patterns where an initiator message has "se" or a responder message has "es"
  - Removes any "e" token not followed by "ee" in a later message
  - Replaces "es" and "se" with "skem"
  - Replaces "ee" with "ekem"
  - Adds an "r" after any "psk" (for a 16-byte random nonce)

The "mlkem" modifier can be applied to patterns with PSKs, e.g. "NKpsk2+mlkem".  Not counting PSK patterns, these rules yield the 13 patterns below.

MLKEM patterns require the "MLKEM768" or "MLKEM1024" public key algorithm to be specified, or they can be combined with a DH algorithm by adding it afterwards, e.g. "MLKEM768+448".  This combination yields hybrid public keys, ciphertexts, and shared secrets which are - in each case - just a concatenation of the fixed-length MLKEM component followed by the fixed-length DH component (for a DH "ciphertext" generate a fresh key pair and use the public key).

The tokens are processed as follows, very similar to the Noise spec except for different handling of PSK randomization (ephemeral public keys vs random nonces):
  - "e": MixHash(public key)
  - "s": EncryptAndHash(public key)
  - "ekem": MixHash(ciphertext), MixKey(shared secret)
  - "skem": EncryptAndHash(ciphertext), MixKey(shared secret)
  - "r":  MixHash(r), MixKey(r)  # 16-byte random nonce
  - "psk": MixKeyAndHash(psk)

```
  Nmlkem:                         N:
    <- s                            <- s
    ...                             ...
    -> skem                         -> e, es

  NNmlkem:                        NN:
    -> e                            -> e
    <- ekem                         <- e, ee

  NKmlkem:                        NK:
    <- s                            <- s
    ...                             ...
    -> e, skem                      -> e, es
    <- ekem                         <- e, ee

  NX1mlkem:                       NX1:
    -> e                            -> e
    <- ekem, s                      <- e, ee, s
    -> skem                         -> es

  X1Nmlkem:                       X1N:
    -> e                            -> e
    <- ekem                         <- e, ee
    -> s                            -> s
    <- skem                         <- se

  X1Kmlkem:                       X1K:
    <- s                            <- s
    ...                             ...
    -> e, skem                      -> e, es
    <- ekem                         <- e, ee
    -> s                            -> s
    <- skem                         <- se

  X1X1mlkem:                      X1X1:
    -> e                            -> e
    <- ekem, s                      <- e, ee, s
    -> skem, s                      -> es, s
    <- skem                         <- se

  KNmlkem:                        KN:
    -> s                            -> s
    ...                             ...
    -> e                            -> e
    <- ekem, skem                   <- e, ee, se

  KKnoss+mlkem:                   KKnoss:
    -> s                            -> s
    <- s                            <- s
    ...                             ...
    -> e, skem                      -> e, es
    <- ekem, skem                   <- e, ee, se

  KX1mlkem:                       KX1:
    -> s                            -> s
    ...                             ...
    -> e                            -> e
    <- ekem, skem, s                <- e, ee, se, s
    -> skem                         -> es

  INmlkem:                        IN:
    -> e, s                         -> e, s
    <- ekem, skem                   <- e, ee, se

  IKnoss+mlkem:                   IKnoss:
    <- s                            <- s
    ...                             ...
    -> e, skem, s                   -> e, es, s
    <- ekem, skem                   <- e, ee, se

  IX1mlkem:                       IX1:
    -> e, s                         -> e, s
    <- ekem, skem, s                <- e, ee, se, s
    -> skem                         -> es
```

## Named KEM and DH functions

The "mlkem" patterns shall only be used with "MLKEM768" and "MLKEM1024" as the first algorithm listed.  MLKEM768 and MLKEM1024 are defined in FIPS 203.  Invalid public keys must abort the handshake.

NIST "P384" and "P521" are DH functions as per RFC 6090 (x-coordinate only, big-endian, giving public keys and DH outputs of 48 and 66 bytes, respectively).  Invalid public keys (greater than or equal to the field prime, or not on the curve) must abort the handshake.

## Example patterns

Noise_NX1mlkem_MLKEM1024+P521_ChaChaPoly_SHA512

Noise_IKnoss+psk0+mlkem_MLKEM768+448_AESGCM_SHA256

Noise_X1X1mlkem_MLKEM1024_AESGCM_SHA256

## Acknowledgements

(Post-quantum WireGuard, PQNoise, others TBD)
