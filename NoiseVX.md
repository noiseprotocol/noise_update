# NoiseVX 2026

## Low-Level Patterns and Algorithm Descriptors

A low-level pattern uses numbers to label types of algorithms and keys using that algorithms.  It then specifies operations using those keys:

| Form       | Meaning                                                      |
|------------|--------------------------------------------------------------|
| `X.Y`      | Send long-term public key `Y` of algorithm `X`          |
| `X.Y$`     | Send random public key `Y` of algorithm `X`             |
| `X.Y(Z)`   | Send KEM ciphertext `Y`, encapsulated to key `Z`        |
| `{token}`  | Send `token` in clear although a key has been derived   |
| `X(Y1,Y2)` | Mix in DH of keys `Y1` and `Y2` of algorithm `X` (earlier first)         |
| `X(Y)`     | Mix in the secret of ciphertext `Y` of algorithm `X`    |
| `X(Y)`     | Signature by key `Y` over transcript hash using algorithm `X`  |
| `psk`      | Mix in the pre-shared key                                    |
| `>`, `<`   | Start of a message, giving its direction                     |
| `...`      | End of the pre-messages                                      |


```
Example Noise patterns:

XX:
  -> e
  <- e, ee, s, es
  -> s, se

X1X1:
  -> e
  <- e, ee, s
  -> es, s
  <- se


Example low-level patterns, with 1:X25519:

XX:
  > 1.1$
  < 1.2$, 1(1,2), 1.3, 1(1,3)
  > 1.4, 1(2,4)

X1X1:
  > 1.1$
  < 1.2$, 1(1,2), 1.3
  > 1(1,3), 1.4
  < 1(2,4)

Low-level pattern for XX with signatures, with 1:X25519, 2:Ed25519:

  > 1.1$
  < 1.2$, 1(1,2), 2.1, 2(1)
  > 2.2, 2(2)

Low-level pattern for X1X1 with KEM-only, e.g. 1:MLKEM1024:

  > 1.1$
  < 1.2(1), 1(2), 1.3
  > 1.4(3), 1(4), 1.5
  < 1.6(5), 1(6)
```

To form this into a pattern name, encode it by removing line breaks and spaces, then concatenate it with the "NoiseVX2026:" prefix and a list of algorithm names, which correspond to the numbered algorithms, with encryption and hash algorithms at the end:

    NoiseVX2026:1.1$<1.2$,1(1,2),1.3,1(1,3)>1.4,1(2,4):X25519,ChaChaPoly,SHAKE256


## Hashing
```
iv = HASH(ZEROS[BLOCKLEN-1] ‖ 0x01 ‖ pattern_name)
prefix = iv ‖ ZEROS[BLOCKLEN]
repeat:
  output_key = XOF(prefix || inputs)
  transcript_hash = XOF(prefix || inputs)
  payload_key, prefix = XOF(prefix || inputs)  # end of message
payload_key, alice_key, bob_key = XOF(prefix || inputs)  # end of handshake
 ```

The inputs are just successively appended to the hash input.  Outputs i.e. keys or transcript hashes for signatures are produced by just cloning the current state and then finalizing the XOF.  At the end of each message 2 keys are taken as XOF output: a payload key, and a next prefix.  At the end of the handshake 2 keys are taken, one for each direction.

For non-XOF like SHA2, we convert it to an XOF as follows:
  k = HASH(prefix || inputs)
  loop:
    output = HASH(k || "X")
    nk = HASH(k || "N")



Hey Matteo, thanks for updating the spec, a couple potential tweaks:
  - A pad could append 0x01 then zeros only if an I? or an output comes before it in its segment. Otherwise it appends zeros only, and nothing on an aligned state.  This would meaningfully affect PrfKM {I(key) P I? O(output)}.
  - Make the implicit label use 0x01.  Someone using the implicit labelling wants things to look simple and clean probably, thinking about Jason/Wireguard for example.  NoiseVX would hash its own pattern, so it wouldn't use an explicit SHO pattern.  (I'd adding that to document.)
  (- Short-output optimization for SHA2: Allow if the segment has no VLI, and it's the last output in the segment, which would be the ratchet except for the final segment?  Maybe not worth it.)

I'm working through a "NoiseVX" I think this will fit well, since each message has a variable-length payload we can ratchet after each one.  I'll put that in our Google doc.
