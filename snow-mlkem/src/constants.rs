pub const PSKLEN: usize = 32;
pub const CIPHERKEYLEN: usize = 32;
pub const TAGLEN: usize = 16;

pub const MAXHASHLEN: usize = 64;
pub const MAXBLOCKLEN: usize = 128;
pub const MAXMSGLEN: usize = 65535;

// P-256 uncompressed SEC-1 encodings are 65 bytes long, larger
// than the `MAXDHLEN` in the official Noise spec.
#[cfg(all(feature = "p256", not(feature = "mlkem")))]
pub const MAXDHLEN: usize = 65;
// Curve448 keys are the largest in the official Noise spec.
#[cfg(not(any(feature = "p256", feature = "mlkem")))]
pub const MAXDHLEN: usize = 56;
// With the "mlkem" modifier the `e` and `s` tokens carry KEM public keys, which are stored in the
// same remote-key buffers as DH public keys. The largest is ML-KEM-1024 followed by P-521.
#[cfg(feature = "mlkem")]
pub const MAXDHLEN: usize = MAXKEMKEYPUBLEN;

/// Largest public key for the "mlkem" modifier: ML-KEM-1024 followed by P-521.
#[cfg(feature = "mlkem")]
pub const MAXKEMKEYPUBLEN: usize = 1568 + 66;
/// Largest ciphertext for the "mlkem" modifier: ML-KEM-1024 followed by a P-521 public key.
#[cfg(feature = "mlkem")]
pub const MAXKEMKEYCTLEN: usize = 1568 + 66;
/// Largest shared secret for the "mlkem" modifier: ML-KEM followed by a P-521 output.
#[cfg(feature = "mlkem")]
pub const MAXKEMKEYSSLEN: usize = 32 + 66;
/// Largest private seed for the "mlkem" modifier: ML-KEM `d || z` followed by a P-521 private key.
#[cfg(feature = "mlkem")]
pub const MAXKEMKEYPRIVLEN: usize = 64 + 66;
/// Most randomness one encapsulation consumes: ML-KEM `m` followed by a P-521 private key.
#[cfg(feature = "mlkem")]
pub const MAXKEMKEYRANDLEN: usize = 32 + 66;
/// Length of the random nonce sent by the `r` token.
#[cfg(feature = "mlkem")]
pub const NONCELEN: usize = 16;

#[cfg(feature = "hfs")]
pub const MAXKEMPUBLEN: usize = 4096;
#[cfg(feature = "hfs")]
pub const MAXKEMCTLEN: usize = 4096;
#[cfg(feature = "hfs")]
pub const MAXKEMSSLEN: usize = 32;
