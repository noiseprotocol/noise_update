//! Key pairs for the experimental "mlkem" modifier: ML-KEM-768, ML-KEM-1024, and hybrids of
//! either with a DH function. Also X448, which the default resolver otherwise lacks.

#[cfg(not(feature = "std"))]
use alloc::{boxed::Box, vec, vec::Vec};

use libcrux_ml_kem::{mlkem768, mlkem1024};
use subtle::ConstantTimeEq;
use x448::{X448_BASEPOINT_BYTES, x448_unchecked};

use super::CryptoResolver;
use crate::{
    Error,
    params::{DHChoice, KemChoice},
    types::{Dh, KemKey, Random},
};

/// Length of the ML-KEM key generation seed, `d || z` in FIPS 203.
const MLKEM_SEED_LEN: usize = 64;
/// Length of the ML-KEM encapsulation randomness, `m` in FIPS 203.
const MLKEM_ENCAPS_RANDOMNESS_LEN: usize = 32;
/// Length of an ML-KEM shared secret.
const MLKEM_SHARED_SECRET_LEN: usize = 32;
/// The ML-KEM modulus, `q` in FIPS 203.
const MLKEM_MODULUS: u16 = 3329;

/// Resolve the key pair object for an "mlkem" protocol, using `resolver` for the DH half of a
/// hybrid.
pub(super) fn resolve_kem_key(
    resolver: &dyn CryptoResolver,
    kem: KemChoice,
    dh: DHChoice,
) -> Option<Box<dyn KemKey>> {
    let kem_key: Box<dyn KemKey> = match kem {
        KemChoice::MlKem768 => Box::<MlKem768Key>::default(),
        KemChoice::MlKem1024 => Box::<MlKem1024Key>::default(),
        KemChoice::Kyber1024 => return None,
    };
    if dh == DHChoice::NoDh {
        return Some(kem_key);
    }
    Some(Box::new(HybridKemKey::new(kem_key, resolver.resolve_dh(&dh)?, resolver.resolve_dh(&dh)?)))
}

/// The modulus check of FIPS 203 section 7.2: every 12-bit coefficient of the encoded
/// polynomial vector must be less than `q`. The trailing 32 bytes of the key are a seed.
fn coefficients_are_reduced(pubkey: &[u8]) -> bool {
    let Some(coefficients_len) = pubkey.len().checked_sub(32) else {
        return false;
    };
    pubkey[..coefficients_len].chunks_exact(3).all(|bytes| {
        let &[b0, b1, b2] = bytes else {
            return false;
        };
        let first = u16::from(b0) | (u16::from(b1 & 0x0F) << 8);
        let second = u16::from(b1 >> 4) | (u16::from(b2) << 4);
        first < MLKEM_MODULUS && second < MLKEM_MODULUS
    })
}

macro_rules! mlkem_key {
    ($name:ident, $module:ident, $public:ident, $private:ident, $ciphertext:ident) => {
        /// An ML-KEM key pair. The private key is the 64-byte seed `d || z` of FIPS 203.
        pub(super) struct $name {
            seed: [u8; MLKEM_SEED_LEN],
            pubkey: Vec<u8>,
            // The expanded decapsulation key, empty until a private key is set.
            decapsulation_key: Vec<u8>,
        }

        impl Default for $name {
            fn default() -> Self {
                Self {
                    seed: [0_u8; MLKEM_SEED_LEN],
                    pubkey: vec![0_u8; core::mem::size_of::<$module::$public>()],
                    decapsulation_key: Vec::new(),
                }
            }
        }

        impl KemKey for $name {
            fn pub_len(&self) -> usize {
                self.pubkey.len()
            }

            fn priv_len(&self) -> usize {
                MLKEM_SEED_LEN
            }

            fn ciphertext_len(&self) -> usize {
                core::mem::size_of::<$module::$ciphertext>()
            }

            fn shared_secret_len(&self) -> usize {
                MLKEM_SHARED_SECRET_LEN
            }

            fn encaps_randomness_len(&self) -> usize {
                MLKEM_ENCAPS_RANDOMNESS_LEN
            }

            fn set(&mut self, privkey: &[u8]) -> Result<(), Error> {
                self.seed = privkey.try_into().map_err(|_| Error::Kem)?;
                let key_pair = $module::generate_key_pair(self.seed);
                self.pubkey.copy_from_slice(key_pair.pk());
                self.decapsulation_key = key_pair.sk().to_vec();
                Ok(())
            }

            fn pubkey(&self) -> &[u8] {
                &self.pubkey
            }

            fn privkey(&self) -> &[u8] {
                &self.seed
            }

            fn validate_pubkey(&self, pubkey: &[u8]) -> Result<(), Error> {
                let key = $module::$public::try_from(pubkey).map_err(|_| Error::Kem)?;
                if coefficients_are_reduced(pubkey) && $module::validate_public_key(&key) {
                    Ok(())
                } else {
                    Err(Error::Kem)
                }
            }

            fn encapsulate(
                &mut self,
                randomness: &[u8],
                pubkey: &[u8],
                shared_secret_out: &mut [u8],
                ciphertext_out: &mut [u8],
            ) -> Result<(), Error> {
                self.validate_pubkey(pubkey)?;
                let key = $module::$public::try_from(pubkey).map_err(|_| Error::Kem)?;
                let randomness: [u8; MLKEM_ENCAPS_RANDOMNESS_LEN] =
                    randomness.try_into().map_err(|_| Error::Kem)?;
                let (ciphertext, shared_secret) = $module::encapsulate(&key, randomness);
                if shared_secret_out.len() != shared_secret.len()
                    || ciphertext_out.len() != ciphertext.as_ref().len()
                {
                    return Err(Error::Kem);
                }
                shared_secret_out.copy_from_slice(&shared_secret);
                ciphertext_out.copy_from_slice(ciphertext.as_ref());
                Ok(())
            }

            fn decapsulate(
                &self,
                ciphertext: &[u8],
                shared_secret_out: &mut [u8],
            ) -> Result<(), Error> {
                let private_key = $module::$private::try_from(self.decapsulation_key.as_slice())
                    .map_err(|_| Error::Kem)?;
                let ciphertext =
                    $module::$ciphertext::try_from(ciphertext).map_err(|_| Error::Kem)?;
                // ML-KEM decapsulation never fails: a ciphertext that does not decrypt
                // consistently yields a pseudorandom secret, and the handshake then fails at the
                // next AEAD check.
                let shared_secret = $module::decapsulate(&private_key, &ciphertext);
                if shared_secret_out.len() != shared_secret.len() {
                    return Err(Error::Kem);
                }
                shared_secret_out.copy_from_slice(&shared_secret);
                Ok(())
            }
        }
    };
}

mlkem_key!(MlKem768Key, mlkem768, MlKem768PublicKey, MlKem768PrivateKey, MlKem768Ciphertext);
mlkem_key!(MlKem1024Key, mlkem1024, MlKem1024PublicKey, MlKem1024PrivateKey, MlKem1024Ciphertext);

/// A hybrid of a KEM and a DH function, treated as one KEM.
///
/// Every value is the KEM part followed by the DH part:
///
/// * public key: KEM public key, DH public key
/// * private key: KEM private seed, DH private key
/// * ciphertext: KEM ciphertext, public key of a DH key pair made for this ciphertext alone
/// * shared secret: KEM shared secret, DH output of that fresh key and the recipient's DH key
/// * encapsulation randomness: KEM randomness, private key of the fresh DH key pair
pub(super) struct HybridKemKey {
    kem: Box<dyn KemKey>,
    dh: Box<dyn Dh>,
    // Holds the fresh DH key pair during an encapsulation.
    fresh_dh: Box<dyn Dh>,
    pubkey: Vec<u8>,
    privkey: Vec<u8>,
}

impl HybridKemKey {
    fn new(kem: Box<dyn KemKey>, dh: Box<dyn Dh>, fresh_dh: Box<dyn Dh>) -> Self {
        let pubkey = vec![0_u8; kem.pub_len() + dh.pub_len()];
        let privkey = vec![0_u8; kem.priv_len() + dh.priv_len()];
        Self { kem, dh, fresh_dh, pubkey, privkey }
    }

    /// TOTHINK: the draft does not say what to do when the DH half of a hybrid secret is all
    /// zeros, which a peer can force with a low-order public key. Noise section 12.1 allows
    /// either behaviour for 25519 and 448. The handshake stays safe either way, because the
    /// ML-KEM half still randomizes the secret, but implementations have to agree or one will
    /// abort where the other continues. This rejects it for every DH function.
    fn check_dh_output(output: &[u8]) -> Result<(), Error> {
        let zeros = vec![0_u8; output.len()];
        if bool::from(output.ct_eq(&zeros)) { Err(Error::Dh) } else { Ok(()) }
    }

    /// Whether `privkey` is a private key of `dh` as it stands, which for P-384 and P-521 means
    /// a scalar between 1 and the group order less one.
    fn is_dh_privkey(dh: &dyn Dh, privkey: &[u8]) -> bool {
        let mut shaped = privkey.to_vec();
        dh.privkey_from_random(&mut shaped) && bool::from(shaped.ct_eq(privkey))
    }
}

impl KemKey for HybridKemKey {
    fn pub_len(&self) -> usize {
        self.kem.pub_len() + self.dh.pub_len()
    }

    fn priv_len(&self) -> usize {
        self.kem.priv_len() + self.dh.priv_len()
    }

    fn ciphertext_len(&self) -> usize {
        self.kem.ciphertext_len() + self.dh.pub_len()
    }

    fn shared_secret_len(&self) -> usize {
        self.kem.shared_secret_len() + self.dh.dh_len()
    }

    fn encaps_randomness_len(&self) -> usize {
        self.kem.encaps_randomness_len() + self.dh.priv_len()
    }

    fn set(&mut self, privkey: &[u8]) -> Result<(), Error> {
        if privkey.len() != self.priv_len() {
            return Err(Error::Kem);
        }
        let (kem_privkey, dh_privkey) = privkey.split_at(self.kem.priv_len());
        if !Self::is_dh_privkey(&*self.dh, dh_privkey) {
            return Err(Error::Kem);
        }
        self.kem.set(kem_privkey)?;
        self.dh.set(dh_privkey);

        self.privkey.copy_from_slice(privkey);
        let kem_pub_len = self.kem.pub_len();
        self.pubkey[..kem_pub_len].copy_from_slice(self.kem.pubkey());
        self.pubkey[kem_pub_len..].copy_from_slice(self.dh.pubkey());
        Ok(())
    }

    fn pubkey(&self) -> &[u8] {
        &self.pubkey
    }

    fn privkey(&self) -> &[u8] {
        &self.privkey
    }

    fn privkey_from_random(&self, bytes: &mut [u8]) -> bool {
        // Any 64 bytes are an ML-KEM seed. The DH function shapes the rest.
        bytes.get_mut(self.kem.priv_len()..).is_some_and(|dh| self.dh.privkey_from_random(dh))
    }

    fn encaps_randomness_from_random(&self, bytes: &mut [u8]) -> bool {
        // Any 32 bytes are an ML-KEM `m`. The rest becomes the fresh DH private key.
        bytes
            .get_mut(self.kem.encaps_randomness_len()..)
            .is_some_and(|dh| self.dh.privkey_from_random(dh))
    }

    fn validate_pubkey(&self, pubkey: &[u8]) -> Result<(), Error> {
        if pubkey.len() != self.pub_len() {
            return Err(Error::Kem);
        }
        // The DH half is not checked here. A P-384 or P-521 key that is not on the curve fails
        // at the DH itself, and for 25519 and 448 see `check_dh_output`.
        self.kem.validate_pubkey(&pubkey[..self.kem.pub_len()])
    }

    fn encapsulate(
        &mut self,
        randomness: &[u8],
        pubkey: &[u8],
        shared_secret_out: &mut [u8],
        ciphertext_out: &mut [u8],
    ) -> Result<(), Error> {
        if randomness.len() != self.encaps_randomness_len()
            || pubkey.len() != self.pub_len()
            || shared_secret_out.len() != self.shared_secret_len()
            || ciphertext_out.len() != self.ciphertext_len()
        {
            return Err(Error::Kem);
        }
        let (kem_randomness, dh_privkey) = randomness.split_at(self.kem.encaps_randomness_len());
        let (kem_pubkey, dh_pubkey) = pubkey.split_at(self.kem.pub_len());
        let (kem_secret, dh_secret) = shared_secret_out.split_at_mut(self.kem.shared_secret_len());
        let (kem_ciphertext, dh_ciphertext) =
            ciphertext_out.split_at_mut(self.kem.ciphertext_len());

        if !Self::is_dh_privkey(&*self.fresh_dh, dh_privkey) {
            return Err(Error::Kem);
        }
        self.kem.encapsulate(kem_randomness, kem_pubkey, kem_secret, kem_ciphertext)?;

        self.fresh_dh.set(dh_privkey);
        dh_ciphertext.copy_from_slice(self.fresh_dh.pubkey());
        self.fresh_dh.dh(dh_pubkey, dh_secret)?;
        Self::check_dh_output(dh_secret)
    }

    fn decapsulate(&self, ciphertext: &[u8], shared_secret_out: &mut [u8]) -> Result<(), Error> {
        if ciphertext.len() != self.ciphertext_len()
            || shared_secret_out.len() != self.shared_secret_len()
        {
            return Err(Error::Kem);
        }
        let (kem_ciphertext, dh_ciphertext) = ciphertext.split_at(self.kem.ciphertext_len());
        let (kem_secret, dh_secret) = shared_secret_out.split_at_mut(self.kem.shared_secret_len());

        self.kem.decapsulate(kem_ciphertext, kem_secret)?;
        self.dh.dh(dh_ciphertext, dh_secret)?;
        Self::check_dh_output(dh_secret)
    }
}

/// X448, as "448" in a Noise protocol name.
pub(super) struct Dh448 {
    privkey: [u8; 56],
    pubkey: [u8; 56],
}

impl Default for Dh448 {
    fn default() -> Self {
        Self { privkey: [0_u8; 56], pubkey: [0_u8; 56] }
    }
}

impl Dh448 {
    fn derive_pubkey(&mut self) {
        self.pubkey = x448_unchecked(self.privkey, X448_BASEPOINT_BYTES);
    }
}

impl Dh for Dh448 {
    fn name(&self) -> &'static str {
        "448"
    }

    fn pub_len(&self) -> usize {
        56
    }

    fn priv_len(&self) -> usize {
        56
    }

    fn set(&mut self, privkey: &[u8]) {
        self.privkey.copy_from_slice(&privkey[..56]);
        self.derive_pubkey();
    }

    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), Error> {
        rng.try_fill_bytes(&mut self.privkey)?;
        self.derive_pubkey();
        Ok(())
    }

    fn pubkey(&self) -> &[u8] {
        &self.pubkey
    }

    fn privkey(&self) -> &[u8] {
        &self.privkey
    }

    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), Error> {
        let point: [u8; 56] =
            pubkey.get(..56).ok_or(Error::Dh)?.try_into().map_err(|_| Error::Dh)?;
        // Like the 25519 implementation here, this does not reject low-order points.
        let output = x448_unchecked(self.privkey, point);
        out.get_mut(..56).ok_or(Error::Dh)?.copy_from_slice(&output);
        Ok(())
    }
}

/// The first byte of a SEC 1 compressed point whose y-coordinate is even.
const SEC1_EVEN_Y: u8 = 0x02;

/// ECDH on a NIST prime curve.
///
/// TOTHINK: the draft names `P521` in an example but defines no encoding. This follows
/// flynn/noise and noise-hybrid:
///
/// * A public key is the x-coordinate of its point alone, big-endian at the length of a field
///   element (the compact representation of RFC 6090). There is no prefix byte and no
///   y-coordinate.
/// * A private key is a big-endian scalar of the same length, between 1 and the group order
///   less one.
/// * The DH output is the x-coordinate of the shared point, at the same length.
///
/// Two points share an x-coordinate, one the negation of the other, and both give the same
/// output. The one with an even y stands for either. A public key fails the DH if it is not
/// below the field prime or no point on the curve has it as an x-coordinate. These curves have
/// prime order, so there are no low-order points.
macro_rules! nist_dh {
    ($name:ident, $curve:ident, $noise_name:literal, $len:literal, $top_byte_mask:literal) => {
        #[doc = concat!("NIST curve ", $noise_name, ", under that name in a protocol name.")]
        pub(super) struct $name {
            privkey: [u8; $len],
            pubkey: [u8; $len],
            // `None` until a valid private key is set.
            secret: Option<$curve::SecretKey>,
        }

        impl Default for $name {
            fn default() -> Self {
                Self { privkey: [0_u8; $len], pubkey: [0_u8; $len], secret: None }
            }
        }

        impl Dh for $name {
            fn name(&self) -> &'static str {
                $noise_name
            }

            fn pub_len(&self) -> usize {
                $len
            }

            fn priv_len(&self) -> usize {
                $len
            }

            /// A private key that is not a valid scalar leaves this without a key: the public
            /// key is all zeros and `dh` fails.
            fn set(&mut self, privkey: &[u8]) {
                self.privkey = [0_u8; $len];
                self.pubkey = [0_u8; $len];
                self.secret = privkey
                    .get(..$len)
                    .and_then(|bytes| <&[u8; $len]>::try_from(bytes).ok())
                    .and_then(|bytes| $curve::SecretKey::from_bytes(&(*bytes).into()).ok());
                if let Some(secret) = &self.secret {
                    self.privkey.copy_from_slice(&privkey[..$len]);
                    let point = $curve::elliptic_curve::sec1::ToSec1Point::to_sec1_point(
                        &secret.public_key(),
                        true,
                    );
                    self.pubkey.copy_from_slice(&point.as_bytes()[1..]);
                }
            }

            fn generate(&mut self, rng: &mut dyn Random) -> Result<(), Error> {
                let mut bytes = [0_u8; $len];
                loop {
                    rng.try_fill_bytes(&mut bytes)?;
                    if self.privkey_from_random(&mut bytes) {
                        break;
                    }
                }
                self.set(&bytes);
                Ok(())
            }

            fn pubkey(&self) -> &[u8] {
                &self.pubkey
            }

            fn privkey(&self) -> &[u8] {
                &self.privkey
            }

            /// Clears the bits of the first byte that the group order does not reach, then
            /// accepts the result if it is a scalar between 1 and the order less one.
            fn privkey_from_random(&self, bytes: &mut [u8]) -> bool {
                let Ok(bytes) = <&mut [u8; $len]>::try_from(bytes) else {
                    return false;
                };
                bytes[0] &= $top_byte_mask;
                $curve::SecretKey::from_bytes(&(*bytes).into()).is_ok()
            }

            fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), Error> {
                let secret = self.secret.as_ref().ok_or(Error::Dh)?;
                let mut point = [SEC1_EVEN_Y; 1 + $len];
                point[1..].copy_from_slice(pubkey.get(..$len).ok_or(Error::Dh)?);
                let public = $curve::PublicKey::from_sec1_bytes(&point).map_err(|_| Error::Dh)?;
                let shared = secret.diffie_hellman(&public);
                out.get_mut(..$len).ok_or(Error::Dh)?.copy_from_slice(shared.raw_secret_bytes());
                Ok(())
            }
        }
    };
}

nist_dh!(DhP384, p384, "P384", 48, 0xff);
nist_dh!(DhP521, p521, "P521", 66, 0x01);
