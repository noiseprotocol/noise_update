//! Handshake processing for the experimental "mlkem" pattern modifier.
//!
//! This follows `NoiseMLKEM.md`. Tokens are processed as:
//!
//! * `e`: public key in clear, `MixHash(public key)`
//! * `s`: `EncryptAndHash(public key)`
//! * `ekem`: ciphertext in clear, `MixHash(ciphertext)`, `MixKey(shared secret)`
//! * `skem`: `EncryptAndHash(ciphertext)`, `MixKey(shared secret)`
//! * `r`: 16 random bytes in clear, `MixHash(r)`, `MixKey(r)`
//! * `psk`: `MixKeyAndHash(psk)`
//!
//! Open questions about the draft are marked `TOTHINK`, here and in `params/patterns.rs`,
//! `params/mod.rs` and `resolvers/mlkem.rs`.

#[cfg(not(feature = "std"))]
use alloc::boxed::Box;
use core::convert::TryFrom;

use crate::{
    cipherstate::{CipherState, CipherStates},
    constants::{
        MAXDHLEN, MAXKEMKEYCTLEN, MAXKEMKEYPRIVLEN, MAXKEMKEYRANDLEN, MAXKEMKEYSSLEN, MAXMSGLEN,
        NONCELEN, PSKLEN, TAGLEN,
    },
    error::{Error, InitStage, StateProblem},
    handshakestate::HandshakeState,
    params::{HandshakeTokens, NoiseParams, Token},
    symmetricstate::SymmetricState,
    types::{Dh, Hash, KemKey, Random},
    utils::Toggle,
};

/// The local KEM key pairs of a handshake that uses the "mlkem" modifier. Remote public keys
/// live in the `rs` and `re` fields of [`HandshakeState`], as DH public keys do.
pub(crate) struct MlkemKeys {
    /// The local static key pair, if this party has one.
    pub(crate) s: Option<Box<dyn KemKey>>,
    /// The local ephemeral key pair. This object also performs every encapsulation.
    pub(crate) e: Box<dyn KemKey>,
    /// Whether the local ephemeral public key has been sent, so that `e` can decapsulate.
    pub(crate) e_sent: bool,
}

impl MlkemKeys {
    pub(crate) fn new(s: Option<Box<dyn KemKey>>, e: Box<dyn KemKey>) -> Result<Self, Error> {
        // The handshake code uses fixed-size buffers, so bound what a custom resolver returns.
        if e.pub_len() > MAXDHLEN
            || e.ciphertext_len() > MAXKEMKEYCTLEN
            || e.shared_secret_len() > MAXKEMKEYSSLEN
            || e.priv_len() > MAXKEMKEYPRIVLEN
            || e.encaps_randomness_len() > MAXKEMKEYRANDLEN
            || s.as_ref().is_some_and(|key| key.pub_len() != e.pub_len())
        {
            return Err(InitStage::ValidateKeyLengths.into());
        }
        Ok(Self { s, e, e_sent: false })
    }
}

/// Stands in for the DH objects of [`HandshakeState`], which an "mlkem" handshake never uses.
struct NoDh;

impl Dh for NoDh {
    fn name(&self) -> &'static str {
        ""
    }

    fn pub_len(&self) -> usize {
        0
    }

    fn priv_len(&self) -> usize {
        0
    }

    fn set(&mut self, _privkey: &[u8]) {}

    fn generate(&mut self, _rng: &mut dyn Random) -> Result<(), Error> {
        Err(Error::Dh)
    }

    fn pubkey(&self) -> &[u8] {
        &[]
    }

    fn privkey(&self) -> &[u8] {
        &[]
    }

    fn dh(&self, _pubkey: &[u8], _out: &mut [u8]) -> Result<(), Error> {
        Err(Error::Dh)
    }
}

impl HandshakeState {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_mlkem(
        rng: Box<dyn Random>,
        cipherstate: CipherState,
        hasher: Box<dyn Hash>,
        keys: MlkemKeys,
        fixed_ephemeral: bool,
        remote_static: Option<&[u8]>,
        initiator: bool,
        params: NoiseParams,
        psks: &[Option<[u8; PSKLEN]>; 10],
        prologue: &[u8],
        cipherstates: CipherStates,
    ) -> Result<HandshakeState, Error> {
        let tokens = HandshakeTokens::try_from(&params.handshake)?;
        let pub_len = keys.e.pub_len();

        let mut rs = Toggle::off([0_u8; MAXDHLEN]);
        if let Some(key) = remote_static {
            keys.e.validate_pubkey(key)?;
            rs[..pub_len].copy_from_slice(key);
            rs.enable();
        }

        let mut symmetricstate = SymmetricState::new(cipherstate, hasher);
        symmetricstate.initialize(&params.name);
        symmetricstate.mix_hash(prologue);

        // Pre-messages, the initiator's first as in Noise. Each `s` is one `MixHash` of the whole
        // public key, which for a hybrid is the KEM part followed by the DH part.
        for (premsg, key_is_initiators) in
            [(tokens.premsg_pattern_i, true), (tokens.premsg_pattern_r, false)]
        {
            for token in premsg {
                if *token != Token::S {
                    return Err(StateProblem::MissingKeyMaterial.into());
                }
                if key_is_initiators == initiator {
                    let s = keys.s.as_ref().ok_or(StateProblem::MissingKeyMaterial)?;
                    symmetricstate.mix_hash(s.pubkey());
                } else {
                    let key = rs.get().ok_or(StateProblem::MissingKeyMaterial)?;
                    symmetricstate.mix_hash(&key[..pub_len]);
                }
            }
        }

        Ok(HandshakeState {
            rng,
            symmetricstate,
            cipherstates,
            s: Toggle::off(Box::new(NoDh)),
            e: Toggle::off(Box::new(NoDh)),
            fixed_ephemeral,
            rs,
            re: Toggle::off([0_u8; MAXDHLEN]),
            initiator,
            params,
            psks: *psks,
            kem: None,
            kem_re: None,
            mlkem: Some(keys),
            my_turn: initiator,
            message_patterns: tokens.msg_patterns,
            pattern_position: 0,
        })
    }

    /// `_write_message` for a handshake that uses the "mlkem" modifier. The caller has already
    /// checked that it is this party's turn and that the handshake is not finished.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn _write_message_mlkem(
        &mut self,
        payload: &[u8],
        message: &mut [u8],
    ) -> Result<usize, Error> {
        let mlkem = self.mlkem.as_mut().ok_or(StateProblem::MissingKeyMaterial)?;
        let pub_len = mlkem.e.pub_len();
        let ciphertext_len = mlkem.e.ciphertext_len();
        let secret_len = mlkem.e.shared_secret_len();
        let randomness_len = mlkem.e.encaps_randomness_len();

        let mut byte_index = 0;
        for token in &self.message_patterns[self.pattern_position] {
            match *token {
                Token::E => {
                    if byte_index + pub_len > message.len() {
                        return Err(Error::Input);
                    }
                    if !self.fixed_ephemeral {
                        // One draw of `priv_len` bytes: the seed the key pair is derived from.
                        let mut seed_buf = [0_u8; MAXKEMKEYPRIVLEN];
                        let seed = &mut seed_buf[..mlkem.e.priv_len()];
                        loop {
                            self.rng.try_fill_bytes(seed)?;
                            if mlkem.e.privkey_from_random(seed) {
                                break;
                            }
                        }
                        mlkem.e.set(seed)?;
                    }
                    let pubkey = mlkem.e.pubkey();
                    message[byte_index..byte_index + pub_len].copy_from_slice(pubkey);
                    byte_index += pub_len;
                    self.symmetricstate.mix_hash(pubkey);
                    // Unlike Noise section 9.2 there is no `MixKey(e)` in a PSK handshake: the
                    // `r` token randomizes a PSK-derived key instead.
                    mlkem.e_sent = true;
                },
                Token::S => {
                    let s = mlkem.s.as_ref().ok_or(StateProblem::MissingKeyMaterial)?;
                    let tag_len = if self.symmetricstate.has_key() { TAGLEN } else { 0 };
                    if byte_index + pub_len + tag_len > message.len() {
                        return Err(Error::Input);
                    }
                    byte_index += self
                        .symmetricstate
                        .encrypt_and_mix_hash(s.pubkey(), &mut message[byte_index..])?;
                },
                Token::Psk(n) => match self.psks[usize::from(n)] {
                    Some(psk) => self.symmetricstate.mix_key_and_hash(&psk),
                    None => return Err(StateProblem::MissingPsk.into()),
                },
                Token::R => {
                    if byte_index + NONCELEN > message.len() {
                        return Err(Error::Input);
                    }
                    // The nonce is never encrypted: at psk0 the only key that exists is the
                    // PSK-derived one that the nonce is there to randomize.
                    let mut nonce = [0_u8; NONCELEN];
                    self.rng.try_fill_bytes(&mut nonce)?;
                    message[byte_index..byte_index + NONCELEN].copy_from_slice(&nonce);
                    byte_index += NONCELEN;
                    self.symmetricstate.mix_hash(&nonce);
                    self.symmetricstate.mix_key(&nonce);
                },
                Token::Ekem | Token::Skem => {
                    let to_static = *token == Token::Skem;
                    let remote_toggle = if to_static { &self.rs } else { &self.re };
                    let remote = remote_toggle.get().ok_or(StateProblem::MissingKeyMaterial)?;

                    // One draw of `encaps_randomness_len` bytes per encapsulation.
                    let mut randomness_buf = [0_u8; MAXKEMKEYRANDLEN];
                    let randomness = &mut randomness_buf[..randomness_len];
                    loop {
                        self.rng.try_fill_bytes(randomness)?;
                        if mlkem.e.encaps_randomness_from_random(randomness) {
                            break;
                        }
                    }

                    let mut secret_buf = [0_u8; MAXKEMKEYSSLEN];
                    let secret = &mut secret_buf[..secret_len];
                    let mut ciphertext_buf = [0_u8; MAXKEMKEYCTLEN];
                    let ciphertext = &mut ciphertext_buf[..ciphertext_len];
                    mlkem.e.encapsulate(randomness, &remote[..pub_len], secret, ciphertext)?;

                    if to_static {
                        // `skem`: encrypted once a key exists.
                        let tag_len = if self.symmetricstate.has_key() { TAGLEN } else { 0 };
                        if byte_index + ciphertext_len + tag_len > message.len() {
                            return Err(Error::Input);
                        }
                        byte_index += self
                            .symmetricstate
                            .encrypt_and_mix_hash(ciphertext, &mut message[byte_index..])?;
                    } else {
                        // `ekem`: always in clear, so that the sender's first encryption is
                        // under a key that already includes this fresh secret.
                        if byte_index + ciphertext_len > message.len() {
                            return Err(Error::Input);
                        }
                        message[byte_index..byte_index + ciphertext_len]
                            .copy_from_slice(ciphertext);
                        byte_index += ciphertext_len;
                        self.symmetricstate.mix_hash(ciphertext);
                    }
                    self.symmetricstate.mix_key(secret);
                },
                Token::Dh(_) | Token::E1 | Token::Ekem1 => {
                    return Err(StateProblem::MissingKeyMaterial.into());
                },
            }
        }

        let tag_len = if self.symmetricstate.has_key() { TAGLEN } else { 0 };
        let target_len = byte_index + payload.len() + tag_len;
        if target_len > message.len() || target_len > MAXMSGLEN {
            return Err(Error::Input);
        }
        byte_index +=
            self.symmetricstate.encrypt_and_mix_hash(payload, &mut message[byte_index..])?;
        if self.pattern_position == (self.message_patterns.len() - 1) {
            self.symmetricstate.split(&mut self.cipherstates.0, &mut self.cipherstates.1);
        }
        Ok(byte_index)
    }

    /// `_read_message` for a handshake that uses the "mlkem" modifier. The caller has already
    /// checked the message length, the turn, and that the handshake is not finished.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn _read_message_mlkem(
        &mut self,
        message: &[u8],
        payload: &mut [u8],
    ) -> Result<usize, Error> {
        let mlkem = self.mlkem.as_mut().ok_or(StateProblem::MissingKeyMaterial)?;
        let pub_len = mlkem.e.pub_len();
        let ciphertext_len = mlkem.e.ciphertext_len();
        let secret_len = mlkem.e.shared_secret_len();
        let last = self.pattern_position == (self.message_patterns.len() - 1);

        let mut ptr = message;
        for token in &self.message_patterns[self.pattern_position] {
            match *token {
                Token::E => {
                    if ptr.len() < pub_len {
                        return Err(Error::Input);
                    }
                    self.re[..pub_len].copy_from_slice(&ptr[..pub_len]);
                    ptr = &ptr[pub_len..];
                    self.symmetricstate.mix_hash(&self.re[..pub_len]);
                    // TOTHINK: the draft does not say when a received public key is checked or
                    // what happens if the check fails. FIPS 203 section 7.2 requires the modulus
                    // check before encapsulating. Here a key is checked when it is received and
                    // a failure aborts the handshake.
                    mlkem.e.validate_pubkey(&self.re[..pub_len])?;
                    self.re.enable();
                },
                Token::S => {
                    let read_len =
                        pub_len + if self.symmetricstate.has_key() { TAGLEN } else { 0 };
                    if ptr.len() < read_len {
                        return Err(Error::Input);
                    }
                    self.symmetricstate
                        .decrypt_and_mix_hash(&ptr[..read_len], &mut self.rs[..pub_len])?;
                    ptr = &ptr[read_len..];
                    mlkem.e.validate_pubkey(&self.rs[..pub_len])?;
                    self.rs.enable();
                },
                Token::Psk(n) => match self.psks[usize::from(n)] {
                    Some(psk) => self.symmetricstate.mix_key_and_hash(&psk),
                    None => return Err(StateProblem::MissingPsk.into()),
                },
                Token::R => {
                    if ptr.len() < NONCELEN {
                        return Err(Error::Input);
                    }
                    let nonce = &ptr[..NONCELEN];
                    ptr = &ptr[NONCELEN..];
                    self.symmetricstate.mix_hash(nonce);
                    self.symmetricstate.mix_key(nonce);
                },
                Token::Ekem => {
                    if !mlkem.e_sent {
                        return Err(StateProblem::MissingKeyMaterial.into());
                    }
                    if ptr.len() < ciphertext_len {
                        return Err(Error::Input);
                    }
                    let ciphertext = &ptr[..ciphertext_len];
                    ptr = &ptr[ciphertext_len..];
                    self.symmetricstate.mix_hash(ciphertext);

                    let mut secret_buf = [0_u8; MAXKEMKEYSSLEN];
                    let secret = &mut secret_buf[..secret_len];
                    mlkem.e.decapsulate(ciphertext, secret)?;
                    self.symmetricstate.mix_key(secret);
                },
                Token::Skem => {
                    let s = mlkem.s.as_ref().ok_or(StateProblem::MissingKeyMaterial)?;
                    let read_len =
                        ciphertext_len + if self.symmetricstate.has_key() { TAGLEN } else { 0 };
                    if ptr.len() < read_len {
                        return Err(Error::Input);
                    }
                    let mut ciphertext_buf = [0_u8; MAXKEMKEYCTLEN];
                    let ciphertext = &mut ciphertext_buf[..ciphertext_len];
                    self.symmetricstate.decrypt_and_mix_hash(&ptr[..read_len], ciphertext)?;
                    ptr = &ptr[read_len..];

                    let mut secret_buf = [0_u8; MAXKEMKEYSSLEN];
                    let secret = &mut secret_buf[..secret_len];
                    s.decapsulate(ciphertext, secret)?;
                    self.symmetricstate.mix_key(secret);
                },
                Token::Dh(_) | Token::E1 | Token::Ekem1 => {
                    return Err(StateProblem::MissingKeyMaterial.into());
                },
            }
        }

        self.symmetricstate.decrypt_and_mix_hash(ptr, payload)?;
        if last {
            self.symmetricstate.split(&mut self.cipherstates.0, &mut self.cipherstates.1);
        }
        let payload_len = ptr.len() - if self.symmetricstate.has_key() { TAGLEN } else { 0 };
        Ok(payload_len)
    }
}
