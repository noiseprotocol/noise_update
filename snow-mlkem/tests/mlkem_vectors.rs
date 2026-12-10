#![cfg(feature = "mlkem")]
#![allow(clippy::std_instead_of_core)]
#![allow(clippy::shadow_reuse, clippy::shadow_unrelated, clippy::missing_assert_message)]
//! Test vectors for the experimental "mlkem" modifier (see `NoiseMLKEM.md`).
//!
//! `tests/vectors/mlkem.json` follows the Cacophony format that the other vector files use, with
//! these differences:
//!
//! * `init_static`, `resp_static` and `init_ephemeral` are private keys in seed form: the 64-byte
//!   ML-KEM seed `d || z`, followed by the DH private key for a hybrid.
//! * `init_nonces` and `resp_nonces` list the 16-byte `r` values that party sends, in order.
//!   Each is present only when that party sends a message with a `psk` token.
//! * `init_encaps_randomness` and `resp_encaps_randomness` list the randomness of each
//!   encapsulation that party performs, in order: the 32-byte ML-KEM `m`, followed for a hybrid
//!   by the private key of the fresh DH key pair.
//! * `handshake_hash` is the final `h`.
//! * The last four `messages` are transport messages. The parties alternate, the initiator
//!   first, so each sends two. In the one-way pattern N the initiator sends all four.
//!
//! To write the file again after a change to the draft:
//!
//! ```text
//! SNOW_MLKEM_WRITE_VECTORS=1 cargo test --features mlkem --test mlkem_vectors
//! ```

use std::{
    collections::VecDeque,
    fs,
    sync::{Arc, Mutex},
};

use serde_json::{Map, Value, json};
use snow::{
    Builder, Error, HandshakeState,
    params::{CipherChoice, DHChoice, HandshakeModifier, HashChoice, KemChoice, NoiseParams},
    resolvers::{CryptoResolver, DefaultResolver},
    types::{Cipher, Dh, Hash, Kem, KemKey, Random},
};

const VECTORS_PATH: &str = "tests/vectors/mlkem.json";
/// Written by `mlkem-reference/edge_vectors.py`, not by this file.
const EDGE_VECTORS_PATH: &str = "tests/vectors/mlkem_edge.json";

/// The 13 patterns of the draft, with the number of handshake messages in each.
const PATTERNS: &[(&str, usize)] = &[
    ("N", 1),
    ("NN", 2),
    ("NK", 2),
    ("NX1", 3),
    ("X1N", 4),
    ("X1K", 4),
    ("X1X1", 4),
    ("KN", 2),
    ("KKnoss", 2),
    ("KX1", 3),
    ("IN", 2),
    ("IKnoss", 2),
    ("IX1", 3),
];

/// Both ML-KEM parameter sets, alone and with each DH function. The first four are the ones the
/// vector file started with.
const KEMS: &[&str] = &[
    "MLKEM768",
    "MLKEM1024",
    "MLKEM768+25519",
    "MLKEM1024+448",
    "MLKEM1024+25519",
    "MLKEM768+448",
    "MLKEM768+P384",
    "MLKEM1024+P384",
    "MLKEM768+P521",
    "MLKEM1024+P521",
];
const CIPHERS: &[&str] = &["ChaChaPoly", "AESGCM"];
const HASHES: &[&str] = &["SHA256", "SHA512", "BLAKE2s", "BLAKE2b"];
const NONCE_LEN: usize = 16;
/// Transport messages after the handshake: two from each party, or all from the initiator of a
/// one-way pattern, so that each key is used with the nonces 0 and 1.
const TRANSPORT_MESSAGES: usize = 4;

/// The protocol names with vectors: every pattern and every single-PSK placement, with every KEM
/// choice. Ciphers and hashes rotate.
///
/// The first 146 names are the ones the file had before P-384 and P-521 were added, in the same
/// order: every pattern with the first four KEM choices, and every PSK placement with one
/// ML-KEM-only choice and one hybrid. A vector's inputs depend only on its name, so those
/// vectors stay as they were. The rest follow, one KEM choice at a time.
fn protocol_names() -> Vec<String> {
    let mut names = vec![];
    let mut covered = vec![];
    let mut n = 0;
    let mut add = |handshake: &str, kem: &'static str| {
        if covered.contains(&(handshake.to_owned(), kem)) {
            return;
        }
        let (cipher, hash) = (CIPHERS[n % CIPHERS.len()], HASHES[(n / 2) % HASHES.len()]);
        n += 1;
        names.push(format!("Noise_{handshake}_{kem}_{cipher}_{hash}"));
        covered.push((handshake.to_owned(), kem));
    };

    let mut handshakes = vec![];
    let mut psk_handshakes = vec![];
    for (pattern, messages) in PATTERNS {
        let joiner = if pattern.ends_with("noss") { "+" } else { "" };
        handshakes.push(format!("{pattern}{joiner}mlkem"));
        for psk in 0..=*messages {
            psk_handshakes.push(format!("{pattern}{joiner}psk{psk}+mlkem"));
        }
    }

    for handshake in &handshakes {
        for kem in &KEMS[..4] {
            add(handshake, kem);
        }
    }
    for (i, handshake) in psk_handshakes.iter().enumerate() {
        add(handshake, KEMS[i % 2]);
        add(handshake, KEMS[2 + i % 2]);
    }
    for kem in KEMS {
        for handshake in handshakes.iter().chain(&psk_handshakes) {
            add(handshake, kem);
        }
    }
    names
}

/// A small deterministic generator for the inputs of new vectors. It needs no cryptographic
/// strength: every value it produces is written into the vector file.
struct InputBytes(u64);

impl InputBytes {
    fn new(label: &str) -> Self {
        // FNV-1a of the label.
        let mut state = 0xcbf2_9ce4_8422_2325_u64;
        for byte in label.bytes() {
            state = (state ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        Self(state | 1)
    }

    fn fill(&mut self, out: &mut [u8]) {
        for byte in out {
            // xorshift64*
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            *byte = self.0.wrapping_mul(0x2545_f491_4f6c_dd1d).to_be_bytes()[0];
        }
    }

    fn take(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0_u8; len];
        self.fill(&mut out);
        out
    }
}

/// The random values one party draws during a handshake, other than its ephemeral key.
#[derive(Default)]
struct Draws {
    nonces: VecDeque<Vec<u8>>,
    encapsulations: VecDeque<Vec<u8>>,
}

enum RngMode {
    /// Produce fresh values and record them. With P-521 the library clears the seven unused
    /// bits at the top of a scalar it draws, so the same is done here to the scalar that ends
    /// a hybrid's randomness: what is recorded is then what the library used.
    Record(InputBytes, Option<ScalarShape>),
    /// Hand back recorded values. A nonce is the only draw of 16 bytes.
    Replay,
}

/// The length of a DH scalar and the bits of its first byte that may be set.
type ScalarShape = (usize, u8);

fn scalar_shape(params: &NoiseParams) -> Option<ScalarShape> {
    (params.dh == DHChoice::P521).then_some((66, 0x01))
}

struct ScriptedRng {
    mode: RngMode,
    draws: Arc<Mutex<Draws>>,
}

impl Random for ScriptedRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        let mut draws = self.draws.lock().unwrap();
        let is_nonce = dest.len() == NONCE_LEN;
        match &mut self.mode {
            RngMode::Record(input, scalar) => {
                input.fill(dest);
                if let Some((len, mask)) = *scalar
                    && dest.len() > len
                {
                    let first = dest.len() - len;
                    dest[first] &= mask;
                }
                let queue = if is_nonce { &mut draws.nonces } else { &mut draws.encapsulations };
                queue.push_back(dest.to_vec());
            },
            RngMode::Replay => {
                let queue = if is_nonce { &mut draws.nonces } else { &mut draws.encapsulations };
                let value = queue.pop_front().ok_or(Error::Rng)?;
                if value.len() != dest.len() {
                    return Err(Error::Rng);
                }
                dest.copy_from_slice(&value);
            },
        }
        Ok(())
    }
}

/// The default resolver with a scripted random number generator.
struct ScriptedResolver {
    record_label: Option<String>,
    scalar: Option<ScalarShape>,
    draws: Arc<Mutex<Draws>>,
}

impl CryptoResolver for ScriptedResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        let mode = match &self.record_label {
            Some(label) => RngMode::Record(InputBytes::new(label), self.scalar),
            None => RngMode::Replay,
        };
        Some(Box::new(ScriptedRng { mode, draws: Arc::clone(&self.draws) }))
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        DefaultResolver.resolve_dh(choice)
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver.resolve_hash(choice)
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        DefaultResolver.resolve_cipher(choice)
    }

    fn resolve_kem(&self, choice: &KemChoice) -> Option<Box<dyn Kem>> {
        DefaultResolver.resolve_kem(choice)
    }

    fn resolve_kem_key(&self, kem: &KemChoice, dh: &DHChoice) -> Option<Box<dyn KemKey>> {
        DefaultResolver.resolve_kem_key(kem, dh)
    }
}

/// Everything that determines a handshake.
struct Inputs {
    protocol_name: String,
    prologue: Vec<u8>,
    psk: Option<Vec<u8>>,
    init_static: Option<Vec<u8>>,
    resp_static: Option<Vec<u8>>,
    init_remote_static: Option<Vec<u8>>,
    resp_remote_static: Option<Vec<u8>>,
    init_ephemeral: Option<Vec<u8>>,
    payloads: Vec<Vec<u8>>,
}

/// What a handshake produces.
struct Outputs {
    handshake_hash: Vec<u8>,
    ciphertexts: Vec<Vec<u8>>,
}

fn build(
    inputs: &Inputs,
    initiator: bool,
    record_label: Option<String>,
    draws: &Arc<Mutex<Draws>>,
) -> HandshakeState {
    let params: NoiseParams = inputs.protocol_name.parse().unwrap();
    let resolver =
        ScriptedResolver { record_label, scalar: scalar_shape(&params), draws: Arc::clone(draws) };
    let mut builder = Builder::with_resolver(params.clone(), Box::new(resolver))
        .prologue(&inputs.prologue)
        .unwrap();

    let psk: Option<[u8; 32]> = inputs.psk.as_ref().map(|psk| psk.as_slice().try_into().unwrap());
    if let Some(psk) = &psk {
        for modifier in &params.handshake.modifiers.list {
            if let HandshakeModifier::Psk(n) = *modifier {
                builder = builder.psk(n, psk).unwrap();
            }
        }
    }
    let (local, remote) = if initiator {
        (&inputs.init_static, &inputs.init_remote_static)
    } else {
        (&inputs.resp_static, &inputs.resp_remote_static)
    };
    if let Some(key) = local {
        builder = builder.local_private_key(key).unwrap();
    }
    if let Some(key) = remote {
        builder = builder.remote_public_key(key).unwrap();
    }
    if let (true, Some(key)) = (initiator, &inputs.init_ephemeral) {
        builder = builder.fixed_ephemeral_key_for_testing_only(key);
    }
    if initiator { builder.build_initiator().unwrap() } else { builder.build_responder().unwrap() }
}

/// Run the handshake and the transport messages, checking that each side reads what the other
/// wrote.
fn run(inputs: &Inputs, mut init: HandshakeState, mut resp: HandshakeState) -> Outputs {
    let params: NoiseParams = inputs.protocol_name.parse().unwrap();
    let oneway = params.handshake.pattern.is_oneway();
    let (mut buf, mut out) = (vec![0_u8; 65535], vec![0_u8; 65535]);
    let mut ciphertexts = vec![];
    let mut payloads = inputs.payloads.iter();

    let mut i = 0;
    while !init.is_handshake_finished() {
        let payload = payloads.next().unwrap();
        let (send, recv) = if i % 2 == 0 { (&mut init, &mut resp) } else { (&mut resp, &mut init) };
        let len = send.write_message(payload, &mut buf).unwrap();
        let out_len = recv.read_message(&buf[..len], &mut out).unwrap();
        assert_eq!(&out[..out_len], payload.as_slice(), "{}", inputs.protocol_name);
        ciphertexts.push(buf[..len].to_vec());
        i += 1;
    }
    assert!(resp.is_handshake_finished());
    let handshake_hash = init.get_handshake_hash().to_vec();
    assert_eq!(handshake_hash, resp.get_handshake_hash(), "{}", inputs.protocol_name);

    let mut init = init.into_transport_mode().unwrap();
    let mut resp = resp.into_transport_mode().unwrap();
    for (j, payload) in payloads.enumerate() {
        let (send, recv) =
            if oneway || j % 2 == 0 { (&mut init, &mut resp) } else { (&mut resp, &mut init) };
        let len = send.write_message(payload, &mut buf).unwrap();
        let out_len = recv.read_message(&buf[..len], &mut out).unwrap();
        assert_eq!(&out[..out_len], payload.as_slice(), "{}", inputs.protocol_name);
        ciphertexts.push(buf[..len].to_vec());
    }
    Outputs { handshake_hash, ciphertexts }
}

fn hex_list(values: &VecDeque<Vec<u8>>) -> Value {
    values.iter().map(hex::encode).collect::<Vec<_>>().into()
}

/// The nonces a party sent, or nothing if it sent none.
fn nonce_list(nonces: &VecDeque<Vec<u8>>) -> Option<Value> {
    (!nonces.is_empty()).then(|| hex_list(nonces))
}

/// Make a new vector for `protocol_name`, choosing every input.
fn generate(protocol_name: &str) -> Value {
    let params: NoiseParams = protocol_name.parse().unwrap();
    let pattern = params.handshake.pattern;
    let mut input = InputBytes::new(protocol_name);

    let keypair = |label: &str| {
        let resolver = ScriptedResolver {
            record_label: Some(format!("{protocol_name} {label}")),
            scalar: scalar_shape(&params),
            draws: Arc::default(),
        };
        Builder::with_resolver(params.clone(), Box::new(resolver)).generate_keypair().unwrap()
    };
    let (init_static, resp_static, ephemeral) =
        (keypair("init_static"), keypair("resp_static"), keypair("init_ephemeral"));

    let handshake_messages = PATTERNS
        .iter()
        .find(|(name, _)| name.trim_end_matches("noss") == pattern.as_str())
        .unwrap()
        .1;
    let inputs = Inputs {
        protocol_name: protocol_name.to_owned(),
        prologue: b"NoiseMLKEM test vector".to_vec(),
        psk: params.handshake.is_psk().then(|| input.take(32)),
        init_static: pattern.needs_local_static_key(true).then(|| init_static.private.clone()),
        resp_static: pattern.needs_local_static_key(false).then(|| resp_static.private.clone()),
        init_remote_static: pattern
            .need_known_remote_pubkey(true)
            .then(|| resp_static.public.clone()),
        resp_remote_static: pattern
            .need_known_remote_pubkey(false)
            .then(|| init_static.public.clone()),
        // "N" is the only pattern here without an "e" token.
        init_ephemeral: (!pattern.is_oneway()).then(|| ephemeral.private.clone()),
        payloads: (0..handshake_messages + TRANSPORT_MESSAGES)
            .map(|i| format!("NoiseMLKEM payload {i}").into_bytes())
            .collect(),
    };

    let init_draws: Arc<Mutex<Draws>> = Arc::default();
    let resp_draws: Arc<Mutex<Draws>> = Arc::default();
    let init = build(&inputs, true, Some(format!("{protocol_name} init_rng")), &init_draws);
    let resp = build(&inputs, false, Some(format!("{protocol_name} resp_rng")), &resp_draws);
    let outputs = run(&inputs, init, resp);

    let (init_draws, resp_draws) = (init_draws.lock().unwrap(), resp_draws.lock().unwrap());
    // One nonce for the one psk token, drawn by whoever sends that message.
    assert_eq!(
        init_draws.nonces.len() + resp_draws.nonces.len(),
        usize::from(inputs.psk.is_some()),
        "{protocol_name}"
    );

    let mut vector = Map::new();
    let mut put = |key: &str, value: Option<Value>| {
        if let Some(value) = value {
            vector.insert(key.to_owned(), value);
        }
    };
    let hex = |bytes: &Vec<u8>| Value::from(hex::encode(bytes));
    put("protocol_name", Some(protocol_name.into()));
    put("init_prologue", Some(hex(&inputs.prologue)));
    put("init_psks", inputs.psk.as_ref().map(|psk| json!([hex::encode(psk)])));
    put("init_static", inputs.init_static.as_ref().map(hex));
    put("init_ephemeral", inputs.init_ephemeral.as_ref().map(hex));
    put("init_remote_static", inputs.init_remote_static.as_ref().map(hex));
    put("init_nonces", nonce_list(&init_draws.nonces));
    put("init_encaps_randomness", Some(hex_list(&init_draws.encapsulations)));
    put("resp_prologue", Some(hex(&inputs.prologue)));
    put("resp_psks", inputs.psk.as_ref().map(|psk| json!([hex::encode(psk)])));
    put("resp_static", inputs.resp_static.as_ref().map(hex));
    put("resp_remote_static", inputs.resp_remote_static.as_ref().map(hex));
    put("resp_nonces", nonce_list(&resp_draws.nonces));
    put("resp_encaps_randomness", Some(hex_list(&resp_draws.encapsulations)));
    put("handshake_hash", Some(hex(&outputs.handshake_hash)));
    let messages: Vec<Value> = inputs
        .payloads
        .iter()
        .zip(&outputs.ciphertexts)
        .map(|(payload, ciphertext)| {
            json!({ "payload": hex::encode(payload), "ciphertext": hex::encode(ciphertext) })
        })
        .collect();
    put("messages", Some(messages.into()));
    Value::Object(vector)
}

fn unhex(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn unhex_list(value: &Value) -> VecDeque<Vec<u8>> {
    value.as_array().unwrap().iter().map(unhex).collect()
}

/// Run the handshake a vector describes and compare every output with it.
fn check(vector: &Value) {
    let field = |key: &str| vector.get(key).map(unhex);
    let protocol_name = vector["protocol_name"].as_str().unwrap();
    let messages = vector["messages"].as_array().unwrap();
    assert_eq!(vector["init_psks"], vector["resp_psks"], "{protocol_name}");
    assert_eq!(vector["init_prologue"], vector["resp_prologue"], "{protocol_name}");

    let inputs = Inputs {
        protocol_name: protocol_name.to_owned(),
        prologue: field("init_prologue").unwrap(),
        psk: vector.get("init_psks").map(|psks| unhex(&psks[0])),
        init_static: field("init_static"),
        resp_static: field("resp_static"),
        init_remote_static: field("init_remote_static"),
        resp_remote_static: field("resp_remote_static"),
        init_ephemeral: field("init_ephemeral"),
        payloads: messages.iter().map(|message| unhex(&message["payload"])).collect(),
    };
    let init_draws = Arc::new(Mutex::new(Draws {
        nonces: vector.get("init_nonces").map(unhex_list).unwrap_or_default(),
        encapsulations: unhex_list(&vector["init_encaps_randomness"]),
    }));
    let resp_draws = Arc::new(Mutex::new(Draws {
        nonces: vector.get("resp_nonces").map(unhex_list).unwrap_or_default(),
        encapsulations: unhex_list(&vector["resp_encaps_randomness"]),
    }));

    let init = build(&inputs, true, None, &init_draws);
    let resp = build(&inputs, false, None, &resp_draws);
    let outputs = run(&inputs, init, resp);

    assert_eq!(
        hex::encode(&outputs.handshake_hash),
        vector["handshake_hash"].as_str().unwrap(),
        "{protocol_name}: handshake hash"
    );
    for (i, (ciphertext, message)) in outputs.ciphertexts.iter().zip(messages).enumerate() {
        assert_eq!(
            hex::encode(ciphertext),
            message["ciphertext"].as_str().unwrap(),
            "{protocol_name}: message {i}"
        );
    }
    // Every recorded random value was used.
    for draws in [init_draws, resp_draws] {
        let draws = draws.lock().unwrap();
        assert!(draws.nonces.is_empty() && draws.encapsulations.is_empty(), "{protocol_name}");
    }
}

#[test]
fn mlkem_vectors() {
    if std::env::var_os("SNOW_MLKEM_WRITE_VECTORS").is_some() {
        let vectors: Vec<Value> = protocol_names().iter().map(|name| generate(name)).collect();
        let mut text = serde_json::to_string_pretty(&json!({ "vectors": vectors })).unwrap();
        text.push('\n');
        fs::write(VECTORS_PATH, text).unwrap();
    }

    let text = fs::read_to_string(VECTORS_PATH).unwrap();
    let file: Value = serde_json::from_str(&text).unwrap();
    let vectors = file["vectors"].as_array().unwrap();

    let names: Vec<&str> = vectors.iter().map(|v| v["protocol_name"].as_str().unwrap()).collect();
    assert_eq!(names, protocol_names(), "the vector file covers the expected protocols");
    assert_eq!(names.len(), (13 + 47) * KEMS.len());
    for vector in vectors {
        check(vector);
    }
}

/// Check a vector file in this format that another implementation wrote:
///
/// ```text
/// SNOW_MLKEM_CHECK_VECTORS=/path/to/vectors.json cargo test --features mlkem --test mlkem_vectors
/// ```
#[test]
fn other_vectors() {
    let Some(path) = std::env::var_os("SNOW_MLKEM_CHECK_VECTORS") else {
        return;
    };
    let count = check_file(&path);
    println!("{}: {count} vectors checked", path.to_string_lossy());
}

/// Vectors whose DH keys and outputs sit at the edges of their encodings: high-order zero bytes
/// in public keys and DH outputs, and the smallest and largest private scalars. The Python
/// script found the inputs and computed the transcripts, so here the library is the check.
#[test]
fn edge_vectors() {
    assert_eq!(check_file(EDGE_VECTORS_PATH), 6);
}

/// Check every vector in a file and return how many there were.
fn check_file(path: impl AsRef<std::path::Path>) -> usize {
    let text = fs::read_to_string(path).unwrap();
    let file: Value = serde_json::from_str(&text).unwrap();
    let vectors = file["vectors"].as_array().unwrap();
    assert!(!vectors.is_empty());
    for vector in vectors {
        check(vector);
    }
    vectors.len()
}
