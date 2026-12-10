#![cfg(feature = "mlkem")]
#![allow(clippy::std_instead_of_core)]
#![allow(clippy::shadow_reuse, clippy::shadow_unrelated, clippy::missing_assert_message)]
//! End-to-end tests of the experimental "mlkem" modifier (see `NoiseMLKEM.md`).

use snow::{
    Builder, Error, HandshakeState,
    params::{DHChoice, NoiseParams},
    resolvers::{CryptoResolver, DefaultResolver},
};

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

/// Both ML-KEM parameter sets, alone and with each DH function.
const KEMS: &[&str] = &[
    "MLKEM768",
    "MLKEM1024",
    "MLKEM768+25519",
    "MLKEM1024+25519",
    "MLKEM768+448",
    "MLKEM1024+448",
    "MLKEM768+P384",
    "MLKEM1024+P384",
    "MLKEM768+P521",
    "MLKEM1024+P521",
];

/// Every protocol name the tests cover: each pattern alone and with one PSK at each placement.
fn handshake_names() -> Vec<String> {
    let mut names = vec![];
    for (pattern, messages) in PATTERNS {
        let joiner = if pattern.ends_with("noss") { "+" } else { "" };
        names.push(format!("{pattern}{joiner}mlkem"));
        for psk in 0..=*messages {
            let psk_joiner = if pattern.ends_with("noss") { "+" } else { "" };
            names.push(format!("{pattern}{psk_joiner}psk{psk}+mlkem"));
        }
    }
    names
}

fn build_pair(params: &NoiseParams, psk: &[u8; 32]) -> (HandshakeState, HandshakeState) {
    let init_static = Builder::new(params.clone()).generate_keypair().unwrap();
    let resp_static = Builder::new(params.clone()).generate_keypair().unwrap();
    let pattern = params.handshake.pattern;

    let mut init = Builder::new(params.clone());
    let mut resp = Builder::new(params.clone());
    for modifier in &params.handshake.modifiers.list {
        if let snow::params::HandshakeModifier::Psk(n) = *modifier {
            init = init.psk(n, psk).unwrap();
            resp = resp.psk(n, psk).unwrap();
        }
    }
    if pattern.needs_local_static_key(true) {
        init = init.local_private_key(&init_static.private).unwrap();
    }
    if pattern.needs_local_static_key(false) {
        resp = resp.local_private_key(&resp_static.private).unwrap();
    }
    if pattern.need_known_remote_pubkey(true) {
        init = init.remote_public_key(&resp_static.public).unwrap();
    }
    if pattern.need_known_remote_pubkey(false) {
        resp = resp.remote_public_key(&init_static.public).unwrap();
    }
    (init.build_initiator().unwrap(), resp.build_responder().unwrap())
}

/// Run a whole handshake, returning the handshake messages.
fn run_handshake(init: &mut HandshakeState, resp: &mut HandshakeState) -> Vec<Vec<u8>> {
    let mut buf = vec![0_u8; 65535];
    let mut out = vec![0_u8; 65535];
    let mut messages = vec![];
    let mut i = 0;
    while !init.is_handshake_finished() {
        let payload = format!("payload {i}");
        let (send, recv) = if i % 2 == 0 { (&mut *init, &mut *resp) } else { (&mut *resp, &mut *init) };
        let len = send.write_message(payload.as_bytes(), &mut buf).unwrap();
        let out_len = recv.read_message(&buf[..len], &mut out).unwrap();
        assert_eq!(&out[..out_len], payload.as_bytes());
        messages.push(buf[..len].to_vec());
        i += 1;
    }
    assert!(resp.is_handshake_finished());
    messages
}

#[test]
fn every_pattern_completes_with_every_kem() {
    let psk = [0x5a_u8; 32];
    let mut count = 0;
    for handshake in handshake_names() {
        for (i, kem) in KEMS.iter().enumerate() {
            let symmetric = if i % 2 == 0 { "ChaChaPoly_SHA256" } else { "AESGCM_SHA512" };
            let name = format!("Noise_{handshake}_{kem}_{symmetric}");
            let params: NoiseParams = name.parse().unwrap_or_else(|e| panic!("{name}: {e:?}"));
            let (mut init, mut resp) = build_pair(&params, &psk);
            run_handshake(&mut init, &mut resp);
            assert_eq!(init.get_handshake_hash(), resp.get_handshake_hash(), "{name}");

            let oneway = params.handshake.pattern.is_oneway();
            let mut init = init.into_transport_mode().unwrap();
            let mut resp = resp.into_transport_mode().unwrap();
            let (mut buf, mut out) = (vec![0_u8; 1024], vec![0_u8; 1024]);
            let len = init.write_message(b"from the initiator", &mut buf).unwrap();
            let out_len = resp.read_message(&buf[..len], &mut out).unwrap();
            assert_eq!(&out[..out_len], b"from the initiator", "{name}");
            if !oneway {
                let len = resp.write_message(b"from the responder", &mut buf).unwrap();
                let out_len = init.read_message(&buf[..len], &mut out).unwrap();
                assert_eq!(&out[..out_len], b"from the responder", "{name}");
            }
            count += 1;
        }
    }
    // 13 patterns, plus 47 single-PSK placements, for every KEM choice.
    assert_eq!(count, (13 + 47) * KEMS.len());
}

#[test]
fn message_sizes_match_the_token_sizes() {
    // ML-KEM-1024 with X448: public key and ciphertext are both 1568 + 56 bytes.
    const KEY: usize = 1568 + 56;
    const CT: usize = 1568 + 56;
    const TAG: usize = 16;
    const PAYLOAD: usize = 9; // "payload N"

    let sizes = |handshake: &str| -> Vec<usize> {
        let name = format!("Noise_{handshake}_MLKEM1024+448_AESGCM_SHA512");
        let (mut init, mut resp) = build_pair(&name.parse().unwrap(), &[1_u8; 32]);
        run_handshake(&mut init, &mut resp).iter().map(Vec::len).collect()
    };

    // -> e / <- ekem, s / -> skem
    assert_eq!(
        sizes("NX1mlkem"),
        [KEY + PAYLOAD, CT + (KEY + TAG) + (PAYLOAD + TAG), (CT + TAG) + (PAYLOAD + TAG)]
    );
    // -> e / <- ekem, s / -> skem, s / <- skem
    assert_eq!(
        sizes("X1X1mlkem"),
        [
            KEY + PAYLOAD,
            CT + (KEY + TAG) + (PAYLOAD + TAG),
            (CT + TAG) + (KEY + TAG) + (PAYLOAD + TAG),
            (CT + TAG) + (PAYLOAD + TAG)
        ]
    );
    // <- s ... -> e, skem / <- ekem: the first skem has no key yet, so it is in clear.
    assert_eq!(sizes("NKmlkem"), [KEY + CT + (PAYLOAD + TAG), CT + (PAYLOAD + TAG)]);
    // <- s ... -> skem
    assert_eq!(sizes("Nmlkem"), [CT + (PAYLOAD + TAG)]);
    // -> psk, r, e, skem / <- ekem: the nonce is 16 bytes in clear, and the skem is encrypted.
    assert_eq!(
        sizes("NKpsk0+mlkem"),
        [16 + KEY + (CT + TAG) + (PAYLOAD + TAG), CT + (PAYLOAD + TAG)]
    );
    // -> e / <- ekem, psk, r: the responder's nonce, also in clear.
    assert_eq!(sizes("NNpsk2+mlkem"), [KEY + PAYLOAD, CT + 16 + (PAYLOAD + TAG)]);
    // -> e / <- ekem / -> s, psk, r / <- skem
    assert_eq!(
        sizes("X1Npsk3+mlkem"),
        [
            KEY + PAYLOAD,
            CT + (PAYLOAD + TAG),
            (KEY + TAG) + 16 + (PAYLOAD + TAG),
            (CT + TAG) + (PAYLOAD + TAG)
        ]
    );
}

#[test]
fn remote_static_keys_are_reported() {
    let params: NoiseParams = "Noise_X1X1mlkem_MLKEM768+25519_ChaChaPoly_SHA256".parse().unwrap();
    let init_static = Builder::new(params.clone()).generate_keypair().unwrap();
    let resp_static = Builder::new(params.clone()).generate_keypair().unwrap();
    assert_eq!(init_static.public.len(), 1184 + 32);
    assert_eq!(init_static.private.len(), 64 + 32);

    let mut init = Builder::new(params.clone())
        .local_private_key(&init_static.private)
        .unwrap()
        .build_initiator()
        .unwrap();
    let mut resp = Builder::new(params)
        .local_private_key(&resp_static.private)
        .unwrap()
        .build_responder()
        .unwrap();
    run_handshake(&mut init, &mut resp);
    assert_eq!(init.get_remote_static().unwrap(), &resp_static.public[..]);
    assert_eq!(resp.get_remote_static().unwrap(), &init_static.public[..]);

    let init = init.into_transport_mode().unwrap();
    assert_eq!(init.get_remote_static().unwrap(), &resp_static.public[..]);
}

#[test]
fn tampered_messages_are_rejected() {
    let params: NoiseParams = "Noise_NKmlkem_MLKEM768_ChaChaPoly_SHA256".parse().unwrap();
    let (mut buf, mut out) = (vec![0_u8; 65535], vec![0_u8; 65535]);

    // Flip one bit in each part of message 1 in turn: e, skem ciphertext, payload.
    for offset in [0, 1184, 1184 + 1088, 1184 + 1088 + 20] {
        let (mut init, mut resp) = build_pair(&params, &[0_u8; 32]);
        let len = init.write_message(b"hello", &mut buf).unwrap();
        buf[offset] ^= 1;
        assert!(resp.read_message(&buf[..len], &mut out).is_err(), "offset {offset}");
    }

    // A tampered ekem ciphertext in message 2. ML-KEM decapsulation does not fail, so the error
    // comes from the AEAD check on the payload.
    let (mut init, mut resp) = build_pair(&params, &[0_u8; 32]);
    let len = init.write_message(b"hello", &mut buf).unwrap();
    resp.read_message(&buf[..len], &mut out).unwrap();
    let len = resp.write_message(b"hello", &mut buf).unwrap();
    buf[5] ^= 1;
    assert_eq!(init.read_message(&buf[..len], &mut out).unwrap_err(), Error::Decrypt);
}

#[test]
fn invalid_public_keys_are_rejected() {
    let params: NoiseParams = "Noise_NKmlkem_MLKEM768_ChaChaPoly_SHA256".parse().unwrap();
    let resp_static = Builder::new(params.clone()).generate_keypair().unwrap();

    // A static key whose first coefficient is 0xFFF, which is not less than q = 3329.
    let mut bad = resp_static.public.clone();
    bad[0] = 0xFF;
    bad[1] |= 0x0F;
    assert!(Builder::new(params.clone()).remote_public_key(&bad).unwrap().build_initiator().is_err());
    // The wrong length.
    assert!(
        Builder::new(params.clone())
            .remote_public_key(&resp_static.public[1..])
            .unwrap()
            .build_initiator()
            .is_err()
    );

    // An ephemeral key with an unreduced coefficient, received in message 1.
    let mut init = Builder::new(params.clone())
        .remote_public_key(&resp_static.public)
        .unwrap()
        .build_initiator()
        .unwrap();
    let mut resp = Builder::new(params)
        .local_private_key(&resp_static.private)
        .unwrap()
        .build_responder()
        .unwrap();
    let (mut buf, mut out) = (vec![0_u8; 65535], vec![0_u8; 65535]);
    let len = init.write_message(b"", &mut buf).unwrap();
    buf[0] = 0xFF;
    buf[1] |= 0x0F;
    assert_eq!(resp.read_message(&buf[..len], &mut out).unwrap_err(), Error::Kem);
}

#[test]
fn low_order_dh_points_are_rejected_in_a_hybrid() {
    // The all-zero X25519 public key forces an all-zero DH output.
    let params: NoiseParams = "Noise_NNmlkem_MLKEM768+25519_ChaChaPoly_SHA256".parse().unwrap();
    let (mut init, mut resp) = build_pair(&params, &[0_u8; 32]);
    let (mut buf, mut out) = (vec![0_u8; 65535], vec![0_u8; 65535]);
    let len = init.write_message(b"", &mut buf).unwrap();
    for byte in &mut buf[1184..1184 + 32] {
        *byte = 0;
    }
    resp.read_message(&buf[..len], &mut out).unwrap();
    assert_eq!(resp.write_message(b"", &mut buf).unwrap_err(), Error::Dh);
}

#[test]
fn the_nonce_changes_every_handshake() {
    // With a PSK in the first message, two handshakes that share every key still differ in the
    // 16-byte nonce, so the first encryption never repeats a key.
    let params: NoiseParams = "Noise_NNpsk0+mlkem_MLKEM768_ChaChaPoly_SHA256".parse().unwrap();
    let ephemeral = [7_u8; 64];
    let psk = [9_u8; 32];
    let first_message = || {
        let mut init = Builder::new(params.clone())
            .psk(0, &psk)
            .unwrap()
            .fixed_ephemeral_key_for_testing_only(&ephemeral)
            .build_initiator()
            .unwrap();
        let mut buf = vec![0_u8; 65535];
        let len = init.write_message(b"same payload", &mut buf).unwrap();
        buf[..len].to_vec()
    };
    let (a, b) = (first_message(), first_message());
    assert_ne!(a[..16], b[..16], "nonces");
    assert_eq!(a[16..16 + 1184], b[16..16 + 1184], "fixed ephemeral keys");
    assert_ne!(a[16 + 1184..], b[16 + 1184..], "encrypted payloads");
}

#[test]
fn a_later_psk_gets_a_fresh_nonce_too() {
    // X1Npsk3: -> e / <- ekem / -> s, psk, r / <- skem. Two initiators with the same keys read
    // the same second message, so they hold the same chaining key when they reach the psk. The
    // nonce is all that keeps the key of the third message's payload from repeating.
    let params: NoiseParams = "Noise_X1Npsk3+mlkem_MLKEM768_ChaChaPoly_SHA256".parse().unwrap();
    let init_static = Builder::new(params.clone()).generate_keypair().unwrap();
    let (ephemeral, psk) = ([7_u8; 64], [9_u8; 32]);
    let initiator = || {
        Builder::new(params.clone())
            .psk(3, &psk)
            .unwrap()
            .local_private_key(&init_static.private)
            .unwrap()
            .fixed_ephemeral_key_for_testing_only(&ephemeral)
            .build_initiator()
            .unwrap()
    };
    let mut resp = Builder::new(params.clone()).psk(3, &psk).unwrap().build_responder().unwrap();
    let (mut buf, mut out) = (vec![0_u8; 65535], vec![0_u8; 65535]);

    let (mut a, mut b) = (initiator(), initiator());
    let len = a.write_message(&[], &mut buf).unwrap();
    let first = buf[..len].to_vec();
    let len = b.write_message(&[], &mut buf).unwrap();
    assert_eq!(first, buf[..len], "fixed ephemeral keys");
    resp.read_message(&first, &mut out).unwrap();
    let len = resp.write_message(&[], &mut buf).unwrap();
    let second = buf[..len].to_vec();

    let mut third_message = |init: &mut HandshakeState| {
        init.read_message(&second, &mut out).unwrap();
        let len = init.write_message(b"same payload", &mut buf).unwrap();
        buf[..len].to_vec()
    };
    let (a, b) = (third_message(&mut a), third_message(&mut b));
    // The static key is encrypted before the psk, under the same key both times.
    let s_len = 1184 + 16;
    assert_eq!(a[..s_len], b[..s_len], "encrypted static keys");
    assert_ne!(a[s_len..s_len + 16], b[s_len..s_len + 16], "nonces");
    assert_ne!(a[s_len + 16..], b[s_len + 16..], "encrypted payloads");
}

/// `(name, field element length, an x-coordinate no point on the curve has)`
const NIST_CURVES: &[(&str, usize, u8)] = &[("P384", 48, 4), ("P521", 66, 3)];

#[test]
fn nist_public_keys_are_an_x_coordinate() {
    // RFC 5903 section 8 (the known answers RFC 6090 names for ECDH): private keys i and r,
    // the x-coordinates of their public keys, and the x-coordinate of the shared point.
    let known = [
        (
            DHChoice::P384,
            "099f3c7034d4a2c699884d73a375a67f7624ef7c6b3c0f160647b67414dce655e35b538041e649ee3faef896783ab194",
            "667842d7d180ac2cde6f74f37551f55755c7645c20ef73e31634fe72b4c55ee6de3ac808acb4bdb4c88732aee95f41aa",
            "41cb0779b4bdb85d47846725fbec3c9430fab46cc8dc5060855cc9bda0aa2942e0308312916b8ed2960e4bd55a7448fc",
            "e558dbef53eecde3d3fccfc1aea08a89a987475d12fd950d83cfa41732bc509d0d1ac43a0336def96fda41d0774a3571",
            "11187331c279962d93d604243fd592cb9d0a926f422e47187521287e7156c5c4d603135569b9e9d09cf5d4a270f59746",
        ),
        (
            DHChoice::P521,
            "0037ade9319a89f4dabdb3ef411aaccca5123c61acab57b5393dce47608172a095aa85a30fe1c2952c6771d937ba9777f5957b2639bab072462f68c27a57382d4a52",
            "0015417e84dbf28c0ad3c278713349dc7df153c897a1891bd98bab4357c9ecbee1e3bf42e00b8e380aeae57c2d107564941885942af5a7f4601723c4195d176ced3e",
            "0145ba99a847af43793fdd0e872e7cdfa16be30fdc780f97bccc3f078380201e9c677d600b343757a3bdbf2a3163e4c2f869cca7458aa4a4effc311f5cb151685eb9",
            "00d0b3975ac4b799f5bea16d5e13e9af971d5e9b984c9f39728b5e5739735a219b97c356436adc6e95bb0352f6be64a6c2912d4ef2d0433ced2b6171640012d9460f",
            "01144c7d79ae6956bc8edb8e7c787c4521cb086fa64407f97894e5e6b2d79b04d1427e73ca4baa240a34786859810c06b3c715a3a8cc3151f2bee417996d19f3ddea",
        ),
    ];
    for (choice, i, gix, r, grx, girx) in known {
        let unhex = |s: &str| hex::decode(s).unwrap();
        let mut initiator = DefaultResolver.resolve_dh(&choice).unwrap();
        let mut responder = DefaultResolver.resolve_dh(&choice).unwrap();
        initiator.set(&unhex(i));
        responder.set(&unhex(r));
        assert_eq!(initiator.pubkey(), unhex(gix), "{choice:?}");
        assert_eq!(responder.pubkey(), unhex(grx), "{choice:?}");
        assert_eq!(initiator.pub_len(), initiator.dh_len());

        let mut out = vec![0_u8; initiator.dh_len()];
        initiator.dh(responder.pubkey(), &mut out).unwrap();
        assert_eq!(out, unhex(girx), "{choice:?}");
        responder.dh(initiator.pubkey(), &mut out).unwrap();
        assert_eq!(out, unhex(girx), "{choice:?}");
    }

    // In a hybrid the x-coordinate follows the ML-KEM value, in keys and in ciphertexts.
    for &(curve, len, _) in NIST_CURVES {
        let name = format!("Noise_NX1mlkem_MLKEM768+{curve}_AESGCM_SHA512");
        let params: NoiseParams = name.parse().unwrap();
        let keypair = Builder::new(params.clone()).generate_keypair().unwrap();
        assert_eq!((keypair.public.len(), keypair.private.len()), (1184 + len, 64 + len));

        let (mut init, mut resp) = build_pair(&params, &[0_u8; 32]);
        let sizes: Vec<usize> =
            run_handshake(&mut init, &mut resp).iter().map(Vec::len).collect();
        let (key, ciphertext, payload, tag) = (1184 + len, 1088 + len, "payload 0".len(), 16);
        assert_eq!(
            sizes,
            [
                key + payload,
                ciphertext + (key + tag) + (payload + tag),
                (ciphertext + tag) + (payload + tag)
            ],
            "{name}"
        );
    }
}

#[test]
fn nist_public_keys_off_the_curve_are_rejected() {
    for &(curve, len, off_curve) in NIST_CURVES {
        let name = format!("Noise_NNmlkem_MLKEM768+{curve}_ChaChaPoly_SHA256");
        let params: NoiseParams = name.parse().unwrap();
        let mut not_on_curve = vec![0_u8; len];
        not_on_curve[len - 1] = off_curve;
        // All ones is not below the field prime.
        for bad in [not_on_curve, vec![0xff_u8; len]] {
            let (mut init, mut resp) = build_pair(&params, &[0_u8; 32]);
            let (mut buf, mut out) = (vec![0_u8; 65535], vec![0_u8; 65535]);
            let len = init.write_message(b"", &mut buf).unwrap();
            buf[1184..1184 + bad.len()].copy_from_slice(&bad);
            // The ML-KEM half is checked on receipt. The DH half fails at the encapsulation.
            resp.read_message(&buf[..len], &mut out).unwrap();
            assert_eq!(resp.write_message(b"", &mut buf).unwrap_err(), Error::Dh, "{name}");
        }
    }
}

#[test]
fn nist_private_keys_out_of_range_are_rejected() {
    for &(curve, len, _) in NIST_CURVES {
        let name = format!("Noise_KNmlkem_MLKEM768+{curve}_ChaChaPoly_SHA256");
        let params: NoiseParams = name.parse().unwrap();
        let keypair = Builder::new(params.clone()).generate_keypair().unwrap();
        let build = |private: &[u8]| {
            Builder::new(params.clone()).local_private_key(private).unwrap().build_initiator()
        };
        assert!(build(&keypair.private).is_ok(), "{name}");

        // Zero, and all ones, which is not below the group order.
        for byte in [0x00_u8, 0xff] {
            let mut private = keypair.private.clone();
            private[64..].fill(byte);
            assert!(build(&private).is_err(), "{name}");
        }
        assert_eq!(keypair.private.len(), 64 + len);
    }

    // A P-521 scalar has seven unused bits at the top. Generated keys leave them clear.
    let params: NoiseParams = "Noise_NNmlkem_MLKEM768+P521_ChaChaPoly_SHA256".parse().unwrap();
    for _ in 0..32 {
        let keypair = Builder::new(params.clone()).generate_keypair().unwrap();
        assert!(keypair.private[64] <= 1);
    }
}

#[test]
fn nist_curves_work_as_a_plain_dh_function() {
    for &(curve, len, _) in NIST_CURVES {
        let name = format!("Noise_XX_{curve}_AESGCM_SHA512");
        let params: NoiseParams = name.parse().unwrap();
        let init_static = Builder::new(params.clone()).generate_keypair().unwrap();
        let resp_static = Builder::new(params.clone()).generate_keypair().unwrap();
        assert_eq!((init_static.public.len(), init_static.private.len()), (len, len));

        let mut init = Builder::new(params.clone())
            .local_private_key(&init_static.private)
            .unwrap()
            .build_initiator()
            .unwrap();
        let mut resp = Builder::new(params)
            .local_private_key(&resp_static.private)
            .unwrap()
            .build_responder()
            .unwrap();
        let sizes: Vec<usize> =
            run_handshake(&mut init, &mut resp).iter().map(Vec::len).collect();
        let (payload, tag) = ("payload 0".len(), 16);
        assert_eq!(
            sizes,
            [len + payload, len + (len + tag) + (payload + tag), (len + tag) + (payload + tag)]
        );
        assert_eq!(init.get_remote_static().unwrap(), resp_static.public.as_slice(), "{name}");
        assert_eq!(resp.get_remote_static().unwrap(), init_static.public.as_slice(), "{name}");
    }
}
