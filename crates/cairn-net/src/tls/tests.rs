use alloc::collections::VecDeque;
use alloc::format;
use alloc::vec::Vec;

use cairn_abi::errno;
use cairn_crypto::x509::SubjectPublicKey;

use super::handshake::tls13_server_cert_verify_bytes;
use super::key_schedule::Transcript;
use super::*;

#[test]
fn tls13_full_handshake_and_https_get_loopback() {
    use core::cell::RefCell;

    let mut srv = test_server::LoopbackTls13Server::new([0x22; 32], [0x5A; 32]);
    let s2c: RefCell<VecDeque<u8>> = RefCell::new(VecDeque::new());
    let mut ch_handled = false;

    let mut send = |bytes: &[u8]| -> Result<(), i64> {
        if !ch_handled {
            let flight = srv.handle_client_hello(bytes)?;
            s2c.borrow_mut().extend(flight);
            ch_handled = true;
        } else {
            let req = srv.handle_client_bytes(bytes)?;
            if !req.is_empty() {
                assert!(req.starts_with(b"GET /hello HTTP/1.1\r\n"));
                assert!(
                    req.windows(b"Host: cairn.os".len())
                        .any(|w| w == b"Host: cairn.os")
                );
                let resp = srv.encrypt_response_and_close(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nHello TLS 1.3!",
                )?;
                s2c.borrow_mut().extend(resp);
            }
        }
        Ok(())
    };

    let mut recv = || -> Result<Vec<u8>, i64> {
        // Deliver in small 29-byte fragments to stress TLS record reassembly!
        let mut q = s2c.borrow_mut();
        let take = q.len().min(29);
        Ok(q.drain(..take).collect())
    };

    let resp = Tls13Client::https_get_over(
        "cairn.os",
        "/hello",
        [0x11; 32],
        [0xA5; 32],
        &mut send,
        &mut recv,
    )
    .expect("https_get_over");

    assert!(srv.handshake_done);
    assert_eq!(srv.received_sni.as_deref(), Some("cairn.os"));
    assert_eq!(
        resp,
        b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nHello TLS 1.3!"
    );
}

fn run_loopback_tls(
    mut srv: test_server::LoopbackTls13Server,
    hostname: &str,
    verify: TlsVerifyMode<'_>,
) -> Result<(Vec<u8>, Option<u16>), i64> {
    use core::cell::RefCell;

    let s2c: RefCell<VecDeque<u8>> = RefCell::new(VecDeque::new());
    let mut ch_handled = false;

    let mut send = |bytes: &[u8]| -> Result<(), i64> {
        if !ch_handled {
            let flight = srv.handle_client_hello(bytes)?;
            s2c.borrow_mut().extend(flight);
            ch_handled = true;
        } else {
            let req = srv.handle_client_bytes(bytes)?;
            if !req.is_empty() {
                let resp = srv.encrypt_response_and_close(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
                )?;
                s2c.borrow_mut().extend(resp);
            }
        }
        Ok(())
    };

    let mut recv = || -> Result<Vec<u8>, i64> {
        let mut q = s2c.borrow_mut();
        let take = q.len().min(37);
        Ok(q.drain(..take).collect())
    };

    let mut client = Tls13Client::new_with_mode(hostname, [0x11; 32], [0xA5; 32], verify);
    client.handshake(&mut send, &mut recv)?;
    let negotiated = client.cipher_suite();

    let req = format!("GET / HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n");
    let enc_req = client.encrypt_app_data(req.as_bytes())?;
    send(&enc_req)?;

    let mut response = Vec::new();
    loop {
        let chunk = recv()?;
        if chunk.is_empty() {
            break;
        }
        let (app, closed) = client.process_app_bytes(&chunk)?;
        response.extend_from_slice(&app);
        if closed {
            break;
        }
    }
    assert!(srv.handshake_done);
    Ok((response, negotiated))
}

#[test]
fn tls13_strict_verified_both_ciphersuites_and_rejection_cases() {
    use test_server::{LoopbackTls13Server, TEST_NOW_UNIX};

    // 1. Strict verification PASS with TLS_CHACHA20_POLY1305_SHA256 (0x1303).
    let srv_chacha = LoopbackTls13Server::new_configured(
        [0x22; 32],
        [0x5A; 32],
        TLS_CHACHA20_POLY1305_SHA256,
        &["*.cairn.os", "cairn.os"],
        TEST_NOW_UNIX - 3600,
        TEST_NOW_UNIX + 3600,
    );
    let root_ca = srv_chacha.root_ca_der().to_vec();
    let roots: [&[u8]; 1] = [root_ca.as_slice()];
    let (resp1, cs1) = run_loopback_tls(
        srv_chacha,
        "api.cairn.os",
        TlsVerifyMode::Strict {
            root_cas_der: &roots,
            now_unix_secs: TEST_NOW_UNIX,
        },
    )
    .expect("strict ChaCha20-Poly1305 handshake");
    assert_eq!(cs1, Some(TLS_CHACHA20_POLY1305_SHA256));
    assert_eq!(resp1, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");

    // 2. Strict verification PASS with TLS_AES_128_GCM_SHA256 (0x1301).
    let srv_aes = LoopbackTls13Server::new_configured(
        [0x33; 32],
        [0x6B; 32],
        TLS_AES_128_GCM_SHA256,
        &["*.cairn.os"],
        TEST_NOW_UNIX - 3600,
        TEST_NOW_UNIX + 3600,
    );
    let root_aes = srv_aes.root_ca_der().to_vec();
    let roots_aes: [&[u8]; 1] = [root_aes.as_slice()];
    let (resp2, cs2) = run_loopback_tls(
        srv_aes,
        "secure.cairn.os",
        TlsVerifyMode::Strict {
            root_cas_der: &roots_aes,
            now_unix_secs: TEST_NOW_UNIX,
        },
    )
    .expect("strict AES-128-GCM handshake");
    assert_eq!(cs2, Some(TLS_AES_128_GCM_SHA256));
    assert_eq!(resp2, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");

    // 3. Tampered CertificateVerify signature -> REJECTED with ERR_PERM.
    let mut srv_tampered = LoopbackTls13Server::new([0x44; 32], [0x7C; 32]);
    srv_tampered.tamper_cert_verify_sig = true;
    let root_t = srv_tampered.root_ca_der().to_vec();
    let roots_t: [&[u8]; 1] = [root_t.as_slice()];
    assert_eq!(
        run_loopback_tls(
            srv_tampered,
            "api.cairn.os",
            TlsVerifyMode::Strict {
                root_cas_der: &roots_t,
                now_unix_secs: TEST_NOW_UNIX,
            },
        ),
        Err(errno::ERR_PERM)
    );

    // 4. Wrong hostname -> REJECTED with ERR_PERM.
    let srv_wrong_host = LoopbackTls13Server::new([0x45; 32], [0x7D; 32]);
    let root_wh = srv_wrong_host.root_ca_der().to_vec();
    let roots_wh: [&[u8]; 1] = [root_wh.as_slice()];
    assert_eq!(
        run_loopback_tls(
            srv_wrong_host,
            "evil.example.com",
            TlsVerifyMode::Strict {
                root_cas_der: &roots_wh,
                now_unix_secs: TEST_NOW_UNIX,
            },
        ),
        Err(errno::ERR_PERM)
    );

    // 5. Expired certificate -> REJECTED with ERR_PERM.
    let srv_expired = LoopbackTls13Server::new_configured(
        [0x46; 32],
        [0x7E; 32],
        TLS_AES_128_GCM_SHA256,
        &["api.cairn.os"],
        TEST_NOW_UNIX - 7200,
        TEST_NOW_UNIX - 1,
    );
    let root_exp = srv_expired.root_ca_der().to_vec();
    let roots_exp: [&[u8]; 1] = [root_exp.as_slice()];
    assert_eq!(
        run_loopback_tls(
            srv_expired,
            "api.cairn.os",
            TlsVerifyMode::Strict {
                root_cas_der: &roots_exp,
                now_unix_secs: TEST_NOW_UNIX,
            },
        ),
        Err(errno::ERR_PERM)
    );

    // 6. Untrusted CA -> REJECTED with ERR_PERM.
    let srv_untrusted = LoopbackTls13Server::new([0x47; 32], [0x7F; 32]);
    let other_ca_seed = [0x99u8; 32];
    let other_ca_pk = ed25519_public_key(&other_ca_seed);
    let other_ca_der = test_server::build_ed25519_cert(
        77,
        "Unrelated Root CA",
        "Unrelated Root CA",
        &[],
        &[],
        TEST_NOW_UNIX - 86_400,
        TEST_NOW_UNIX + 86_400,
        true,
        &SubjectPublicKey::Ed25519(other_ca_pk),
        &other_ca_seed,
    );
    let untrusted_roots: [&[u8]; 1] = [other_ca_der.as_slice()];
    assert_eq!(
        run_loopback_tls(
            srv_untrusted,
            "api.cairn.os",
            TlsVerifyMode::Strict {
                root_cas_der: &untrusted_roots,
                now_unix_secs: TEST_NOW_UNIX,
            },
        ),
        Err(errno::ERR_PERM)
    );
}

#[test]
fn tls13_strict_verified_aes256_gcm_sha384_handshake_and_app_data() {
    use test_server::{LoopbackTls13Server, TEST_NOW_UNIX};

    // 1. Full TLS 1.3 handshake + encrypted app data roundtrip with TLS_AES_256_GCM_SHA384 (0x1302).
    let srv_aes256 = LoopbackTls13Server::new_configured(
        [0x61; 32],
        [0x92; 32],
        TLS_AES_256_GCM_SHA384,
        &["*.cairn.os", "cairn.os"],
        TEST_NOW_UNIX - 3600,
        TEST_NOW_UNIX + 3600,
    );
    let root_ca = srv_aes256.root_ca_der().to_vec();
    let roots: [&[u8]; 1] = [root_ca.as_slice()];

    let (resp, negotiated) = run_loopback_tls(
        srv_aes256,
        "sha384.cairn.os",
        TlsVerifyMode::Strict {
            root_cas_der: &roots,
            now_unix_secs: TEST_NOW_UNIX,
        },
    )
    .expect("strict TLS_AES_256_GCM_SHA384 handshake");
    assert_eq!(negotiated, Some(TLS_AES_256_GCM_SHA384));
    assert_eq!(resp, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");

    // 2. Tampered CertificateVerify under TLS_AES_256_GCM_SHA384 -> REJECTED with ERR_PERM.
    let mut srv_bad = LoopbackTls13Server::new_configured(
        [0x62; 32],
        [0x93; 32],
        TLS_AES_256_GCM_SHA384,
        &["*.cairn.os"],
        TEST_NOW_UNIX - 3600,
        TEST_NOW_UNIX + 3600,
    );
    srv_bad.tamper_cert_verify_sig = true;
    let root_bad = srv_bad.root_ca_der().to_vec();
    let roots_bad: [&[u8]; 1] = [root_bad.as_slice()];
    assert_eq!(
        run_loopback_tls(
            srv_bad,
            "sha384.cairn.os",
            TlsVerifyMode::Strict {
                root_cas_der: &roots_bad,
                now_unix_secs: TEST_NOW_UNIX,
            },
        ),
        Err(errno::ERR_PERM)
    );
}

#[test]
fn tls13_certificate_verify_ecdsa_secp384r1_sha384() {
    fn decode_hex(s: &str) -> Vec<u8> {
        let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        let mut out = Vec::with_capacity(clean.len() / 2);
        for pair in clean.chunks_exact(2) {
            let hi = (pair[0] as char).to_digit(16).unwrap() as u8;
            let lo = (pair[1] as char).to_digit(16).unwrap() as u8;
            out.push((hi << 4) | lo);
        }
        out
    }

    let pub_vec = decode_hex(
        "0472ccde33753762245e015da92e48fa028495522dc42356c7e3df51dcf56a5e\
         19de742acd3a19f79af372dc9705f560d857b90511a0406ac137be61b69599ce\
         4c86c1c5310aedcc4ff0b04abc93ae5c63d15e4a0157cf6ae7ba5fac85e7de6662",
    );
    let mut pub97 = [0u8; 97];
    pub97.copy_from_slice(&pub_vec);

    let sig_sha384 = decode_hex(
        "30640230586124211ae08effc2b7c38594de845e99cbd4b40763bc3f5326a30c\
         58ba725261e5d605007b968b8b1e16e133ab9ed502305274a9ab8aba49ccd1ff\
         89b5dbaa6247b6fd7f118815582f319f60404b39d9cc92af63133d1a373f3100\
         7478ac311a05",
    );
    let sig_sha256 = decode_hex(
        "3065023038bcb3028cb1210b18a4324eb6f1a626ac13812d60332b284e57ba9e\
         6fe8347cd0a6b896975654a79e0b04472331c72e023100a83eb65992ba35cc5a\
         aba081f7b132d832028bc34803cc0f45464c708268c329862059de3577656c15\
         70dc1cefa80041",
    );

    let build_cv = |scheme: u16, sig: &[u8]| -> Vec<u8> {
        let mut body = Vec::with_capacity(4 + sig.len());
        body.extend_from_slice(&scheme.to_be_bytes());
        body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
        body.extend_from_slice(sig);
        body
    };

    // 1. P-384 CertificateVerify over SHA-384 transcript (TLS_AES_256_GCM_SHA384).
    let mut client_384 = Tls13Client::new_verified(
        "p384.cairn.os",
        [0x11; 32],
        [0x22; 32],
        &[],
        test_server::TEST_NOW_UNIX,
    );
    client_384.transcript = Transcript::new_for_cipher(TLS_AES_256_GCM_SHA384);
    client_384.transcript.update(b"tls13-p384-test-transcript");
    client_384.verified_leaf_spki = Some(SubjectPublicKey::EcP384(pub97));

    let cv384 = build_cv(SIG_SCHEME_ECDSA_SECP384R1_SHA384, &sig_sha384);
    assert_eq!(client_384.verify_certificate_verify(&cv384), Ok(()));

    // Verify helper tls13_server_cert_verify_input_sha384 matches 146-byte layout.
    let h384 = sha384(b"tls13-p384-test-transcript");
    let input_arr = tls13_server_cert_verify_input_sha384(&h384);
    assert_eq!(input_arr.len(), 146);
    assert_eq!(
        input_arr.as_slice(),
        tls13_server_cert_verify_bytes(&h384).as_slice()
    );

    // Tampered signature must fail with ERR_PERM.
    let mut bad_cv384 = cv384.clone();
    let last = bad_cv384.len() - 1;
    bad_cv384[last] ^= 0x01;
    assert_eq!(
        client_384.verify_certificate_verify(&bad_cv384),
        Err(errno::ERR_PERM)
    );

    // Mismatched scheme (P-256 scheme with P-384 key) must fail with ERR_PERM.
    let wrong_scheme = build_cv(SIG_SCHEME_ECDSA_SECP256R1_SHA256, &sig_sha384);
    assert_eq!(
        client_384.verify_certificate_verify(&wrong_scheme),
        Err(errno::ERR_PERM)
    );

    // 2. P-384 CertificateVerify over SHA-256 transcript (TLS_AES_128_GCM_SHA256).
    let mut client_256 = Tls13Client::new_verified(
        "p384.cairn.os",
        [0x11; 32],
        [0x22; 32],
        &[],
        test_server::TEST_NOW_UNIX,
    );
    client_256.transcript = Transcript::new_for_cipher(TLS_AES_128_GCM_SHA256);
    client_256.transcript.update(b"tls13-p384-test-transcript");
    client_256.verified_leaf_spki = Some(SubjectPublicKey::EcP384(pub97));

    let cv256 = build_cv(SIG_SCHEME_ECDSA_SECP384R1_SHA384, &sig_sha256);
    assert_eq!(client_256.verify_certificate_verify(&cv256), Ok(()));
}

#[test]
fn tls13_hello_retry_request_returns_hello_retry_unsupported() {
    use super::record::{wrap_handshake_msg, wrap_plaintext_record};

    let build_hrr_record = || -> Vec<u8> {
        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&TLS_VERSION_1_2.to_be_bytes());
        sh_body.extend_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
        sh_body.push(0); // session_id len
        sh_body.extend_from_slice(&TLS_AES_128_GCM_SHA256.to_be_bytes());
        sh_body.push(0); // compression
        // Extensions: supported_versions = 0x0304, key_share = selected_group (0x0017 P-256)
        let mut exts = Vec::new();
        exts.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&TLS_VERSION_1_3.to_be_bytes());
        exts.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&0x0017u16.to_be_bytes());
        sh_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        sh_body.extend_from_slice(&exts);

        let sh_msg = wrap_handshake_msg(HS_SERVER_HELLO, &sh_body);
        wrap_plaintext_record(CONTENT_HANDSHAKE, TLS_VERSION_1_2, &sh_msg)
    };

    let hrr = build_hrr_record();

    // 1. Typed API returns Err(TlsError::HelloRetryUnsupported).
    let mut client_typed = Tls13Client::new("hrr.cairn.os", [0x11; 32], [0x22; 32]);
    let _ch = client_typed.build_client_hello();
    assert_eq!(
        client_typed.process_server_bytes_typed(&hrr),
        Err(TlsError::HelloRetryUnsupported)
    );

    // 2. Errno API maps cleanly to ERR_NOSYS and records last_error() == HelloRetryUnsupported.
    let mut client_errno = Tls13Client::new("hrr.cairn.os", [0x11; 32], [0x22; 32]);
    let _ch = client_errno.build_client_hello();
    assert_eq!(
        client_errno.process_server_bytes(&hrr),
        Err(errno::ERR_NOSYS)
    );
    assert_eq!(
        client_errno.last_error(),
        Some(TlsError::HelloRetryUnsupported)
    );
}

#[test]
fn tls13_post_handshake_key_update_rotation_both_directions() {
    use test_server::{LoopbackTls13Server, TEST_NOW_UNIX};

    for cipher in [TLS_CHACHA20_POLY1305_SHA256, TLS_AES_256_GCM_SHA384] {
        let mut srv = LoopbackTls13Server::new_configured(
            [0x51; 32],
            [0x82; 32],
            cipher,
            &["ku.cairn.os"],
            TEST_NOW_UNIX - 3600,
            TEST_NOW_UNIX + 3600,
        );
        let root_ca = srv.root_ca_der().to_vec();
        let roots: [&[u8]; 1] = [root_ca.as_slice()];

        let mut client = Tls13Client::new_verified(
            "ku.cairn.os",
            [0x12; 32],
            [0x34; 32],
            &roots,
            TEST_NOW_UNIX,
        );

        // Complete TLS 1.3 handshake.
        let ch = client.build_client_hello();
        let flight = srv.handle_client_hello(&ch).expect("server hello flight");
        let client_fin = client
            .process_server_bytes(&flight)
            .expect("client process flight")
            .expect("client finished");
        let _ = srv
            .handle_client_bytes(&client_fin)
            .expect("server process client finished");
        assert!(client.is_established());
        assert!(srv.handshake_done);

        // 1. Exchange app data BEFORE key update (gen 0).
        let c_msg0 = client.encrypt_app_data(b"ping-gen0").expect("enc gen0");
        assert_eq!(
            srv.handle_client_bytes(&c_msg0).expect("srv dec gen0"),
            b"ping-gen0"
        );
        let s_msg0 = srv.encrypt_app_data(b"pong-gen0").expect("srv enc gen0");
        let (pt0, closed0) = client.process_app_bytes(&s_msg0).expect("cli dec gen0");
        assert_eq!(pt0, b"pong-gen0");
        assert!(!closed0);

        // 2. Server initiates KeyUpdate(update_requested = 1) coalesced with gen-1 server app data!
        let mut wire_ku1 = srv.send_key_update(1).expect("srv key update 1");
        wire_ku1.extend_from_slice(&srv.encrypt_app_data(b"pong-gen1").expect("srv enc gen1"));

        let (pt1, closed1) = client
            .process_app_bytes(&wire_ku1)
            .expect("cli handles KeyUpdate(1) + gen1 data");
        assert_eq!(pt1, b"pong-gen1");
        assert!(!closed1);

        // Client queued KeyUpdate(update_not_requested = 0) under gen-0 client keys AND rotated
        // client TX keys to gen-1. Send both the pending KeyUpdate and gen-1 client app data!
        let pending_ku = client.take_pending_tx();
        assert!(!pending_ku.is_empty());
        let mut c_wire1 = pending_ku;
        c_wire1.extend_from_slice(&client.encrypt_app_data(b"ping-gen1").expect("cli enc gen1"));
        assert_eq!(
            srv.handle_client_bytes(&c_wire1)
                .expect("srv handles client KeyUpdate(0) + gen1 data"),
            b"ping-gen1"
        );
        assert_eq!(srv.client_key_updates_received, 1);

        // 3. Server initiates KeyUpdate(update_not_requested = 0): rotates server->client only!
        let mut wire_ku0 = srv.send_key_update(0).expect("srv key update 0");
        wire_ku0.extend_from_slice(&srv.encrypt_app_data(b"pong-gen2").expect("srv enc gen2"));
        let (pt2, closed2) = client
            .process_app_bytes(&wire_ku0)
            .expect("cli handles KeyUpdate(0) + gen2 data");
        assert_eq!(pt2, b"pong-gen2");
        assert!(!closed2);
        assert!(client.take_pending_tx().is_empty());

        // Client still sends under gen-1 keys (no client KeyUpdate requested), server still decrypts!
        let c_msg2 = client
            .encrypt_app_data(b"still-gen1")
            .expect("cli enc still-gen1");
        assert_eq!(
            srv.handle_client_bytes(&c_msg2)
                .expect("srv dec still-gen1"),
            b"still-gen1"
        );
        assert_eq!(srv.client_key_updates_received, 1);

        // 4. Invalid KeyUpdate request_update value (2) MUST be rejected!
        let bad_ku = srv.send_key_update(2).expect("srv encode bad ku");
        assert_eq!(client.process_app_bytes(&bad_ku), Err(errno::ERR_INVAL));
    }
}

#[test]
fn tls13_drop_zeroizes_secret_key_material() {
    use core::mem::MaybeUninit;

    // 1. TlsSecret::drop scrubs secret bytes.
    let mut secret_slot = MaybeUninit::new(TlsSecret::Sha256([0xA5; 32]));
    unsafe {
        core::ptr::drop_in_place(secret_slot.as_mut_ptr());
        let raw_ptr = secret_slot.as_ptr() as *const u8;
        let mut non_zero = 0usize;
        for i in 0..core::mem::size_of::<TlsSecret>() {
            if core::ptr::read_volatile(raw_ptr.add(i)) == 0xA5 {
                non_zero += 1;
            }
        }
        assert_eq!(non_zero, 0, "TlsSecret bytes must be zeroized on Drop");
    }

    // 2. TrafficKeys::drop scrubs key & IV bytes.
    let s = TlsSecret::Sha256([0x5A; 32]);
    let tk = TrafficKeys::from_traffic_secret(TLS_CHACHA20_POLY1305_SHA256, &s);
    let mut tk_slot = MaybeUninit::new(tk);
    unsafe {
        let raw_before: Vec<u8> = (0..core::mem::size_of::<TrafficKeys>())
            .map(|i| core::ptr::read_volatile((tk_slot.as_ptr() as *const u8).add(i)))
            .collect();
        assert!(raw_before.iter().any(|&b| b != 0));

        core::ptr::drop_in_place(tk_slot.as_mut_ptr());
        let raw_after: Vec<u8> = (0..core::mem::size_of::<TrafficKeys>())
            .map(|i| core::ptr::read_volatile((tk_slot.as_ptr() as *const u8).add(i)))
            .collect();
        // Only the 2-byte cipher_suite field (0x1303) remains non-zero; key, iv, seq are zeroed.
        let nonzero_count = raw_after.iter().filter(|&&b| b != 0).count();
        assert!(
            nonzero_count <= 2,
            "TrafficKeys key/iv/seq must be zeroized on Drop (remaining nonzero bytes: {nonzero_count})"
        );
    }
}

#[test]
fn cert_gen_self_signed_ed25519_passes_strict_x509_parser_and_signature_verify() {
    use cairn_crypto::x509::{
        KEY_USAGE_DIGITAL_SIGNATURE, KEY_USAGE_KEY_CERT_SIGN, SignatureAlgorithm, X509Certificate,
        verify_cert_chain_detailed,
    };

    let seed = [0x42u8; 32];
    let pk = ed25519_public_key(&seed);
    let now = test_server::TEST_NOW_UNIX;
    let not_before = now - 3600;
    let not_after = now + 86_400 * 365;

    // 1. Default server self-signed leaf certificate (CA=false, digitalSignature, serverAuth,
    //    SAN: localhost, cairn.local, 127.0.0.1).
    let der = generate_default_self_signed_ed25519_cert(
        &seed,
        "cairn.local",
        0x8001_0203_0405_0607, // MSB set: exercises canonical DER 0x00 integer prefix
        not_before,
        not_after,
    );

    let parsed = X509Certificate::parse_der(&der).expect("strict X.509 parse must succeed");
    assert_eq!(parsed.version, 2); // v3
    assert_eq!(parsed.sig_alg, SignatureAlgorithm::Ed25519);
    assert_eq!(parsed.spki, SubjectPublicKey::Ed25519(pk));
    assert_eq!(parsed.issuer_der, parsed.subject_der);
    assert_eq!(parsed.subject_cn, Some("cairn.local"));
    assert!(!parsed.is_ca);
    assert_eq!(parsed.key_usage, Some(KEY_USAGE_DIGITAL_SIGNATURE));
    assert!(parsed.has_key_usage(KEY_USAGE_DIGITAL_SIGNATURE));
    assert!(parsed.allows_server_auth());
    assert!(parsed.is_valid_at(now));
    assert!(!parsed.is_valid_at(not_before - 1));
    assert!(!parsed.is_valid_at(not_after + 1));
    assert!(parsed.matches_hostname("cairn.local"));
    assert!(parsed.matches_hostname("localhost"));
    assert!(parsed.matches_hostname("127.0.0.1"));
    assert!(!parsed.matches_hostname("evil.example"));
    assert_eq!(parsed.verify_signature(&parsed.spki), Ok(()));

    // Flipping a signature byte must fail cryptographic verification.
    let mut bad_der = der.clone();
    let last = bad_der.len() - 1;
    bad_der[last] ^= 0x01;
    let bad_parsed = X509Certificate::parse_der(&bad_der).expect("DER structure still valid");
    assert_eq!(
        bad_parsed.verify_signature(&bad_parsed.spki),
        Err(errno::ERR_PERM)
    );

    // 2. Zero serial is normalized to positive 1 (RFC 5280 §4.1.2.2) and post-2050 GeneralizedTime works.
    let future_params = SelfSignedCertParams {
        common_name: "localhost",
        serial: &[0, 0, 0],
        not_before_unix: now,
        not_after_unix: 2_556_144_000, // 2051-01-01 00:00:00 UTC -> GeneralizedTime
        san_dns: &["localhost"],
        san_ips: &[[127, 0, 0, 1]],
        is_ca: true,
    };
    let ca_der = generate_self_signed_ed25519_cert(&seed, &future_params);
    let ca_cert = X509Certificate::parse_der(&ca_der).expect("CA cert parses cleanly");
    assert!(ca_cert.is_ca);
    assert_eq!(
        ca_cert.key_usage,
        Some(KEY_USAGE_DIGITAL_SIGNATURE | KEY_USAGE_KEY_CERT_SIGN)
    );
    assert_eq!(ca_cert.serial, &[1]);
    assert_eq!(ca_cert.verify_signature(&ca_cert.spki), Ok(()));
    let chain = [ca_der.as_slice()];
    let roots = [ca_der.as_slice()];
    assert!(verify_cert_chain_detailed(&chain, &roots, "localhost", now).is_ok());
    assert!(verify_cert_chain_detailed(&chain, &roots, "127.0.0.1", now).is_ok());
}

#[test]
fn tls13_client_server_all_cipher_suites_and_large_bidirectional_streaming() {
    use alloc::vec;

    let now = test_server::TEST_NOW_UNIX;
    let seed = [0x57u8; 32];
    let leaf_cert = generate_default_self_signed_ed25519_cert(
        &seed,
        "cairn.local",
        42,
        now - 3600,
        now + 86_400,
    );

    // Also test a self-signed CA=true cert under TlsVerifyMode::Strict.
    let mut ca_params =
        SelfSignedCertParams::for_server("cairn.local", &[0x09], now - 3600, now + 86_400);
    ca_params.is_ca = true;
    let ca_cert = generate_self_signed_ed25519_cert(&seed, &ca_params);

    for (idx, cipher) in [
        TLS_CHACHA20_POLY1305_SHA256,
        TLS_AES_256_GCM_SHA384,
        TLS_AES_128_GCM_SHA256,
    ]
    .into_iter()
    .enumerate()
    {
        let use_strict_root = idx == 1;
        let cert = if use_strict_root {
            ca_cert.clone()
        } else {
            leaf_cert.clone()
        };

        let mut server = Tls13Server::new(
            Ed25519Signer::new(seed),
            vec![cert.clone()],
            [0x31u8.wrapping_add(idx as u8); 32],
            [0x61u8.wrapping_add(idx as u8); 32],
        )
        .with_cipher_suites(&[cipher]);

        let roots = [cert.as_slice()];
        let verify_mode = if use_strict_root {
            TlsVerifyMode::Strict {
                root_cas_der: &roots,
                now_unix_secs: now,
            }
        } else {
            TlsVerifyMode::PinnedCert {
                cert_der: &cert,
                now_unix_secs: now,
            }
        };

        let mut client = Tls13Client::new_with_mode(
            "cairn.local",
            [0x11u8.wrapping_add(idx as u8); 32],
            [0x91u8.wrapping_add(idx as u8); 32],
            verify_mode,
        );

        // 1. ClientHello delivered in small fragments to exercise wire reassembly.
        let ch = client.build_client_hello();
        let mut srv_flight = Vec::new();
        for chunk in ch.chunks(23) {
            let step = server
                .process_client_bytes(chunk)
                .expect("server process ClientHello chunk");
            srv_flight.extend_from_slice(&step.tx_records);
            assert!(step.app_data.is_empty());
            assert!(!step.closed);
        }
        assert!(!srv_flight.is_empty());
        assert_eq!(server.state(), TlsServerState::AwaitingClientFinished);
        assert_eq!(server.cipher_suite(), Some(cipher));
        assert_eq!(server.client_sni(), Some("cairn.local"));

        // 2. Server flight delivered in 31-byte fragments -> client verifies cert & produces Finished.
        let mut client_fin = None;
        for chunk in srv_flight.chunks(31) {
            if let Some(fin) = client
                .process_server_bytes(chunk)
                .expect("client process server flight")
            {
                client_fin = Some(fin);
            }
        }
        let client_fin = client_fin.expect("client Finished");
        assert!(client.is_established());
        assert_eq!(client.cipher_suite(), Some(cipher));

        // 3. Inject a legacy RFC 8446 §D.4 ChangeCipherSpec BEFORE client Finished AND coalesce
        //    an initial >32 KiB client payload (40 KiB across 3 TLS records) in the same burst!
        let client_payload: Vec<u8> = (0..40_000usize)
            .map(|i| ((i * 37 + idx * 13) & 0xFF) as u8)
            .collect();
        let enc_cli_app = client
            .encrypt_app_data(&client_payload)
            .expect("client encrypt 40 KiB");

        let mut burst = Vec::new();
        burst.extend_from_slice(&[CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);
        burst.extend_from_slice(&client_fin);
        burst.extend_from_slice(&enc_cli_app);

        let mut srv_received = Vec::new();
        for chunk in burst.chunks(137) {
            let step = server
                .process_client_bytes(chunk)
                .expect("server process CCS + Finished + 40 KiB");
            assert!(step.tx_records.is_empty());
            assert!(!step.closed);
            srv_received.extend_from_slice(&step.app_data);
        }
        assert!(server.is_established());
        assert_eq!(srv_received, client_payload);

        // 4. Server -> Client >32 KiB streaming response (48 KiB across 3 TLS records) + close_notify!
        let server_payload: Vec<u8> = (0..48_000usize)
            .map(|i| ((i * 53 + idx * 29) & 0xFF) as u8)
            .collect();
        let mut srv_wire = server
            .encrypt_app_data(&server_payload)
            .expect("server encrypt 48 KiB");
        srv_wire.extend_from_slice(&server.build_close_notify().expect("server close_notify"));
        assert_eq!(server.state(), TlsServerState::Closed);

        let mut cli_received = Vec::new();
        let mut cli_saw_close = false;
        for chunk in srv_wire.chunks(251) {
            let (pt, closed) = client
                .process_app_bytes(chunk)
                .expect("client decrypt 48 KiB + close_notify");
            cli_received.extend_from_slice(&pt);
            if closed {
                cli_saw_close = true;
            }
        }
        assert_eq!(cli_received, server_payload);
        assert!(cli_saw_close);
        assert_eq!(client.state(), TlsState::Closed);
    }
}

#[test]
fn tls13_server_rejects_tampered_finished_mac_and_tampered_ciphertext() {
    use alloc::vec;

    let now = test_server::TEST_NOW_UNIX;
    let seed = [0x68u8; 32];
    let cert = generate_default_self_signed_ed25519_cert(
        &seed,
        "localhost",
        7,
        now - 3600,
        now + 86_400,
    );

    // 1. Tampered Client Finished (corrupted ciphertext/MAC) -> DecryptFailed.
    {
        let mut server =
            Tls13Server::new(Ed25519Signer::new(seed), vec![cert.clone()], [0x21; 32], [0x31; 32]);
        let mut client = Tls13Client::new_pinned("localhost", [0x11; 32], [0x41; 32], &cert, now);

        let ch = client.build_client_hello();
        let flight = server
            .process_client_bytes_typed(&ch)
            .expect("ClientHello")
            .tx_records;
        let mut client_fin = client
            .process_server_bytes(&flight)
            .expect("server flight")
            .expect("client finished");

        // Flip a byte inside the encrypted Finished record.
        let idx = client_fin.len() - 5;
        client_fin[idx] ^= 0x80;

        assert_eq!(
            server.process_client_bytes_typed(&client_fin),
            Err(TlsError::DecryptFailed)
        );
        assert!(!server.is_established());
    }

    // 2. Wrong Client Finished verify_data encrypted validly under client_hs_traffic -> DecryptFailed.
    {
        let mut server =
            Tls13Server::new(Ed25519Signer::new(seed), vec![cert.clone()], [0x22; 32], [0x32; 32]);
        let mut client = Tls13Client::new_pinned("localhost", [0x12; 32], [0x42; 32], &cert, now);

        let ch = client.build_client_hello();
        let flight = server
            .process_client_bytes_typed(&ch)
            .expect("ClientHello")
            .tx_records;
        let _ = client
            .process_server_bytes(&flight)
            .expect("server flight")
            .expect("client finished");

        // Forge a validly-AEAD-encrypted Finished with an all-zero verify_data using the real
        // derived client handshake traffic secret so AEAD passes and Finished HMAC catches it.
        let mut real_hs_tx = TrafficKeys::from_traffic_secret(
            TLS_CHACHA20_POLY1305_SHA256,
            server.client_hs_traffic(),
        );
        let mut wrong_fin = vec![HS_FINISHED, 0, 0, 32];
        wrong_fin.extend_from_slice(&[0u8; 32]);
        let forged = real_hs_tx
            .encrypt_record(CONTENT_HANDSHAKE, &wrong_fin)
            .expect("encrypt forged");
        assert_eq!(
            server.process_client_bytes_typed(&forged),
            Err(TlsError::DecryptFailed)
        );
        assert!(!server.is_established());
    }

    // 3. Tampered ApplicationData ciphertext after establishment -> DecryptFailed.
    {
        let mut server =
            Tls13Server::new(Ed25519Signer::new(seed), vec![cert.clone()], [0x23; 32], [0x33; 32]);
        let mut client = Tls13Client::new_pinned("localhost", [0x13; 32], [0x43; 32], &cert, now);

        let ch = client.build_client_hello();
        let flight = server
            .process_client_bytes_typed(&ch)
            .expect("ClientHello")
            .tx_records;
        let client_fin = client
            .process_server_bytes(&flight)
            .expect("server flight")
            .expect("client finished");
        server
            .process_client_bytes_typed(&client_fin)
            .expect("ClientFinished");
        assert!(server.is_established());

        let mut enc_app = client
            .encrypt_app_data(b"GET /secret HTTP/1.1\r\n\r\n")
            .expect("encrypt app");
        let last = enc_app.len() - 1;
        enc_app[last] ^= 0x01; // corrupt AEAD tag
        assert_eq!(
            server.process_client_bytes_typed(&enc_app),
            Err(TlsError::DecryptFailed)
        );
    }
}

#[test]
fn tls13_server_pluggable_signer_and_drop_zeroization() {
    use alloc::vec;
    use core::cell::Cell;
    use core::mem::MaybeUninit;

    struct OracleSigner {
        seed: [u8; 32],
        calls: Cell<usize>,
        fail: bool,
    }

    impl TlsSigner for OracleSigner {
        fn algorithm(&self) -> u16 {
            SIG_SCHEME_ED25519
        }
        fn sign(&self, transcript_input: &[u8]) -> Result<Vec<u8>, i64> {
            self.calls.set(self.calls.get() + 1);
            if self.fail {
                return Err(errno::ERR_PERM);
            }
            Ok(ed25519_sign(&self.seed, transcript_input).to_vec())
        }
    }

    let now = test_server::TEST_NOW_UNIX;
    let seed = [0x79u8; 32];
    let cert = generate_default_self_signed_ed25519_cert(
        &seed,
        "127.0.0.1",
        99,
        now - 3600,
        now + 86_400,
    );

    // 1. Custom oracle signer succeeds end-to-end (including IP literal pinned verification!).
    let oracle = OracleSigner {
        seed,
        calls: Cell::new(0),
        fail: false,
    };
    let mut server = Tls13Server::new(&oracle, vec![cert.clone()], [0x51; 32], [0x62; 32]);
    let mut client = Tls13Client::new_pinned("127.0.0.1", [0x14; 32], [0x24; 32], &cert, now);

    let ch = client.build_client_hello();
    let flight = server
        .process_client_bytes_typed(&ch)
        .expect("oracle ClientHello")
        .tx_records;
    assert_eq!(oracle.calls.get(), 1);
    let client_fin = client
        .process_server_bytes(&flight)
        .expect("client verifies oracle sig")
        .expect("client finished");
    server
        .process_client_bytes_typed(&client_fin)
        .expect("server verifies client finished");
    assert!(server.is_established());

    // 2. Failing oracle signer aborts handshake cleanly.
    let bad_oracle = OracleSigner {
        seed,
        calls: Cell::new(0),
        fail: true,
    };
    let mut bad_server = Tls13Server::new(&bad_oracle, vec![cert], [0x52; 32], [0x63; 32]);
    let mut client2 = Tls13Client::new("127.0.0.1", [0x15; 32], [0x25; 32]);
    let ch2 = client2.build_client_hello();
    assert_eq!(
        bad_server.process_client_bytes_typed(&ch2),
        Err(TlsError::CertificateVerifyFailed)
    );

    // 3. Ed25519Signer::drop scrubs seed bytes via volatile writes.
    let mut signer_slot = MaybeUninit::new(Ed25519Signer::new([0xCC; 32]));
    unsafe {
        core::ptr::drop_in_place(signer_slot.as_mut_ptr());
        let raw_ptr = signer_slot.as_ptr() as *const u8;
        for i in 0..core::mem::size_of::<Ed25519Signer>() {
            assert_eq!(
                core::ptr::read_volatile(raw_ptr.add(i)),
                0,
                "Ed25519Signer seed byte {i} must be zeroized on Drop"
            );
        }
    }
}
