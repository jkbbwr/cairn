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
