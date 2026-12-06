//! Stage 0 (`SIMULATED`) deterministic verification suite for `aegis-wire-fec`.

#[cfg(any(feature = "alloc", feature = "raptorq-fec"))]
use aegis_wire_fec::GilbertElliottChannel;
#[cfg(feature = "std")]
use aegis_wire_fec::{AEGIS_NOISE_IK_PATTERN, AEGIS_NOISE_XX_PATTERN};
use aegis_wire_fec::{
    AegisNoiseHandshake, AipKind, AuditConsensusVerdictFrame, AuditVerdictStatus, AuditVoteFrame,
    CompactHandle, CompactMetricDelta, CompactTaskFrame, DeterministicRng, HandleKind,
    HeartbeatFrame, ReplayWindow64, SMS_BINARY_MAX_BYTES, SMS_GSM7_MAX_SEPTETS, SeededNoiseEntropy,
    StaticKeypair, TaskStatus, TeamBoardDeltaFrame, TeamBoardDeltaTask, WireError,
    gsm7_base85_decode, gsm7_base85_encode, gsm7_septet_count, is_gsm7_basic_septet,
    lora_time_on_air_us, open_and_verify_audit_verdict, open_and_verify_audit_vote,
    resource_hash_u64, rs_decode_in_place, rs_encode, rs_erasure_encode_shards,
    rs_erasure_reconstruct_shards, short_id_u16, short_id_u32, sign_and_seal_audit_verdict,
    sign_and_seal_audit_vote,
};
#[cfg(feature = "alloc")]
use aegis_wire_fec::{FountainBlockCodec, FullEnvelopeRecord};
#[cfg(feature = "raptorq-fec")]
use aegis_wire_fec::{decode_raptorq, encode_raptorq};
use ed25519_dalek::SigningKey;
use heapless::Vec as HVec;
use proptest::prelude::*;

#[cfg(feature = "std")]
fn decode_hex(hex_str: &str) -> Vec<u8> {
    assert!(hex_str.len().is_multiple_of(2));
    (0..hex_str.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex_str[i..i + 2], 16).unwrap())
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn establish_ik_sessions(
    seed_i: [u8; 32],
    seed_r: [u8; 32],
    session_short_id: u32,
) -> (
    aegis_wire_fec::AegisNoiseSession,
    aegis_wire_fec::AegisNoiseSession,
    StaticKeypair,
    StaticKeypair,
) {
    let kp_i = StaticKeypair::generate(SeededNoiseEntropy::new(seed_i)).unwrap();
    let kp_r = StaticKeypair::generate(SeededNoiseEntropy::new(seed_r)).unwrap();
    let prologue = b"aegis-rf-v2";

    let mut hs_i = AegisNoiseHandshake::initiate_ik(
        SeededNoiseEntropy::new([0xA1; 32]),
        &kp_i.private,
        &kp_r.public,
        prologue,
        session_short_id,
    )
    .unwrap();
    let mut hs_r = AegisNoiseHandshake::respond_ik(
        SeededNoiseEntropy::new([0xB2; 32]),
        &kp_r.private,
        prologue,
        session_short_id,
    )
    .unwrap();

    let mut msg1 = [0u8; 256];
    let n1 = hs_i.write_flight(b"", &mut msg1).unwrap();
    let mut out1 = [0u8; 256];
    hs_r.read_flight(&msg1[..n1], &mut out1).unwrap();

    let mut msg2 = [0u8; 256];
    let n2 = hs_r.write_flight(b"", &mut msg2).unwrap();
    let mut out2 = [0u8; 256];
    hs_i.read_flight(&msg2[..n2], &mut out2).unwrap();

    assert!(hs_i.is_finished() && hs_r.is_finished());
    assert_eq!(hs_r.remote_static(), Some(kp_i.public));
    assert_eq!(hs_i.remote_static(), Some(kp_r.public));
    (
        hs_i.into_session().unwrap(),
        hs_r.into_session().unwrap(),
        kp_i,
        kp_r,
    )
}

#[test]
fn handles_cover_all_six_kinds_and_reject_malformed() {
    let kinds = [
        (HandleKind::Sym, "@sym:"),
        (HandleKind::Ev, "@ev:"),
        (HandleKind::Fold, "@fold:"),
        (HandleKind::Obl, "@obl:"),
        (HandleKind::Art, "@art:"),
        (HandleKind::Patch, "@patch:"),
    ];
    for (kind, prefix) in kinds {
        for raw_len in [4usize, 12, 16, 32] {
            let raw: Vec<u8> = (0..raw_len)
                .map(|i| (i as u8).wrapping_mul(17).wrapping_add(kind as u8))
                .collect();
            let text = format!("{prefix}{}", encode_hex(&raw));
            let parsed = CompactHandle::from_str_handle(&text).expect("valid handle must parse");
            assert_eq!(parsed.kind, kind);
            assert_eq!(parsed.raw_bytes(), raw.as_slice());
            #[cfg(feature = "alloc")]
            assert_eq!(parsed.to_string_handle(), text);

            let mut buf = [0u8; 64];
            let enc_len = parsed.encode(&mut buf).unwrap();
            assert_eq!(enc_len, 1 + raw_len);
            let (decoded, consumed) = CompactHandle::decode(&buf[..enc_len]).unwrap();
            assert_eq!(consumed, enc_len);
            assert_eq!(decoded, parsed);
        }
    }

    for bad in [
        "",
        "sym:01234567",
        "@unknown:01234567",
        "@sym:012345",                          // 6 hex (< 8)
        "@sym:012345678",                       // odd hex length
        "@sym:01234567ABCDEF01",                // uppercase hex
        &format!("@patch:{}", "ab".repeat(33)), // 66 hex (> 64)
        "@art:0123456z",
    ] {
        assert_eq!(
            CompactHandle::from_str_handle(bad),
            Err(WireError::InvalidHandle)
        );
    }
}

#[test]
fn wire_budget_ceilings_match_specification() {
    let (mut sess_i, mut sess_r, _, _) = establish_ik_sessions([1u8; 32], [2u8; 32], 0xAE15_0001);

    // 1. Heartbeat: 15 B plaintext -> 41 B Noise -> 51 B w/ RS(51, 41)
    let hb = HeartbeatFrame {
        status: TaskStatus::InProgress,
        run_short_id: short_id_u32("run-01"),
        agent_short_id: short_id_u16("agent-alpha"),
        task_id: 7,
        since_seq: 42,
        goal_revision: 1,
        goal_round: 3,
        lease_fence: 2,
        ttl_deciseconds_bucket: 60,
    };
    let mut pt = [0u8; 256];
    let hb_pt_len = hb.encode(&mut pt).unwrap();
    assert_eq!(hb_pt_len, 15);
    let mut wire = [0u8; 256];
    let hb_noise_len = sess_i.seal_frame(0, &pt[..hb_pt_len], &mut wire).unwrap();
    assert_eq!(hb_noise_len, 41);
    let mut rs_hb = [0u8; 64];
    let hb_fec_len = rs_encode(&wire[..hb_noise_len], 10, &mut rs_hb).unwrap();
    assert_eq!(hb_fec_len, 51);
    let mut dec_pt = [0u8; 256];
    let (_flags, dec_len) = sess_r
        .open_frame(&wire[..hb_noise_len], &mut dec_pt)
        .unwrap();
    assert_eq!(HeartbeatFrame::decode(&dec_pt[..dec_len]).unwrap(), hb);

    // 2. Task Delegation (2x 12B handles, 1 res hash, 1 metric): <= 54 B plaintext -> <= 80 B Noise -> <= 100 B w/ RS(100,80)
    let mut handles = HVec::new();
    handles
        .push(CompactHandle::from_str_handle("@sym:0123456789abcdef01234567").unwrap())
        .unwrap();
    handles
        .push(CompactHandle::from_str_handle("@ev:fedcba9876543210fedcba98").unwrap())
        .unwrap();
    let mut res = HVec::new();
    res.push(resource_hash_u64("file:core/rust/src/connections.rs"))
        .unwrap();
    let mut metrics = HVec::new();
    metrics
        .push(CompactMetricDelta {
            metric_id: 1,
            delta: 12,
        })
        .unwrap();

    let task = CompactTaskFrame {
        aip_kind: AipKind::TaskClaim,
        status: TaskStatus::InProgress,
        run_short_id: short_id_u32("run-01"),
        sender_short_id: short_id_u16("coord"),
        recipient_short_id: short_id_u16("worker-1"),
        task_id: 5,
        delta_seq: 11,
        goal_revision: 1,
        goal_round: 2,
        handles,
        resource_hashes: res,
        metric_deltas: metrics,
    };
    let task_pt_len = task.encode(&mut pt).unwrap();
    assert!(task_pt_len <= 54, "plaintext len {task_pt_len} > 54");
    let task_noise_len = sess_i.seal_frame(0, &pt[..task_pt_len], &mut wire).unwrap();
    assert!(task_noise_len <= 80, "Noise len {task_noise_len} > 80");
    let mut rs_task = [0u8; 128];
    let task_fec_len = rs_encode(&wire[..task_noise_len], 20, &mut rs_task).unwrap();
    assert!(task_fec_len <= 100, "RS len {task_fec_len} > 100");
    let (_, dec_len) = sess_r
        .open_frame(&wire[..task_noise_len], &mut dec_pt)
        .unwrap();
    assert_eq!(CompactTaskFrame::decode(&dec_pt[..dec_len]).unwrap(), task);

    // Fits inside 1 GSM-7 SMS (<= 160 septets)!
    let mut sms_text = [0u8; 256];
    let sms_len = gsm7_base85_encode(&rs_task[..task_fec_len], &mut sms_text).unwrap();
    assert!(
        sms_len <= SMS_GSM7_MAX_SEPTETS,
        "GSM-7 septets {sms_len} > 160"
    );
    assert_eq!(gsm7_septet_count(&sms_text[..sms_len]).unwrap(), sms_len);

    // 3. TeamBoardDelta (1 changed task): <= 50 B plaintext -> <= 76 B Noise
    let mut dt_handles = HVec::new();
    dt_handles
        .push(CompactHandle::from_str_handle("@patch:aabbccddeeff001122334455").unwrap())
        .unwrap();
    dt_handles
        .push(CompactHandle::from_str_handle("@art:11223344556677889900aabb").unwrap())
        .unwrap();
    let mut dt_res = HVec::new();
    dt_res.push(resource_hash_u64("path:core/rust")).unwrap();
    let mut tasks = HVec::new();
    tasks
        .push(TeamBoardDeltaTask {
            task_id: 5,
            status: TaskStatus::Completed,
            lease_fence_token: 3,
            owner_short_id: short_id_u16("worker-1"),
            updated_seq: 12,
            blocked_by: HVec::new(),
            blocks: HVec::new(),
            handles: dt_handles,
            resource_hashes: dt_res,
        })
        .unwrap();
    let delta = TeamBoardDeltaFrame {
        latest_seq: 12,
        oldest_retained_seq: 1,
        resync_required: false,
        changed_tasks: tasks,
    };
    let delta_pt_len = delta.encode(&mut pt).unwrap();
    assert!(
        delta_pt_len <= 50,
        "TeamBoardDelta plaintext {delta_pt_len} > 50"
    );
    let delta_noise_len = sess_i
        .seal_frame(0, &pt[..delta_pt_len], &mut wire)
        .unwrap();
    assert!(
        delta_noise_len <= 76,
        "TeamBoardDelta Noise {delta_noise_len} > 76"
    );
    let (_, dec_len) = sess_r
        .open_frame(&wire[..delta_noise_len], &mut dec_pt)
        .unwrap();
    assert_eq!(
        TeamBoardDeltaFrame::decode(&dec_pt[..dec_len]).unwrap(),
        delta
    );

    // 4. Non-repudiable Ed25519 + Noise AuditVote (129 B) & AuditConsensusVerdict (128 B)
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let mut rcpts = HVec::new();
    rcpts.push([0xAA, 0xBB, 0xCC, 0xDD]).unwrap();
    let vote = AuditVoteFrame {
        approved: true,
        auditor_short_id: short_id_u16("auditor-1"),
        submission_digest: [0x55u8; 32],
        verified_receipt_hashes: rcpts,
        findings: HVec::new(),
    };
    let vote_len = sign_and_seal_audit_vote(&mut sess_i, &signing_key, &vote, &mut wire).unwrap();
    assert_eq!(vote_len, 129);
    assert!(vote_len <= SMS_BINARY_MAX_BYTES);
    assert_eq!(
        open_and_verify_audit_vote(&mut sess_r, &verifying_key, &wire[..vote_len]).unwrap(),
        vote
    );

    let verdict = AuditConsensusVerdictFrame {
        status: AuditVerdictStatus::QuorumAdmitted,
        admitted: true,
        total_auditors: 3,
        required_quorum: 3,
        approved_votes: 3,
        veto_count: 0,
        missing_obligations_count: 0,
        ledger_digest: [0x99u8; 32],
    };
    let verdict_len =
        sign_and_seal_audit_verdict(&mut sess_i, &signing_key, &verdict, &mut wire).unwrap();
    assert_eq!(verdict_len, 128);
    assert!(verdict_len <= SMS_BINARY_MAX_BYTES);
    assert_eq!(
        open_and_verify_audit_verdict(&mut sess_r, &verifying_key, &wire[..verdict_len]).unwrap(),
        verdict
    );
}

#[cfg(feature = "std")]
#[test]
fn official_noise_ik_and_xx_kat_vectors_match_cacophony() {
    // Official cacophony.txt Noise_IK_25519_ChaChaPoly_BLAKE2s KAT (lines 5505-5523)
    let ik_params: snow::params::NoiseParams = AEGIS_NOISE_IK_PATTERN.parse().unwrap();
    let init_prologue = decode_hex("4a6f686e2047616c74");
    let init_static =
        decode_hex("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1");
    let init_ephemeral =
        decode_hex("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a");
    let init_remote_static =
        decode_hex("31e0303fd6418d2f8c0e78b91f22e8caed0fbe48656dcf4767e4834f701b8f62");
    let resp_static =
        decode_hex("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893");
    let resp_ephemeral =
        decode_hex("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b");

    let mut hs_i = snow::Builder::with_resolver(
        ik_params.clone(),
        aegis_wire_fec::bridged_crypto_resolver(aegis_wire_fec::OsNoiseEntropy),
    )
    .local_private_key(&init_static)
    .unwrap()
    .remote_public_key(&init_remote_static)
    .unwrap()
    .fixed_ephemeral_key_for_testing_only(&init_ephemeral)
    .prologue(&init_prologue)
    .unwrap()
    .build_initiator()
    .unwrap();
    let mut hs_r = snow::Builder::with_resolver(
        ik_params,
        aegis_wire_fec::bridged_crypto_resolver(aegis_wire_fec::OsNoiseEntropy),
    )
    .local_private_key(&resp_static)
    .unwrap()
    .fixed_ephemeral_key_for_testing_only(&resp_ephemeral)
    .prologue(&init_prologue)
    .unwrap()
    .build_responder()
    .unwrap();

    let p1 = decode_hex("4c756477696720766f6e204d69736573");
    let c1_expected = decode_hex(
        "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79440b03ddc7aac5123d06a1b23b71670e32e76c28239a7ca4ac8f784de7e44c1adbfc6e83fef7352a58d9d56157400c0a737b1d171ce368229c7b752ac25b8faf4eca690f6d896f543be02c996ab2b86b76",
    );
    let mut buf = [0u8; 512];
    let n1 = hs_i.write_message(&p1, &mut buf).unwrap();
    assert_eq!(&buf[..n1], c1_expected.as_slice());
    let mut out = [0u8; 512];
    let m1 = hs_r.read_message(&buf[..n1], &mut out).unwrap();
    assert_eq!(&out[..m1], p1.as_slice());

    let p2 = decode_hex("4d757272617920526f746862617264");
    let c2_expected = decode_hex(
        "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843d9b5a8927f0ac9655ef76833bc7e5561f42e691ac8404efd6fbd6308b6a27c",
    );
    let n2 = hs_r.write_message(&p2, &mut buf).unwrap();
    assert_eq!(&buf[..n2], c2_expected.as_slice());
    let m2 = hs_i.read_message(&buf[..n2], &mut out).unwrap();
    assert_eq!(&out[..m2], p2.as_slice());
    assert_eq!(
        hs_i.get_handshake_hash(),
        decode_hex("48f3cb8bc9319da4ba1e9933991b1c4ed4034f1f126a76d3a1fbcfd7f94248d4").as_slice()
    );

    // Official cacophony.txt Noise_XX_25519_ChaChaPoly_BLAKE2s KAT (lines 6088-6108)
    let xx_params: snow::params::NoiseParams = AEGIS_NOISE_XX_PATTERN.parse().unwrap();
    let mut xx_i = snow::Builder::with_resolver(
        xx_params.clone(),
        aegis_wire_fec::bridged_crypto_resolver(aegis_wire_fec::OsNoiseEntropy),
    )
    .local_private_key(&init_static)
    .unwrap()
    .fixed_ephemeral_key_for_testing_only(&init_ephemeral)
    .prologue(&init_prologue)
    .unwrap()
    .build_initiator()
    .unwrap();
    let mut xx_r = snow::Builder::with_resolver(
        xx_params,
        aegis_wire_fec::bridged_crypto_resolver(aegis_wire_fec::OsNoiseEntropy),
    )
    .local_private_key(&resp_static)
    .unwrap()
    .fixed_ephemeral_key_for_testing_only(&resp_ephemeral)
    .prologue(&init_prologue)
    .unwrap()
    .build_responder()
    .unwrap();

    let xx_c1 = decode_hex(
        "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79444c756477696720766f6e204d69736573",
    );
    let xn1 = xx_i.write_message(&p1, &mut buf).unwrap();
    assert_eq!(&buf[..xn1], xx_c1.as_slice());
    let xm1 = xx_r.read_message(&buf[..xn1], &mut out).unwrap();
    assert_eq!(&out[..xm1], p1.as_slice());

    let xx_c2 = decode_hex(
        "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f1448088437c365eb362a1c991b0557fe8a7fb187d99346765d93ec63db6c1b01504ebeec55a2298d2dbff80eff034d20595153f63a196a6cead1e11b2bb13e336fa13616dd3e8b0a070c882ed3f1a78c7c06c93",
    );
    let xn2 = xx_r.write_message(&p2, &mut buf).unwrap();
    assert_eq!(&buf[..xn2], xx_c2.as_slice());
    let xm2 = xx_i.read_message(&buf[..xn2], &mut out).unwrap();
    assert_eq!(&out[..xm2], p2.as_slice());

    let p3 = decode_hex("462e20412e20486179656b");
    let xx_c3 = decode_hex(
        "46c3307de83b014258717d97781c1f50936d8b7d50c0722a1739654d10392d415b670c114f79b9a4f80541570f77ce88802efa4220cff733e7b5668ba38059ec904b4b8eef9448085faf51",
    );
    let xn3 = xx_i.write_message(&p3, &mut buf).unwrap();
    assert_eq!(&buf[..xn3], xx_c3.as_slice());
    let xm3 = xx_r.read_message(&buf[..xn3], &mut out).unwrap();
    assert_eq!(&out[..xm3], p3.as_slice());
    assert_eq!(
        xx_i.get_handshake_hash(),
        decode_hex("6c4c56cf71612f72d05ceb96c0155e6f4ea54a26b504c93de632a2db4a49d200").as_slice()
    );
}

#[test]
fn zero_rtt_ik_and_1_5_rtt_xx_sessions_complete() {
    // 0-RTT IK Flight 1 carries immediate authenticated 54B task delegation
    let kp_i = StaticKeypair::generate(SeededNoiseEntropy::new([0x11; 32])).unwrap();
    let kp_r = StaticKeypair::generate(SeededNoiseEntropy::new([0x22; 32])).unwrap();
    let mut hs_i = AegisNoiseHandshake::initiate_ik(
        SeededNoiseEntropy::new([0x33; 32]),
        &kp_i.private,
        &kp_r.public,
        b"aegis-0rtt",
        0xCAFE_BABE,
    )
    .unwrap();
    let mut hs_r = AegisNoiseHandshake::respond_ik(
        SeededNoiseEntropy::new([0x44; 32]),
        &kp_r.private,
        b"aegis-0rtt",
        0xCAFE_BABE,
    )
    .unwrap();

    let task_pt = [0x5Au8; 54];
    let mut flight1 = [0u8; 256];
    let f1_len = hs_i.write_flight(&task_pt, &mut flight1).unwrap();
    assert_eq!(f1_len, 160); // 10B outer header + 96B IK overhead + 54B 0-RTT payload
    let mut rx_pt = [0u8; 256];
    let rx_len = hs_r.read_flight(&flight1[..f1_len], &mut rx_pt).unwrap();
    assert_eq!(&rx_pt[..rx_len], &task_pt);

    // 1.5-RTT XX handshake discovers mutual static keys without pre-pinning
    let mut xx_i = AegisNoiseHandshake::initiate_xx(
        SeededNoiseEntropy::new([0x55; 32]),
        &kp_i.private,
        b"aegis-pair",
        0x1234_5678,
    )
    .unwrap();
    let mut xx_r = AegisNoiseHandshake::respond_xx(
        SeededNoiseEntropy::new([0x66; 32]),
        &kp_r.private,
        b"aegis-pair",
        0x1234_5678,
    )
    .unwrap();
    let mut buf = [0u8; 256];
    let mut out = [0u8; 256];
    let n1 = xx_i.write_flight(b"", &mut buf).unwrap();
    xx_r.read_flight(&buf[..n1], &mut out).unwrap();
    let n2 = xx_r.write_flight(b"", &mut buf).unwrap();
    xx_i.read_flight(&buf[..n2], &mut out).unwrap();
    let n3 = xx_i.write_flight(b"", &mut buf).unwrap();
    xx_r.read_flight(&buf[..n3], &mut out).unwrap();
    assert!(xx_i.is_finished() && xx_r.is_finished());
    assert_eq!(xx_i.remote_static(), Some(kp_r.public));
    assert_eq!(xx_r.remote_static(), Some(kp_i.public));
}

#[test]
fn single_bit_tamper_rejection_is_100_percent_and_replay_window_is_tamper_proof() {
    let (mut sess_i, mut sess_r, _, _) = establish_ik_sessions([7u8; 32], [8u8; 32], 0xDEAD_BEEF);
    let mut frame = [0u8; 128];
    let pt = [0x3Cu8; 54];
    let len = sess_i.seal_frame(0, &pt, &mut frame).unwrap();
    assert_eq!(len, 80);

    // Flip EVERY single bit across all 80 bytes (640 bits) -> 100% rejected!
    let mut scratch = [0u8; 128];
    for byte_idx in 0..len {
        for bit in 0..8 {
            let mut tampered = frame[..len].to_vec();
            tampered[byte_idx] ^= 1u8 << bit;
            assert!(
                sess_r.open_frame(&tampered, &mut scratch).is_err(),
                "bit flip at byte {byte_idx} bit {bit} was NOT rejected"
            );
        }
    }

    // Legitimate frame at nonce 0 still opens cleanly because failed decrypts never advanced ReplayWindow64!
    let (_flags, dec_len) = sess_r.open_frame(&frame[..len], &mut scratch).unwrap();
    assert_eq!(&scratch[..dec_len], &pt);

    // SEC-P3-006 regression: rewriting a 10-byte short transport frame into a non-canonical
    // 11-byte extended header (setting FLAG_EXTENDED_LEN = 0x08 and inserting 0x00 before length)
    // MUST fail closed and MUST NOT burn the replay nonce.
    let mut short_frame = [0u8; 128];
    let pt2 = [0x42u8; 32];
    let slen = sess_i.seal_frame(0, &pt2, &mut short_frame).unwrap();
    assert_eq!(slen, 10 + 32 + 16);
    let mut malleated = Vec::with_capacity(slen + 1);
    malleated.push(short_frame[0] | aegis_wire_fec::FLAG_EXTENDED_LEN);
    malleated.extend_from_slice(&short_frame[1..9]);
    malleated.push(0x00);
    malleated.extend_from_slice(&short_frame[9..slen]);
    assert_eq!(
        sess_r.open_frame(&malleated, &mut scratch),
        Err(WireError::AuthenticationFailed)
    );
    let (opened_flags, opened_len) = sess_r
        .open_frame(&short_frame[..slen], &mut scratch)
        .unwrap();
    assert_eq!(opened_flags, 0);
    assert_eq!(&scratch[..opened_len], &pt2);

    // Duplicate replay at nonce 0 MUST be rejected!
    assert_eq!(
        sess_r.open_frame(&frame[..len], &mut scratch),
        Err(WireError::ReplayRejected)
    );

    // Also test 100% single-bit tamper on Ed25519 + Noise AuditVote (129 B) and AuditConsensusVerdict (128 B)
    let signing_key = SigningKey::from_bytes(&[0x77u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let mut rcpts = HVec::new();
    rcpts.push([1, 2, 3, 4]).unwrap();
    let vote = AuditVoteFrame {
        approved: true,
        auditor_short_id: 9,
        submission_digest: [0x11; 32],
        verified_receipt_hashes: rcpts,
        findings: HVec::new(),
    };
    let mut vframe = [0u8; 160];
    let vlen = sign_and_seal_audit_vote(&mut sess_i, &signing_key, &vote, &mut vframe).unwrap();
    assert_eq!(vlen, 129);
    for byte_idx in 0..vlen {
        for bit in 0..8 {
            let mut tampered = vframe[..vlen].to_vec();
            tampered[byte_idx] ^= 1u8 << bit;
            assert!(
                open_and_verify_audit_vote(&mut sess_r, &verifying_key, &tampered).is_err(),
                "vote bit flip at byte {byte_idx} bit {bit} accepted"
            );
        }
    }
    // Wrong verifying key rejected independently (failed Poly1305 bit-flips never burned nonce 1)
    let wrong_vk = SigningKey::from_bytes(&[0x78u8; 32]).verifying_key();
    assert_eq!(
        open_and_verify_audit_vote(&mut sess_r, &wrong_vk, &vframe[..vlen]),
        Err(WireError::InvalidSignature)
    );

    // 100% single-bit tamper rejection on 128 B AuditConsensusVerdict + wrong-key check
    let verdict = AuditConsensusVerdictFrame {
        status: AuditVerdictStatus::QuorumAdmitted,
        admitted: true,
        total_auditors: 3,
        required_quorum: 3,
        approved_votes: 3,
        veto_count: 0,
        missing_obligations_count: 0,
        ledger_digest: [0x99u8; 32],
    };
    let mut ver_frame = [0u8; 160];
    let ver_len =
        sign_and_seal_audit_verdict(&mut sess_i, &signing_key, &verdict, &mut ver_frame).unwrap();
    assert_eq!(ver_len, 128);
    for byte_idx in 0..ver_len {
        for bit in 0..8 {
            let mut tampered = ver_frame[..ver_len].to_vec();
            tampered[byte_idx] ^= 1u8 << bit;
            assert!(
                open_and_verify_audit_verdict(&mut sess_r, &verifying_key, &tampered).is_err(),
                "verdict bit flip at byte {byte_idx} bit {bit} accepted"
            );
        }
    }
    assert_eq!(
        open_and_verify_audit_verdict(&mut sess_r, &wrong_vk, &ver_frame[..ver_len]),
        Err(WireError::InvalidSignature)
    );

    // ReplayWindow64 unit properties: out-of-order within 64 window, duplicate, stale
    let mut rw = ReplayWindow64::new();
    rw.commit(10).unwrap();
    rw.commit(8).unwrap();
    assert_eq!(rw.commit(8), Err(WireError::ReplayRejected));
    rw.commit(100).unwrap();
    assert_eq!(rw.check(36), Err(WireError::ReplayRejected)); // 100 - 36 = 64 -> stale
    rw.commit(37).unwrap(); // 100 - 37 = 63 -> still inside window
    assert_eq!(rw.commit(37), Err(WireError::ReplayRejected));
}

#[test]
fn reed_solomon_and_raptorq_recover_under_gilbert_elliott_channel_erasures() {
    // 1. RS(100, 80) corrects up to 10 random/burst corrupted bytes, 20 erasures, and rejects 11 unknown errors
    let msg = [0xABu8; 80];
    let mut cw = [0u8; 100];
    assert_eq!(rs_encode(&msg, 20, &mut cw).unwrap(), 100);

    // 10 corrupted bytes -> exact recovery
    let mut bad10 = cw;
    for i in 0..10 {
        bad10[i * 9] ^= 0x5A;
    }
    assert_eq!(rs_decode_in_place(&mut bad10, 20, &[]).unwrap(), 10);
    assert_eq!(&bad10[..80], &msg[..]);

    // 18 known erasures + 1 unknown error (2*1 + 18 = 20) -> exact recovery
    let mut mixed = cw;
    let erasures: Vec<usize> = (0..18).collect();
    for &p in &erasures {
        mixed[p] = 0xFF;
    }
    mixed[95] ^= 0x33;
    assert!(rs_decode_in_place(&mut mixed, 20, &erasures).is_ok());
    assert_eq!(&mixed[..80], &msg[..]);

    // 11 unknown errors -> fail closed
    let mut bad11 = cw;
    for i in 0..11 {
        bad11[i * 7] ^= 0xC3;
    }
    assert_eq!(
        rs_decode_in_place(&mut bad11, 20, &[]),
        Err(WireError::FecUncorrectable)
    );

    // 2. Inter-packet MDS RS(6, 4) recovers from any 2 dropped shards (all 15 combinations)
    let d0 = [1u8; 32];
    let d1 = [2u8; 32];
    let d2 = [3u8; 32];
    let d3 = [4u8; 32];
    let mut p0 = [0u8; 32];
    let mut p1 = [0u8; 32];
    rs_erasure_encode_shards(&[&d0, &d1, &d2, &d3], &mut [&mut p0, &mut p1]).unwrap();
    let all_shards: [&[u8]; 6] = [&d0, &d1, &d2, &d3, &p0, &p1];
    for drop_a in 0..6 {
        for drop_b in (drop_a + 1)..6 {
            let mut recv: Vec<Option<&[u8]>> = all_shards.iter().map(|&s| Some(s)).collect();
            recv[drop_a] = None;
            recv[drop_b] = None;
            let mut o0 = [0u8; 32];
            let mut o1 = [0u8; 32];
            let mut o2 = [0u8; 32];
            let mut o3 = [0u8; 32];
            rs_erasure_reconstruct_shards(4, 2, &recv, &mut [&mut o0, &mut o1, &mut o2, &mut o3])
                .unwrap();
            assert_eq!(o0, d0);
            assert_eq!(o1, d1);
            assert_eq!(o2, d2);
            assert_eq!(o3, d3);
        }
    }

    // 3. Gilbert-Elliott channel simulation: 16 KiB @patch payload over Fountain fallback + RFC 6330 RaptorQ
    #[cfg(any(feature = "alloc", feature = "raptorq-fec"))]
    {
        let mut rng = DeterministicRng::new(0x2026_1125);
        let patch_payload: Vec<u8> = (0..16_384).map(|_| (rng.next_u64() & 0xFF) as u8).collect();

        // Pure alloc fountain fallback (no_std+alloc path): 16 KiB split into 64 x 256B + 24 repairs
        #[cfg(feature = "alloc")]
        {
            let fountain_pkts =
                FountainBlockCodec::encode_with_repairs(&patch_payload, 256, 24).unwrap();
            let mut ge_fountain = GilbertElliottChannel::lora_urban(9911);
            let kept_fountain: Vec<_> = fountain_pkts
                .into_iter()
                .filter(|_| !ge_fountain.next_erased())
                .collect();
            assert!(kept_fountain.len() >= 64);
            assert_eq!(
                FountainBlockCodec::decode(&kept_fountain).unwrap(),
                patch_payload
            );
        }

        // RFC 6330 RaptorQ (`raptorq` Apache-2.0) under deterministic 20% + ~15% Gilbert-Elliott loss
        #[cfg(feature = "raptorq-fec")]
        {
            let (rq_cfg, rq_pkts) = encode_raptorq(&patch_payload, 222, 55).unwrap();
            let mut ge_rq = GilbertElliottChannel::sat_or_sms_intermittent(7733);
            let kept_rq: Vec<Vec<u8>> = rq_pkts
                .into_iter()
                .enumerate()
                .filter(|(idx, _)| idx % 5 != 0 && !ge_rq.next_erased())
                .map(|(_, p)| p)
                .collect();
            assert!(kept_rq.len() >= 74);
            assert_eq!(decode_raptorq(rq_cfg, &kept_rq).unwrap(), patch_payload);
        }
    }

    // 4. Semtech AN1200.13 Time-on-Air check across virtual LoRa SF7-SF12
    let toa_sf7_100 = lora_time_on_air_us(7, 125_000, 100).unwrap();
    let toa_sf9_100 = lora_time_on_air_us(9, 125_000, 100).unwrap();
    let toa_sf12_51 = lora_time_on_air_us(12, 125_000, 51).unwrap();
    assert!(
        (174_000..=175_000).contains(&toa_sf7_100),
        "SF7 100B = {toa_sf7_100}us"
    );
    assert!(
        (553_000..=555_000).contains(&toa_sf9_100),
        "SF9 100B = {toa_sf9_100}us"
    );
    assert!(
        (2_465_000..=2_467_000).contains(&toa_sf12_51),
        "SF12 51B = {toa_sf12_51}us"
    );
}

#[cfg(miri)]
fn stage0_proptest_config() -> ProptestConfig {
    ProptestConfig {
        cases: 4,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

#[cfg(not(miri))]
fn stage0_proptest_config() -> ProptestConfig {
    ProptestConfig::with_cases(512)
}

proptest! {
    #![proptest_config(stage0_proptest_config())]

    #[test]
    fn proptest_handles_task_frames_and_gsm7_roundtrip(
        kind_idx in 0usize..6,
        raw_len in 4usize..=32,
        seed_bytes in proptest::collection::vec(any::<u8>(), 32),
        task_id in 1u64..=1_000_000,
        delta_seq in 0u64..=1_000_000,
        goal_rev in 1u32..=1_000,
        goal_round in 1u32..=1_000,
        metric_val in any::<i16>(),
    ) {
        let kinds = [
            HandleKind::Sym,
            HandleKind::Ev,
            HandleKind::Fold,
            HandleKind::Obl,
            HandleKind::Art,
            HandleKind::Patch,
        ];
        let kind = kinds[kind_idx];
        let handle = CompactHandle::from_raw(kind, &seed_bytes[..raw_len]).unwrap();
        #[cfg(feature = "alloc")]
        {
            let text = handle.to_string_handle();
            let reparsed = CompactHandle::from_str_handle(&text).unwrap();
            prop_assert_eq!(reparsed, handle);
        }

        let mut handles = HVec::new();
        handles.push(handle).unwrap();
        let mut metrics = HVec::new();
        metrics.push(CompactMetricDelta { metric_id: 2, delta: metric_val }).unwrap();

        let task = CompactTaskFrame {
            aip_kind: AipKind::DeltaPublish,
            status: TaskStatus::InProgress,
            run_short_id: 0x1122_3344,
            sender_short_id: 1,
            recipient_short_id: 2,
            task_id,
            delta_seq,
            goal_revision: goal_rev,
            goal_round,
            handles,
            resource_hashes: HVec::new(),
            metric_deltas: metrics,
        };
        let mut buf = [0u8; 256];
        let n = task.encode(&mut buf).unwrap();
        let decoded = CompactTaskFrame::decode(&buf[..n]).unwrap();
        prop_assert_eq!(decoded, task);

        // GSM-7 Base85 roundtrip and 1-septet invariant
        let mut armored = [0u8; 400];
        let alen = gsm7_base85_encode(&buf[..n], &mut armored).unwrap();
        for &b in &armored[..alen] {
            prop_assert!(is_gsm7_basic_septet(b));
        }
        let mut unarmored = [0u8; 256];
        let ulen = gsm7_base85_decode(&armored[..alen], &mut unarmored).unwrap();
        prop_assert_eq!(&unarmored[..ulen], &buf[..n]);
    }
}

#[cfg(feature = "alloc")]
proptest! {
    #![proptest_config(stage0_proptest_config())]

    #[test]
    fn proptest_full_envelope_record_roundtrip(
        kind_idx in 0usize..5,
        status_idx in 0usize..5,
        task_id in 1u64..=u32::MAX as u64,
        delta_seq in 0u64..=10_000_000,
        goal_revision in 1u64..=10_000,
        goal_round in 1u64..=10_000,
        handle_seed in proptest::collection::vec(any::<u8>(), 16),
        metric_delta in any::<i64>(),
    ) {
        let kinds = [
            AipKind::TaskClaim,
            AipKind::LeaseUpdate,
            AipKind::DeltaPublish,
            AipKind::ObligationUpdate,
            AipKind::Heartbeat,
        ];
        let statuses = [
            TaskStatus::Pending,
            TaskStatus::InProgress,
            TaskStatus::Blocked,
            TaskStatus::Completed,
            TaskStatus::Failed,
        ];
        let mut handles = Vec::new();
        for (i, k) in [
            HandleKind::Sym,
            HandleKind::Ev,
            HandleKind::Fold,
            HandleKind::Obl,
            HandleKind::Art,
            HandleKind::Patch,
        ]
        .into_iter()
        .enumerate()
        {
            let mut raw = handle_seed[..8].to_vec();
            raw[0] ^= i as u8;
            handles.push(CompactHandle::from_raw(k, &raw).unwrap());
        }
        let rec = FullEnvelopeRecord {
            run_id: format!("run-{task_id}"),
            sender_agent: "coordinator".to_string(),
            recipient_agent: format!("worker-{}", kind_idx),
            kind: kinds[kind_idx],
            task_id,
            delta_seq,
            status: statuses[status_idx],
            handles,
            touched_resources: vec!["core/rust/src/connections.rs".to_string()],
            metric_deltas: vec![
                ("airtime_ms".to_string(), metric_delta),
                ("latency_us".to_string(), metric_delta.saturating_neg()),
            ],
            goal_revision,
            goal_round,
        };
        let encoded = rec.encode_vec().unwrap();
        let decoded = FullEnvelopeRecord::decode(&encoded).unwrap();
        prop_assert_eq!(decoded, rec);
    }
}

#[cfg(feature = "alloc")]
#[test]
fn full_envelope_record_validates_bounds_and_rejects_corruption() {
    let h_sym = CompactHandle::from_str_handle("@sym:deadbeef01020304").unwrap();
    let base = FullEnvelopeRecord {
        run_id: "run-stage0".to_string(),
        sender_agent: "coord".to_string(),
        recipient_agent: "field-1".to_string(),
        kind: AipKind::DeltaPublish,
        task_id: 42,
        delta_seq: 99,
        status: TaskStatus::Completed,
        handles: vec![h_sym],
        touched_resources: vec!["file:connections.rs".to_string()],
        metric_deltas: vec![("bytes".to_string(), 1024), ("err".to_string(), -3)],
        goal_revision: 2,
        goal_round: 5,
    };
    let wire = base.encode_vec().unwrap();
    assert_eq!(FullEnvelopeRecord::decode(&wire).unwrap(), base);

    let mut trailing = wire.clone();
    trailing.push(0x00);
    assert_eq!(
        FullEnvelopeRecord::decode(&trailing),
        Err(WireError::TrailingBytes)
    );

    let mut bad_dup_handle = base.clone();
    bad_dup_handle.handles.push(h_sym);
    assert_eq!(bad_dup_handle.encode_vec(), Err(WireError::InvalidField));

    let mut bad_task = base.clone();
    bad_task.task_id = 0;
    assert_eq!(bad_task.encode_vec(), Err(WireError::InvalidField));

    let mut bad_dup_metric = base;
    bad_dup_metric.metric_deltas.push(("bytes".to_string(), 7));
    assert_eq!(bad_dup_metric.encode_vec(), Err(WireError::InvalidField));
}

/// Independent textbook Russian-peasant GF(2^8) (poly 0x11D) scalar oracle used to verify
/// SIMD/table-accelerated Reed-Solomon, Cauchy erasure, and Fountain paths bit-for-bit.
fn scalar_oracle_gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            acc ^= a;
        }
        let carry = (a & 0x80) != 0;
        a <<= 1;
        if carry {
            a ^= 0x1D;
        }
        b >>= 1;
    }
    acc
}

fn scalar_oracle_gf256_inv(a: u8) -> u8 {
    assert_ne!(a, 0);
    // Fermat's little theorem in GF(2^8): a^-1 = a^254.
    let mut base = a;
    let mut exp = 254u8;
    let mut out = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            out = scalar_oracle_gf256_mul(out, base);
        }
        base = scalar_oracle_gf256_mul(base, base);
        exp >>= 1;
    }
    out
}

fn scalar_oracle_rs_encode(msg: &[u8], nsym: usize) -> Vec<u8> {
    let mut gen_poly = vec![1u8];
    let mut alpha_i = 1u8;
    for _ in 0..nsym {
        let mut next = vec![0u8; gen_poly.len() + 1];
        for (idx, &g) in gen_poly.iter().enumerate() {
            next[idx] ^= g;
            next[idx + 1] ^= scalar_oracle_gf256_mul(g, alpha_i);
        }
        gen_poly = next;
        alpha_i = scalar_oracle_gf256_mul(alpha_i, 2);
    }
    let total = msg.len() + nsym;
    let mut work = vec![0u8; total];
    work[..msg.len()].copy_from_slice(msg);
    for i in 0..msg.len() {
        let coef = work[i];
        if coef != 0 {
            for j in 1..gen_poly.len() {
                work[i + j] ^= scalar_oracle_gf256_mul(gen_poly[j], coef);
            }
        }
    }
    work[..msg.len()].copy_from_slice(msg);
    work
}

#[test]
fn differential_oracle_simd_rs_erasure_and_fountain_bit_exact() {
    use aegis_wire_fec::{gf256_inv, gf256_mul};

    // 1. Verify GF(256) primitives against bit-by-bit Russian-peasant oracle.
    let step = if cfg!(miri) { 17usize } else { 1usize };
    for a in (0usize..=255).step_by(step) {
        if a > 0 {
            assert_eq!(gf256_inv(a as u8), scalar_oracle_gf256_inv(a as u8));
        }
        for b in (0usize..=255).step_by(step) {
            assert_eq!(
                gf256_mul(a as u8, b as u8),
                scalar_oracle_gf256_mul(a as u8, b as u8)
            );
        }
    }

    // 2. Verify RS encoder (precomputed nsym<=32 AND dynamic nsym>32) + decoder bit-for-bit.
    let mut rng = DeterministicRng::new(0xABCD_1234);
    let nsym_cases: &[usize] = if cfg!(miri) {
        &[1, 10, 32, 34]
    } else {
        &[1, 2, 7, 10, 16, 20, 31, 32, 33, 48, 64]
    };
    for &nsym in nsym_cases {
        let msg_len = (73usize).min(255 - nsym);
        let msg: Vec<u8> = (0..msg_len).map(|_| rng.next_u64() as u8).collect();
        let expected = scalar_oracle_rs_encode(&msg, nsym);
        let mut actual = vec![0u8; msg_len + nsym];
        let written = rs_encode(&msg, nsym, &mut actual).unwrap();
        assert_eq!(written, expected.len());
        assert_eq!(actual, expected, "RS encode mismatch for nsym={nsym}");

        // Inject max correctable errors floor(nsym / 2) and verify bit-exact repair.
        let max_err = nsym / 2;
        if max_err > 0 {
            let mut damaged = actual.clone();
            for e in 0..max_err {
                let idx = e * 2;
                damaged[idx] ^= 0x5Au8.wrapping_add(e as u8);
            }
            let fixed = rs_decode_in_place(&mut damaged, nsym, &[]).unwrap();
            assert_eq!(fixed, max_err);
            assert_eq!(damaged, actual, "RS decode mismatch for nsym={nsym}");
        }
    }

    // 3. Verify SIMD Cauchy erasure encode/reconstruct across ALL remainder lengths 1..=67
    //    AND unaligned sub-slice offsets 0..=31 (covering AVX2 32B, SSSE3/NEON 16B, scalar tail).
    let shard_lengths: Vec<usize> = if cfg!(miri) {
        vec![1, 15, 16, 17, 31, 32, 33, 49]
    } else {
        (1..=67).collect()
    };
    for shard_len in shard_lengths {
        let offset = shard_len % 32;
        let k = 4usize;
        let m = 3usize;
        let backing_data: Vec<Vec<u8>> = (0..k)
            .map(|_| {
                (0..shard_len + offset)
                    .map(|_| rng.next_u64() as u8)
                    .collect()
            })
            .collect();
        let data_refs: Vec<&[u8]> = backing_data.iter().map(|v| &v[offset..]).collect();
        let mut backing_par: Vec<Vec<u8>> =
            (0..m).map(|_| vec![0xCCu8; shard_len + offset]).collect();
        {
            let mut par_refs: Vec<&mut [u8]> =
                backing_par.iter_mut().map(|v| &mut v[offset..]).collect();
            rs_erasure_encode_shards(&data_refs, &mut par_refs).unwrap();
        }
        // Independent scalar Cauchy oracle check
        for (r, par) in backing_par.iter().enumerate() {
            let x_r = (k + r) as u8;
            let mut expected = vec![0u8; shard_len];
            for (c, data) in data_refs.iter().enumerate() {
                let coef = scalar_oracle_gf256_inv(x_r ^ (c as u8));
                for i in 0..shard_len {
                    expected[i] ^= scalar_oracle_gf256_mul(coef, data[i]);
                }
            }
            assert_eq!(
                &par[offset..],
                expected.as_slice(),
                "Cauchy erasure encode mismatch at shard_len={shard_len}, offset={offset}, r={r}"
            );
        }
        // Drop 3 data shards, recover from 1 systematic + 3 parity shards
        let recv: Vec<Option<&[u8]>> = vec![
            None,
            Some(data_refs[1]),
            None,
            None,
            Some(&backing_par[0][offset..]),
            Some(&backing_par[1][offset..]),
            Some(&backing_par[2][offset..]),
        ];
        let mut out_backing: Vec<Vec<u8>> = (0..k).map(|_| vec![0u8; shard_len + offset]).collect();
        {
            let mut out_refs: Vec<&mut [u8]> =
                out_backing.iter_mut().map(|v| &mut v[offset..]).collect();
            rs_erasure_reconstruct_shards(k, m, &recv, &mut out_refs).unwrap();
        }
        for c in 0..k {
            assert_eq!(
                &out_backing[c][offset..],
                data_refs[c],
                "Cauchy reconstruct mismatch at shard_len={shard_len}, c={c}"
            );
        }
    }

    // 4. Fountain codec: systematic-only fast path, duplicate ESIs, tail-padded payload, and all-repair recovery.
    #[cfg(feature = "alloc")]
    {
        let f_payload: Vec<u8> = (0..1_013).map(|_| rng.next_u64() as u8).collect();
        let f_pkts = FountainBlockCodec::encode_with_repairs(&f_payload, 65, 16).unwrap();
        let k_f = usize::from(f_pkts[0].source_k);
        // Out-of-order systematic + duplicates -> systematic fast path
        let mut sys_dup = Vec::new();
        sys_dup.push(f_pkts[0].clone());
        for i in (0..k_f).rev() {
            sys_dup.push(f_pkts[i].clone());
        }
        assert_eq!(FountainBlockCodec::decode(&sys_dup).unwrap(), f_payload);
        // Pure repair symbols only (zero systematic symbols) -> full Gaussian elimination path
        assert_eq!(
            FountainBlockCodec::decode(&f_pkts[k_f..2 * k_f]).unwrap(),
            f_payload
        );
    }
}

#[test]
fn differential_oracle_gsm7_and_codec_edge_cases() {
    // 1. Exhaustive 0..=255 bijection for is_gsm7_basic_septet + gsm7_septet_count.
    for b in 0u8..=255 {
        let expected = matches!(
            b,
            b'0'..=b'9'
                | b'A'..=b'Z'
                | b'a'..=b'z'
                | b'!'
                | b'"'
                | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b'-'
                | b'.'
                | b'/'
                | b':'
                | b';'
                | b'<'
                | b'='
                | b'>'
                | b'?'
                | b'@'
                | b'_'
        );
        assert_eq!(is_gsm7_basic_septet(b), expected, "mismatch at byte {b:#x}");
        assert_eq!(gsm7_septet_count(&[b]).is_ok(), expected);
    }

    // 2. Roundtrip every length 0..=64 (covers all 0..3 tails and 8-byte chunk boundaries).
    let mut rng = DeterministicRng::new(0x5EED_8585);
    let max_len = if cfg!(miri) { 17 } else { 64 };
    for len in 0..=max_len {
        let raw: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
        let mut arm = vec![0u8; aegis_wire_fec::gsm7_base85_encoded_len(len)];
        let alen = gsm7_base85_encode(&raw, &mut arm).unwrap();
        assert_eq!(alen, arm.len());
        assert_eq!(gsm7_septet_count(&arm).unwrap(), alen);
        let mut dec = vec![0u8; len];
        let dlen = gsm7_base85_decode(&arm, &mut dec).unwrap();
        assert_eq!(dlen, len);
        assert_eq!(dec, raw);

        // Error precedence: short buffer on valid armor -> BufferTooSmall
        if len > 0 {
            let mut short_out = vec![0u8; len - 1];
            assert_eq!(
                gsm7_base85_decode(&arm, &mut short_out),
                Err(WireError::BufferTooSmall)
            );
        }
    }
    // Error precedence: invalid char BEFORE short buffer -> InvalidArmor (not BufferTooSmall)
    let mut tiny = [0u8; 0];
    assert_eq!(
        gsm7_base85_decode(b"0000\x7F", &mut tiny),
        Err(WireError::InvalidArmor)
    );
    assert_eq!(
        gsm7_base85_decode(b"0000\xFF", &mut tiny),
        Err(WireError::InvalidArmor)
    );

    // 3. FullEnvelopeRecord::validate whitespace parity (including \x0b vertical tab & Unicode NBSP).
    #[cfg(feature = "alloc")]
    {
        let h = CompactHandle::from_str_handle("@sym:0123456789abcdef").unwrap();
        let mut rec = FullEnvelopeRecord {
            run_id: "run\x0b1".to_string(),
            sender_agent: "coord".to_string(),
            recipient_agent: "worker".to_string(),
            kind: AipKind::Heartbeat,
            task_id: 1,
            delta_seq: 0,
            status: TaskStatus::Pending,
            handles: vec![h],
            touched_resources: vec![],
            metric_deltas: vec![],
            goal_revision: 1,
            goal_round: 1,
        };
        assert_eq!(rec.encode_vec(), Err(WireError::InvalidField));
        rec.run_id = "run\u{00A0}1".to_string();
        assert_eq!(rec.encode_vec(), Err(WireError::InvalidField));
    }
}

#[test]
fn uvarint_rejects_overflow_10th_byte_and_non_canonical_trailing_zeros() {
    let base = CompactTaskFrame {
        aip_kind: AipKind::TaskClaim,
        status: TaskStatus::InProgress,
        run_short_id: short_id_u32("run-01"),
        sender_short_id: short_id_u16("coord"),
        recipient_short_id: short_id_u16("worker"),
        task_id: 1,
        delta_seq: 0,
        goal_revision: 1,
        goal_round: 1,
        handles: HVec::new(),
        resource_hashes: HVec::new(),
        metric_deltas: HVec::new(),
    };
    let mut valid_wire = [0u8; 64];
    let n = base.encode(&mut valid_wire).unwrap();
    // Bytes 0..9 are tag(1) + run_short_id(4) + sender(2) + recipient(2) = 9 bytes;
    // task_id varint starts at index 9 (1 byte for task_id=1), followed by delta_seq(1), goal_rev(1), goal_round(1), counts(3).
    let tail = &valid_wire[10..n];

    // S3A-CR-03 (a): 10th byte with part > 1 (0x7F -> overflows u64) must fail closed.
    let mut overflow_wire = Vec::new();
    overflow_wire.extend_from_slice(&valid_wire[..9]);
    overflow_wire.extend_from_slice(&[0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7F]);
    overflow_wire.extend_from_slice(tail);
    assert_eq!(
        CompactTaskFrame::decode(&overflow_wire),
        Err(WireError::InvalidField)
    );

    // S3A-CR-03 (b): non-canonical trailing zero byte `[0x81, 0x00]` must fail closed.
    let mut non_canon_wire = Vec::new();
    non_canon_wire.extend_from_slice(&valid_wire[..9]);
    non_canon_wire.extend_from_slice(&[0x81, 0x00]);
    non_canon_wire.extend_from_slice(tail);
    assert_eq!(
        CompactTaskFrame::decode(&non_canon_wire),
        Err(WireError::InvalidField)
    );

    // Canonical u64::MAX (`0xFF` x 9 + `0x01`) and 16384 (`[0x80, 0x80, 0x01]`) must still decode cleanly.
    let mut max_task = base.clone();
    max_task.task_id = u64::MAX;
    let mut max_buf = [0u8; 64];
    let max_n = max_task.encode(&mut max_buf).unwrap();
    assert_eq!(
        CompactTaskFrame::decode(&max_buf[..max_n]).unwrap(),
        max_task
    );

    let mut pow2_task = base;
    pow2_task.task_id = 16_384;
    let mut pow2_buf = [0u8; 64];
    let pow2_n = pow2_task.encode(&mut pow2_buf).unwrap();
    assert_eq!(
        CompactTaskFrame::decode(&pow2_buf[..pow2_n]).unwrap(),
        pow2_task
    );
}

#[test]
fn rs_erasure_aligns_k_max_64_across_encode_and_reconstruct() {
    // S3A-CR-15: k = 65 must be rejected by both encode and reconstruct (even with 0 erasures).
    let data_65 = vec![vec![0xAAu8; 8]; 65];
    let data_refs_65: Vec<&[u8]> = data_65.iter().map(Vec::as_slice).collect();
    let mut par_65 = vec![vec![0u8; 8]; 2];
    let mut par_refs_65: Vec<&mut [u8]> = par_65.iter_mut().map(Vec::as_mut_slice).collect();
    assert_eq!(
        rs_erasure_encode_shards(&data_refs_65, &mut par_refs_65),
        Err(WireError::InvalidFecParameters)
    );

    let shards_65: Vec<Option<&[u8]>> = (0..67)
        .map(|i| {
            Some(if i < 65 {
                data_65[i].as_slice()
            } else {
                par_65[i - 65].as_slice()
            })
        })
        .collect();
    let mut out_65 = vec![vec![0u8; 8]; 65];
    let mut out_refs_65: Vec<&mut [u8]> = out_65.iter_mut().map(Vec::as_mut_slice).collect();
    assert_eq!(
        rs_erasure_reconstruct_shards(65, 2, &shards_65, &mut out_refs_65),
        Err(WireError::InvalidFecParameters)
    );

    // k = 64 succeeds end-to-end with erasure recovery.
    let data_64: Vec<Vec<u8>> = (0..64u8)
        .map(|i| vec![i.wrapping_mul(3).wrapping_add(1); 8])
        .collect();
    let data_refs_64: Vec<&[u8]> = data_64.iter().map(Vec::as_slice).collect();
    let mut par_64 = vec![vec![0u8; 8]; 2];
    {
        let mut par_refs_64: Vec<&mut [u8]> = par_64.iter_mut().map(Vec::as_mut_slice).collect();
        rs_erasure_encode_shards(&data_refs_64, &mut par_refs_64).unwrap();
    }
    let mut recv_64: Vec<Option<&[u8]>> = data_refs_64.iter().copied().map(Some).collect();
    recv_64[0] = None;
    recv_64[63] = None;
    recv_64.push(Some(par_64[0].as_slice()));
    recv_64.push(Some(par_64[1].as_slice()));
    let mut out_64 = vec![vec![0u8; 8]; 64];
    {
        let mut out_refs_64: Vec<&mut [u8]> = out_64.iter_mut().map(Vec::as_mut_slice).collect();
        rs_erasure_reconstruct_shards(64, 2, &recv_64, &mut out_refs_64).unwrap();
    }
    assert_eq!(out_64, data_64);
}
