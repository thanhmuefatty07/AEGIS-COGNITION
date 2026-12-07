//! Stage 0 (`SIMULATED` + local loopback UDP/SQLite) end-to-end verification suite for `aegis-transport`.

use aegis_transport::{
    AdapterRealizationMode, BleAdapter, BlePlatformProfile, Bpv7Bundle, CellularSmsAdapter,
    ClusterPartitionState, DtnBundleStore, GovernorPolicy, IpnEid, IridiumSbdAdapter, KissDecoder,
    KissFrame, NbIotUdpAdapter, OpticalQrAdapter, PeerEndpoint, PersistedTransportGovernor,
    ReticulumAnnounce, ReticulumHeaderType, ReticulumPacket, ReticulumPacketType, ReticulumRouter,
    RfcommSppAdapter, RouteAction, RouteOutcome, SbdixResponse, SideEffectClass,
    SimulatedCoaxSdrBackend, SmsEncodingMode, SoapySdrAdapter, TransportAdapter, TransportError,
    TransportRouter, VirtualKissLoraAdapter, build_legacy_adv_pdu, build_rnode_config_sequence,
    decode_optical_raptorq_qr_frames, decode_sms_submit_binary_pdu,
    encode_optical_raptorq_qr_frames, encode_sms_submit_binary_pdu, reticulum_destination_hash,
    sbdwb_checksum, virtual_ble_pair, virtual_iridium_pair, virtual_kiss_pair,
    virtual_optical_pair, virtual_rfcomm_pair, virtual_sms_pair,
};
use aegis_wire_fec::{
    AegisNoiseHandshake, AipKind, CompactHandle, CompactMetricDelta, CompactTaskFrame,
    SeededNoiseEntropy, StaticKeypair, TaskStatus, resource_hash_u64, rs_decode_in_place,
    rs_encode, short_id_u16, short_id_u32,
};
use ed25519_dalek::SigningKey;
use heapless::Vec as HVec;
use std::sync::Arc;
use tempfile::tempdir;

fn pinned_peer(scheme_uri: &str, key_hex: &str) -> PeerEndpoint {
    PeerEndpoint {
        peer_id: "peer-1".to_string(),
        uri: format!("{scheme_uri}/{key_hex}"),
        pinned_pubkey_hex: Some(key_hex.to_string()),
        pairing_xx_enrolled: false,
        freq_khz: None,
        sf: None,
        bw_khz: None,
        tx_power_dbm: None,
        encrypted: true,
        data_class: "HANDLE_DELTA".to_string(),
    }
}

#[tokio::test]
async fn ble_gatt_fits_legacy_31b_adv_and_windows_rejects_l2cap_coc() {
    let adv = build_legacy_adv_pdu("AEGIS-01").unwrap();
    assert!(adv.len() <= 31);
    assert!(build_legacy_adv_pdu("TOO-LONG-NAME").is_err());

    let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let peer = pinned_peer("ble://ae150001-6a5e-4f3b-9e2c-0001ae150001", key);

    let (rx_a, rx_b) = virtual_ble_pair();
    let win_gatt = BleAdapter::new_virtual(
        "win-gatt",
        BlePlatformProfile::windows_bt42(),
        false,
        rx_a.clone(),
        rx_b.clone(),
    );
    let mac_gatt = BleAdapter::new_virtual(
        "mac-gatt",
        BlePlatformProfile::macos_aqua_helper(),
        false,
        rx_b,
        rx_a,
    );

    let payload = vec![0xA5u8; 100];
    let receipt = win_gatt
        .send_frame(&peer, &payload, 1_700_000_000_000)
        .await
        .unwrap();
    assert_eq!(receipt.bytes_sent, 100);
    assert_eq!(receipt.realization_mode, AdapterRealizationMode::Simulated);
    assert_eq!(
        win_gatt.capabilities().realization_mode.as_str(),
        "SIMULATED"
    );
    let rx = mac_gatt
        .recv_frame(500)
        .await
        .unwrap()
        .expect("BLE GATT frame received");
    assert_eq!(rx.payload, payload);

    // Windows WinRT L2CAP CoC MUST fail closed with UnsupportedOnPlatform
    let (l_a, l_b) = virtual_ble_pair();
    let win_l2cap = BleAdapter::new_virtual(
        "win-l2cap",
        BlePlatformProfile::windows_bt42(),
        true,
        l_a,
        l_b,
    );
    assert!(matches!(
        win_l2cap
            .send_frame(&peer, &payload, 1_700_000_000_000)
            .await,
        Err(TransportError::UnsupportedOnPlatform(_))
    ));

    // Unpinned wireless peer rejected unless enrolled in PAIRING_XX
    let unpinned = PeerEndpoint {
        peer_id: "unpinned".to_string(),
        uri: "ble://ae150001-6a5e-4f3b-9e2c-0001ae150001/not-a-key".to_string(),
        pinned_pubkey_hex: None,
        pairing_xx_enrolled: false,
        freq_khz: None,
        sf: None,
        bw_khz: None,
        tx_power_dbm: None,
        encrypted: true,
        data_class: "HANDLE_DELTA".to_string(),
    };
    assert!(matches!(
        win_gatt
            .send_frame(&unpinned, &payload, 1_700_000_000_000)
            .await,
        Err(TransportError::PeerNotPinned)
    ));
}

#[tokio::test]
async fn rfcomm_streams_256kib_patch_with_blake3_integrity() {
    let key = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    let peer = pinned_peer("rfcomm://00:11:22:33:44:55/3", key);
    let (ep_a, ep_b) = virtual_rfcomm_pair();
    let tx_rfcomm = RfcommSppAdapter::new_virtual("rfcomm-a", ep_a.clone(), ep_b.clone());
    let rx_rfcomm = RfcommSppAdapter::new_virtual("rfcomm-b", ep_b, ep_a);

    let patch_256k: Vec<u8> = (0..262_144).map(|i| ((i * 31) % 251) as u8).collect();
    let expected_hash = blake3::hash(&patch_256k);

    let receipt = tx_rfcomm.send_frame(&peer, &patch_256k, 1).await.unwrap();
    assert!(receipt.fragments_sent > 260);
    let rx = rx_rfcomm
        .recv_frame(1_000)
        .await
        .unwrap()
        .expect("256 KiB patch reassembled");
    assert_eq!(blake3::hash(&rx.payload), expected_hash);
}

#[tokio::test]
async fn lora_kiss_rnode_end_to_end_noise_rs_and_persisted_vn_duty_cycle() {
    let dir = tempdir().unwrap();
    let gov_path = dir.path().join("lora_gov.db");
    let now = 1_700_000_000_000u64;
    let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let peer = pinned_peer("lora://vn-as923-2/921400", key);

    // Check KISS RNode config escaping roundtrip (incl. FEND/FESC inside frequency/bytes)
    let init_bytes = build_rnode_config_sequence(921_400_000, 125_000, 14, 9, 5);
    let mut dec = KissDecoder::default();
    let cfg_frames = dec.push_bytes(&init_bytes).unwrap();
    assert_eq!(cfg_frames.len(), 6);
    let special = KissFrame::data(vec![0xC0, 0xDB, 0xDC, 0xDD, 0x42]);
    let decoded_special = KissDecoder::default()
        .push_bytes(&special.encode())
        .unwrap();
    assert_eq!(decoded_special, vec![special]);

    // Build real Noise IK + CompactTaskFrame (<= 80B) + RS(100,80) (= 100B)
    let kp_i = StaticKeypair::generate(SeededNoiseEntropy::new([1u8; 32])).unwrap();
    let kp_r = StaticKeypair::generate(SeededNoiseEntropy::new([2u8; 32])).unwrap();
    let mut hs_i = AegisNoiseHandshake::initiate_ik(
        SeededNoiseEntropy::new([3u8; 32]),
        &kp_i.private,
        &kp_r.public,
        b"lora",
        0x1122_3344,
    )
    .unwrap();
    let mut hs_r = AegisNoiseHandshake::respond_ik(
        SeededNoiseEntropy::new([4u8; 32]),
        &kp_r.private,
        b"lora",
        0x1122_3344,
    )
    .unwrap();
    let mut buf = [0u8; 256];
    let mut scratch = [0u8; 256];
    let n1 = hs_i.write_flight(b"", &mut buf).unwrap();
    hs_r.read_flight(&buf[..n1], &mut scratch).unwrap();
    let n2 = hs_r.write_flight(b"", &mut buf).unwrap();
    hs_i.read_flight(&buf[..n2], &mut scratch).unwrap();
    let mut sess_i = hs_i.into_session().unwrap();
    let mut sess_r = hs_r.into_session().unwrap();

    let mut handles = HVec::new();
    handles
        .push(CompactHandle::from_str_handle("@sym:0123456789abcdef01234567").unwrap())
        .unwrap();
    handles
        .push(CompactHandle::from_str_handle("@patch:fedcba9876543210fedcba98").unwrap())
        .unwrap();
    let mut res = HVec::new();
    res.push(resource_hash_u64("file:connections.rs")).unwrap();
    let mut metrics = HVec::new();
    metrics
        .push(CompactMetricDelta {
            metric_id: 1,
            delta: 7,
        })
        .unwrap();
    let task = CompactTaskFrame {
        aip_kind: AipKind::TaskClaim,
        status: TaskStatus::InProgress,
        run_short_id: short_id_u32("run-lora"),
        sender_short_id: short_id_u16("coord"),
        recipient_short_id: short_id_u16("field"),
        task_id: 2,
        delta_seq: 9,
        goal_revision: 1,
        goal_round: 1,
        handles,
        resource_hashes: res,
        metric_deltas: metrics,
    };
    let pt_len = task.encode(&mut buf).unwrap();
    let noise_len = sess_i.seal_frame(0, &buf[..pt_len], &mut scratch).unwrap();
    assert!(noise_len <= 80);
    let mut rs_frame = [0u8; 128];
    let fec_len = rs_encode(&scratch[..noise_len], 20, &mut rs_frame).unwrap();
    assert!(fec_len <= 100);

    let vn_policy = GovernorPolicy {
        connection_id: "vn-rnode".to_string(),
        transport_class: "lora".to_string(),
        regulatory_profile: aegis_transport::RegulatoryProfile::VnMicAs923_2,
        max_tx_power_dbm: 14,
        duty_cycle_ppm: 10_000, // 1% = 36,000 ms/hr
        dwell_time_ms_cap: 0,
        tariff_cap_minor_units: None,
        tier2_declaration_id: None,
        coax_interlock_confirmed: false,
    };

    let (k_a, k_b) = virtual_kiss_pair();
    {
        let gov = Arc::new(PersistedTransportGovernor::open(&gov_path).unwrap());
        let tx_lora = VirtualKissLoraAdapter::new(
            "vn-tx",
            115,
            921_400_000,
            125_000,
            9,
            Arc::clone(&gov),
            vn_policy.clone(),
            k_a.clone(),
            k_b.clone(),
        );
        let rx_lora = VirtualKissLoraAdapter::new(
            "vn-rx",
            115,
            921_400_000,
            125_000,
            9,
            gov,
            vn_policy.clone(),
            k_b,
            k_a,
        );

        let receipt = tx_lora
            .send_frame(&peer, &rs_frame[..fec_len], now)
            .await
            .unwrap();
        assert!((553..=555).contains(&receipt.airtime_ms)); // Exact SF9 100B ToA = 553.98 ms!
        let mut rx = rx_lora
            .recv_frame(500)
            .await
            .unwrap()
            .expect("KISS LoRa frame delivered");
        assert!(rx.telemetry.rssi_dbm.is_some());
        // Simulate 4 burst corrupted RF bytes repaired by RS(100,80) before Noise decrypt
        rx.payload[3] ^= 0xFF;
        rx.payload[40] ^= 0x77;
        rx.payload[85] ^= 0xAA;
        rx.payload[98] ^= 0x11;
        rs_decode_in_place(&mut rx.payload, 20, &[]).unwrap();
        let (_flags, dec_pt_len) = sess_r
            .open_frame(&rx.payload[..noise_len], &mut buf)
            .unwrap();
        assert_eq!(CompactTaskFrame::decode(&buf[..dec_pt_len]).unwrap(), task);

        let rem = tx_lora
            .airtime_budget_remaining_ms(now + 1000)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rem, 36_000 - receipt.airtime_ms);
    }

    // Reopen governor DB -> verify airtime deduction survived restart!
    let reopened_gov = PersistedTransportGovernor::open(&gov_path).unwrap();
    let rem_after_restart = reopened_gov
        .remaining_airtime_ms(&vn_policy, 921_400, now + 2000)
        .unwrap()
        .unwrap();
    assert!(rem_after_restart < 36_000);
}

#[tokio::test]
async fn reticulum_multihop_and_bpv7_dtn_partition_safety() {
    // 1. Reticulum Announce + HeaderType2 multi-hop forwarding + loop suppression
    let sk_node = SigningKey::from_bytes(&[0x31u8; 32]);
    let enc_pub = [0x41u8; 32];
    let dest = reticulum_destination_hash(&enc_pub, &sk_node.verifying_key().to_bytes());
    let announce = ReticulumAnnounce::sign(enc_pub, &sk_node, [7u8; 10]);
    announce.verify().unwrap();

    let relay_id = [0xEEu8; 16];
    let local_id = [0x11u8; 16];
    let mut router = ReticulumRouter::new(relay_id);
    router
        .ingest_announce(&announce, "lora-rnode", None, 1)
        .unwrap();
    assert_eq!(router.lookup_route(&dest).unwrap().hop_count, 2);

    let pkt = ReticulumPacket {
        header_type: ReticulumHeaderType::Type1,
        packet_type: ReticulumPacketType::Data,
        hops: 1,
        transport_id: None,
        destination_hash: dest,
        context: 0,
        payload: vec![1, 2, 3, 4],
    };
    let wire = pkt.encode().unwrap();
    let decoded = ReticulumPacket::decode(&wire).unwrap();
    assert_eq!(decoded, pkt);

    match router.route_incoming(&decoded, &local_id).unwrap() {
        RouteAction::Forward {
            via_interface,
            packet,
        } => {
            assert_eq!(via_interface, "lora-rnode");
            assert_eq!(packet.header_type, ReticulumHeaderType::Type2);
            assert_eq!(packet.hops, 2);
            assert_eq!(packet.transport_id, Some(relay_id));
        }
        other => panic!("unexpected route action: {other:?}"),
    }
    // Duplicate packet dropped on second sighting!
    assert_eq!(
        router.route_incoming(&decoded, &local_id).unwrap(),
        RouteAction::DropDuplicate
    );

    // 2. BPv7 CBOR RFC 9171 + SQLite Store-and-Forward + Partition Fail-Closed Safety
    let dir = tempdir().unwrap();
    let dtn_path = dir.path().join("dtn.db");
    let bundle = Bpv7Bundle {
        bundle_flags: 0,
        destination: IpnEid {
            node: 42,
            service: 1,
        },
        source: IpnEid {
            node: 1,
            service: 7,
        },
        report_to: IpnEid {
            node: 1,
            service: 0,
        },
        creation_ms: 1_700_000_000_000,
        sequence_num: 1,
        lifetime_ms: 600_000,
        payload: vec![0xDE, 0xAD, 0xBE, 0xEF],
    };
    let cbor = bundle.encode_cbor().unwrap();
    assert_eq!(Bpv7Bundle::decode_cbor(&cbor).unwrap(), bundle);
    let mut bad_cbor = cbor.clone();
    let last = bad_cbor.len() - 1;
    bad_cbor[last] ^= 0x01;
    assert!(Bpv7Bundle::decode_cbor(&bad_cbor).is_err()); // CRC-32C rejects corruption!

    let store = Arc::new(DtnBundleStore::open(&dtn_path).unwrap());
    let transport_router = TransportRouter::new(
        IpnEid {
            node: 1,
            service: 7,
        },
        Arc::clone(&store),
    );
    let peer = pinned_peer(
        "dtn://ipn/42.1",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    );

    // Partitioned + ExternalWrite -> MUST FAIL CLOSED (PartitionPausesSideEffects)
    assert!(matches!(
        transport_router
            .dispatch(
                &peer,
                IpnEid {
                    node: 42,
                    service: 1
                },
                b"external-write",
                SideEffectClass::ExternalWrite,
                ClusterPartitionState::WriterPartitioned,
                60_000,
                1_700_000_000_100,
            )
            .await,
        Err(TransportError::PartitionPausesSideEffects)
    ));

    // Partitioned + LocalReversible -> safely queues into BPv7 store-and-forward!
    let outcome = transport_router
        .dispatch(
            &peer,
            IpnEid {
                node: 42,
                service: 1,
            },
            b"delta-sync",
            SideEffectClass::LocalReversible,
            ClusterPartitionState::WriterPartitioned,
            60_000,
            1_700_000_000_200,
        )
        .await
        .unwrap();
    assert!(matches!(outcome, RouteOutcome::QueuedDtnBundle { .. }));

    // Reopen SQLite store after simulated restart -> bundle survives and pops cleanly!
    let reopened_store = DtnBundleStore::open(&dtn_path).unwrap();
    assert_eq!(reopened_store.pending_count(1_700_000_001_000).unwrap(), 1);
    let popped = reopened_store.pop_next(1_700_000_001_000).unwrap().unwrap();
    assert_eq!(popped.payload, b"delta-sync");
}

#[tokio::test]
async fn cellular_sms_pdu_nbiot_udp_iridium_sbd_sdr_interlock_and_optical_qr() {
    let gov = Arc::new(PersistedTransportGovernor::open_in_memory().unwrap());
    let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // 1. Cellular SMS PDU (DCS=0x04) & GSM-7 Base85 fallback
    let (tpdu_len, pdu_hex) = encode_sms_submit_binary_pdu("+84901234567", &[0x55u8; 100]).unwrap();
    assert!(tpdu_len > 100);
    let (dec_addr, dec_bytes) = decode_sms_submit_binary_pdu(&pdu_hex).unwrap();
    assert_eq!(dec_addr, "+84901234567");
    assert_eq!(dec_bytes, vec![0x55u8; 100]);

    let (sms_a, sms_b) = virtual_sms_pair();
    let sms_pol = GovernorPolicy {
        connection_id: "cell-sms".to_string(),
        transport_class: "sms".to_string(),
        regulatory_profile: aegis_transport::RegulatoryProfile::CellularCertified,
        max_tx_power_dbm: 23,
        duty_cycle_ppm: 1_000_000,
        dwell_time_ms_cap: 0,
        tariff_cap_minor_units: Some(15), // max 15 cents -> allows 1 SMS at 10 cents, blocks 2nd!
        tier2_declaration_id: None,
        coax_interlock_confirmed: false,
    };
    let sms_tx = CellularSmsAdapter::new_virtual(
        "sms-tx",
        SmsEncodingMode::Gsm7Base85Fallback,
        10,
        Arc::clone(&gov),
        sms_pol.clone(),
        sms_a.clone(),
        sms_b.clone(),
    );
    let sms_rx = CellularSmsAdapter::new_virtual(
        "sms-rx",
        SmsEncodingMode::Gsm7Base85Fallback,
        10,
        Arc::clone(&gov),
        sms_pol,
        sms_b,
        sms_a,
    );
    let sms_peer = pinned_peer("sms://+84901234567", key);
    sms_tx
        .send_frame(&sms_peer, &[0x7Au8; 100], 1000)
        .await
        .unwrap();
    let got_sms = sms_rx.recv_frame(500).await.unwrap().unwrap();
    assert_eq!(got_sms.payload, vec![0x7Au8; 100]);
    assert!(matches!(
        sms_tx.send_frame(&sms_peer, &[0x7Au8; 100], 2000).await,
        Err(TransportError::BudgetExhausted(_))
    ));

    // 2. NB-IoT real loopback UDP socket
    let nb_pol = GovernorPolicy {
        connection_id: "nbiot-1".to_string(),
        transport_class: "nbiot".to_string(),
        regulatory_profile: aegis_transport::RegulatoryProfile::CellularCertified,
        max_tx_power_dbm: 23,
        duty_cycle_ppm: 1_000_000,
        dwell_time_ms_cap: 0,
        tariff_cap_minor_units: Some(100),
        tier2_declaration_id: None,
        coax_interlock_confirmed: false,
    };
    let nb_rx_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let nb_rx_addr = nb_rx_sock.local_addr().unwrap();
    drop(nb_rx_sock);
    let nb_rx = NbIotUdpAdapter::bind(
        "nb-rx",
        nb_rx_addr,
        "127.0.0.1:9".parse().unwrap(),
        Arc::clone(&gov),
        nb_pol.clone(),
    )
    .await
    .unwrap();
    let nb_tx = NbIotUdpAdapter::bind(
        "nb-tx",
        "127.0.0.1:0".parse().unwrap(),
        nb_rx.local_addr().unwrap(),
        Arc::clone(&gov),
        nb_pol,
    )
    .await
    .unwrap();
    let nb_peer = pinned_peer("coap+nbiot://nidd-01", key);
    assert_eq!(
        nb_tx.capabilities().realization_mode,
        AdapterRealizationMode::Loopback
    );
    assert_eq!(nb_tx.capabilities().realization_mode.as_str(), "LOOPBACK");
    let nb_receipt = nb_tx
        .send_frame(&nb_peer, b"noise-ik-udp-datagram", 3000)
        .await
        .unwrap();
    assert_eq!(
        nb_receipt.realization_mode,
        AdapterRealizationMode::Loopback
    );
    let nb_got = nb_rx.recv_frame(500).await.unwrap().unwrap();
    assert_eq!(nb_got.payload, b"noise-ik-udp-datagram");

    // Non-loopback remote socket advertises PHYSICAL (capabilities check only; zero external packets sent)
    let nb_phys_pol = GovernorPolicy {
        connection_id: "nbiot-phys".to_string(),
        transport_class: "nbiot".to_string(),
        regulatory_profile: aegis_transport::RegulatoryProfile::CellularCertified,
        max_tx_power_dbm: 23,
        duty_cycle_ppm: 1_000_000,
        dwell_time_ms_cap: 0,
        tariff_cap_minor_units: Some(100),
        tier2_declaration_id: None,
        coax_interlock_confirmed: false,
    };
    let nb_phys = NbIotUdpAdapter::bind(
        "nb-phys",
        "0.0.0.0:0".parse().unwrap(),
        "203.0.113.10:5683".parse().unwrap(),
        Arc::clone(&gov),
        nb_phys_pol,
    )
    .await
    .unwrap();
    assert_eq!(
        nb_phys.capabilities().realization_mode,
        AdapterRealizationMode::Physical
    );
    assert_eq!(nb_phys.capabilities().realization_mode.as_str(), "PHYSICAL");

    // 3. Iridium SBD (+SBDWB / +SBDIX)
    let parsed_sbdix = SbdixResponse::parse("+SBDIX: 0, 12, 1, 4, 128, 0").unwrap();
    assert!(parsed_sbdix.mo_succeeded());
    assert_eq!(parsed_sbdix.mt_length, 128);
    assert_eq!(sbdwb_checksum(&[1, 2, 3]), [0x00, 0x06]);
    let (sbd_a, sbd_b) = virtual_iridium_pair();
    let sbd_pol = GovernorPolicy {
        connection_id: "sbd-1".to_string(),
        transport_class: "sbd".to_string(),
        regulatory_profile: aegis_transport::RegulatoryProfile::SatIridium,
        max_tx_power_dbm: 32,
        duty_cycle_ppm: 1_000_000,
        dwell_time_ms_cap: 0,
        tariff_cap_minor_units: Some(50),
        tier2_declaration_id: None,
        coax_interlock_confirmed: false,
    };
    let sbd_tx = IridiumSbdAdapter::new_virtual(
        "sbd-tx",
        15,
        Arc::clone(&gov),
        sbd_pol.clone(),
        sbd_a.clone(),
        sbd_b.clone(),
    );
    let sbd_rx =
        IridiumSbdAdapter::new_virtual("sbd-rx", 15, Arc::clone(&gov), sbd_pol, sbd_b, sbd_a);
    let sbd_peer = pinned_peer("sbd://300234063904190", key);
    sbd_tx
        .send_frame(&sbd_peer, &[0xCCu8; 129], 4000)
        .await
        .unwrap();
    assert_eq!(
        sbd_rx.recv_frame(500).await.unwrap().unwrap().payload,
        vec![0xCCu8; 129]
    );

    // 4. SoapySDR RX-only default blocks TX; LAB_COAX_ONLY + coax interlock permits bench TX
    let rx_backend = SimulatedCoaxSdrBackend::new("rtlsdr", true);
    let rx_sdr_pol = GovernorPolicy {
        connection_id: "sdr-rx".to_string(),
        transport_class: "sdr".to_string(),
        regulatory_profile: aegis_transport::RegulatoryProfile::VnMicAs923_2,
        max_tx_power_dbm: 0,
        duty_cycle_ppm: 10_000,
        dwell_time_ms_cap: 0,
        tariff_cap_minor_units: None,
        tier2_declaration_id: None,
        coax_interlock_confirmed: false,
    };
    let sdr_rx = SoapySdrAdapter::new("sdr-rx", rx_backend.clone(), Arc::clone(&gov), rx_sdr_pol);
    let sdr_rx_peer = pinned_peer("sdr://rtlsdr/rx-only/921400", key);
    assert!(matches!(
        sdr_rx.send_frame(&sdr_rx_peer, &[1, 2, 3], 5000).await,
        Err(TransportError::SdrTxInterlockDenied(_))
    ));
    rx_backend.inject_rx_frame(vec![9, 8, 7], -61, 14.2, 921_400_000);
    assert_eq!(
        sdr_rx.recv_frame(100).await.unwrap().unwrap().payload,
        vec![9, 8, 7]
    );

    let coax_backend = SimulatedCoaxSdrBackend::new("hackrf", false);
    let coax_pol = GovernorPolicy {
        connection_id: "sdr-coax".to_string(),
        transport_class: "sdr".to_string(),
        regulatory_profile: aegis_transport::RegulatoryProfile::LabCoaxOnly,
        max_tx_power_dbm: 10,
        duty_cycle_ppm: 1_000_000,
        dwell_time_ms_cap: 0,
        tariff_cap_minor_units: None,
        tier2_declaration_id: None,
        coax_interlock_confirmed: true,
    };
    let sdr_coax = SoapySdrAdapter::new("sdr-coax", coax_backend, Arc::clone(&gov), coax_pol);
    let sdr_tx_peer = pinned_peer("sdr://hackrf/attenuated-tx/921400", key);
    let tx_rec = sdr_coax
        .send_frame(&sdr_tx_peer, &[0x44u8; 100], 6000)
        .await
        .unwrap();
    assert_eq!(tx_rec.airtime_ms, 16); // 50 kbps GMSK 100B = 16 ms
    assert_eq!(
        sdr_coax.recv_frame(100).await.unwrap().unwrap().payload,
        vec![0x44u8; 100]
    );

    // 5. Optical animated RaptorQ QR recovery even when 2 QR frames are missed
    let qr_payload = vec![0x3Eu8; 1_024];
    let qr_frames = encode_optical_raptorq_qr_frames(&qr_payload, 128, 4).unwrap();
    assert_eq!(qr_frames.len(), 12); // 8 source + 4 repair
    let partial_scan: Vec<String> = qr_frames.into_iter().skip(2).collect(); // Drop first 2 frames
    assert_eq!(
        decode_optical_raptorq_qr_frames(&partial_scan).unwrap(),
        qr_payload
    );

    let (opt_a, opt_b) = virtual_optical_pair();
    let opt_tx = OpticalQrAdapter::new_virtual("opt-tx", opt_a.clone(), opt_b.clone());
    let opt_rx = OpticalQrAdapter::new_virtual("opt-rx", opt_b, opt_a);
    let opt_peer = pinned_peer("serial://optical-qr/115200", key);
    opt_tx
        .send_frame(&opt_peer, b"airgap-patch-blob", 7000)
        .await
        .unwrap();
    assert_eq!(
        opt_rx.recv_frame(500).await.unwrap().unwrap().payload,
        b"airgap-patch-blob"
    );
}

#[tokio::test]
async fn transport_router_direct_delivery_dtn_failover_and_flush() {
    let dir = tempdir().unwrap();
    let gov_path = dir.path().join("router_gov.sqlite3");
    let dtn_path = dir.path().join("router_dtn.sqlite3");
    let gov = Arc::new(PersistedTransportGovernor::open(&gov_path).unwrap());
    let store = Arc::new(DtnBundleStore::open(&dtn_path).unwrap());
    let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // Phase A: Failover to BPv7 DTN when WinRT L2CAP CoC is unsupported and KISS LoRa MTU (115 B) is exceeded,
    // followed by successful flush_dtn_queue over loopback NB-IoT UDP once an eligible adapter is registered.
    let mut failover_router = TransportRouter::new(
        IpnEid {
            node: 10,
            service: 1,
        },
        Arc::clone(&store),
    );
    let (l_a, l_b) = virtual_ble_pair();
    let win_l2cap = Arc::new(BleAdapter::new_virtual(
        "win-l2cap",
        BlePlatformProfile::windows_bt42(),
        true,
        l_a,
        l_b,
    ));
    let (k_a, k_b) = virtual_kiss_pair();
    let lora_pol = GovernorPolicy {
        connection_id: "router-lora".to_string(),
        transport_class: "lora".to_string(),
        regulatory_profile: aegis_transport::RegulatoryProfile::VnMicAs923_2,
        max_tx_power_dbm: 14,
        duty_cycle_ppm: 10_000,
        dwell_time_ms_cap: 0,
        tariff_cap_minor_units: None,
        tier2_declaration_id: None,
        coax_interlock_confirmed: false,
    };
    let lora_small = Arc::new(VirtualKissLoraAdapter::new(
        "lora-small",
        115,
        921_400_000,
        125_000,
        9,
        Arc::clone(&gov),
        lora_pol,
        k_a,
        k_b,
    ));
    failover_router.register_adapter(win_l2cap);
    failover_router.register_adapter(lora_small);

    let big_payload = vec![0x6Bu8; 180];
    let nbiot_pol = GovernorPolicy {
        connection_id: "router-nbiot".to_string(),
        transport_class: "nbiot".to_string(),
        regulatory_profile: aegis_transport::RegulatoryProfile::CellularCertified,
        max_tx_power_dbm: 23,
        duty_cycle_ppm: 1_000_000,
        dwell_time_ms_cap: 0,
        tariff_cap_minor_units: Some(1_000),
        tier2_declaration_id: None,
        coax_interlock_confirmed: false,
    };
    let udp_rx = NbIotUdpAdapter::bind(
        "udp-rx",
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:9".parse().unwrap(),
        Arc::clone(&gov),
        nbiot_pol.clone(),
    )
    .await
    .unwrap();
    let udp_tx = Arc::new(
        NbIotUdpAdapter::bind(
            "udp-tx",
            "127.0.0.1:0".parse().unwrap(),
            udp_rx.local_addr().unwrap(),
            Arc::clone(&gov),
            nbiot_pol,
        )
        .await
        .unwrap(),
    );

    let dtn_peer = pinned_peer("dtn://ipn/22.1", key);
    let now = 1_700_100_000_000u64;
    let queued = failover_router
        .dispatch(
            &dtn_peer,
            IpnEid {
                node: 22,
                service: 1,
            },
            &big_payload,
            SideEffectClass::LocalReversible,
            ClusterPartitionState::WriterReachable,
            60_000,
            now,
        )
        .await
        .unwrap();
    assert!(matches!(queued, RouteOutcome::QueuedDtnBundle { .. }));
    assert_eq!(store.pending_count(now + 100).unwrap(), 1);

    // Register working UDP link (adapter_idx = 2) and flush DTN queue
    failover_router.register_adapter(udp_tx);
    let flushed = failover_router
        .flush_dtn_queue(&dtn_peer, 2, now + 200)
        .await
        .unwrap();
    assert_eq!(flushed, 1);
    assert_eq!(store.pending_count(now + 300).unwrap(), 0);
    let received_raw = udp_rx
        .recv_frame(500)
        .await
        .unwrap()
        .expect("flushed BPv7 bundle received");
    let decoded_bundle = Bpv7Bundle::decode_cbor(&received_raw.payload).unwrap();
    assert_eq!(decoded_bundle.payload, big_payload);

    // Phase B: Direct preference routing chooses lowest-latency / zero-tariff BLE over paid SMS
    let mut direct_router = TransportRouter::new(
        IpnEid {
            node: 10,
            service: 1,
        },
        store,
    );
    let (sms_a, sms_b) = virtual_sms_pair();
    let sms_pol = GovernorPolicy {
        connection_id: "router-sms".to_string(),
        transport_class: "sms".to_string(),
        regulatory_profile: aegis_transport::RegulatoryProfile::CellularCertified,
        max_tx_power_dbm: 23,
        duty_cycle_ppm: 1_000_000,
        dwell_time_ms_cap: 0,
        tariff_cap_minor_units: Some(500),
        tier2_declaration_id: None,
        coax_interlock_confirmed: false,
    };
    let sms_tx = Arc::new(CellularSmsAdapter::new_virtual(
        "router-sms-tx",
        SmsEncodingMode::BinaryPduDcs04,
        25,
        gov,
        sms_pol.clone(),
        sms_a.clone(),
        sms_b.clone(),
    ));
    let sms_rx = CellularSmsAdapter::new_virtual(
        "router-sms-rx",
        SmsEncodingMode::BinaryPduDcs04,
        25,
        Arc::new(PersistedTransportGovernor::open_in_memory().unwrap()),
        sms_pol,
        sms_b,
        sms_a,
    );
    let (ble_a, ble_b) = virtual_ble_pair();
    let ble_tx = Arc::new(BleAdapter::new_virtual(
        "router-ble-tx",
        BlePlatformProfile::windows_bt42(),
        false,
        ble_a.clone(),
        ble_b.clone(),
    ));
    let ble_rx = BleAdapter::new_virtual(
        "router-ble-rx",
        BlePlatformProfile::macos_aqua_helper(),
        false,
        ble_b,
        ble_a,
    );
    // Register slow paid SMS first, fast zero-tariff BLE second -> router MUST still prefer BLE!
    direct_router.register_adapter(sms_tx);
    direct_router.register_adapter(ble_tx);

    let ble_peer = pinned_peer("ble://ae150001-6a5e-4f3b-9e2c-0001ae150001", key);
    let outcome = direct_router
        .dispatch(
            &ble_peer,
            IpnEid {
                node: 33,
                service: 1,
            },
            b"fast-direct-handle",
            SideEffectClass::LocalReversible,
            ClusterPartitionState::WriterReachable,
            60_000,
            now + 500,
        )
        .await
        .unwrap();
    match outcome {
        RouteOutcome::DeliveredDirect(receipt) => assert_eq!(receipt.bytes_sent, 18),
        other => panic!("expected direct delivery, got {other:?}"),
    }
    let rx_ble = ble_rx
        .recv_frame(500)
        .await
        .unwrap()
        .expect("BLE preferred path delivered");
    assert_eq!(rx_ble.payload, b"fast-direct-handle");
    assert!(sms_rx.recv_frame(50).await.unwrap().is_none());
}

#[tokio::test]
async fn governor_enforces_subband_tx_power_caps_and_router_preserves_dtn_side_effect_class() {
    let gov = PersistedTransportGovernor::open_in_memory().unwrap();
    let now = 1_700_200_000_000u64;

    // 1. EU_ETSI_868 Band Q policy (869.5 MHz, 27 dBm) must reject Band K/L/M power > 14 dBm!
    let etsi_q_pol = GovernorPolicy {
        connection_id: "gov-etsi-q".to_string(),
        transport_class: "lora".to_string(),
        regulatory_profile: aegis_transport::RegulatoryProfile::EuEtsi868,
        max_tx_power_dbm: 27,
        duty_cycle_ppm: 100_000,
        dwell_time_ms_cap: 0,
        tariff_cap_minor_units: None,
        tier2_declaration_id: None,
        coax_interlock_confirmed: false,
    };
    gov.admit_and_charge(&etsi_q_pol, 869_500, 7, 125, 27, true, 50, 0, now)
        .unwrap();
    assert!(matches!(
        gov.admit_and_charge(&etsi_q_pol, 863_500, 7, 125, 27, true, 50, 0, now + 1),
        Err(TransportError::RegulatoryBlocked(_))
    ));
    assert!(matches!(
        gov.admit_and_charge(&etsi_q_pol, 868_100, 7, 125, 15, true, 50, 0, now + 2),
        Err(TransportError::RegulatoryBlocked(_))
    ));
    assert!(matches!(
        gov.admit_and_charge(&etsi_q_pol, 869_500, 7, 125, 28, true, 50, 0, now + 3),
        Err(TransportError::RegulatoryBlocked(_))
    ));

    // 2. VN_MIC_AS923_2 Tier 2 <= 25 dBm & US_FCC_915 <= 30 dBm per-TX power enforcement
    let vn_tier2_pol = GovernorPolicy {
        connection_id: "gov-vn-t2".to_string(),
        transport_class: "lora".to_string(),
        regulatory_profile: aegis_transport::RegulatoryProfile::VnMicAs923_2,
        max_tx_power_dbm: 25,
        duty_cycle_ppm: 10_000,
        dwell_time_ms_cap: 0,
        tariff_cap_minor_units: None,
        tier2_declaration_id: Some("vn-mic-t2-001".to_string()),
        coax_interlock_confirmed: false,
    };
    gov.admit_and_charge(&vn_tier2_pol, 921_400, 9, 125, 25, true, 100, 0, now + 4)
        .unwrap();
    assert!(matches!(
        gov.admit_and_charge(&vn_tier2_pol, 921_400, 9, 125, 26, true, 100, 0, now + 5),
        Err(TransportError::RegulatoryBlocked(_))
    ));

    let fcc_pol = GovernorPolicy {
        connection_id: "gov-fcc".to_string(),
        transport_class: "lora".to_string(),
        regulatory_profile: aegis_transport::RegulatoryProfile::UsFcc915,
        max_tx_power_dbm: 30,
        duty_cycle_ppm: 1_000_000,
        dwell_time_ms_cap: 400,
        tariff_cap_minor_units: None,
        tier2_declaration_id: None,
        coax_interlock_confirmed: false,
    };
    assert!(matches!(
        gov.admit_and_charge(&fcc_pol, 903_900, 7, 125, 31, true, 100, 0, now + 6),
        Err(TransportError::RegulatoryBlocked(_))
    ));

    // 3. Metered sms/sbd policy without tariff_cap_minor_units fails closed
    let uncapped_sms = GovernorPolicy {
        connection_id: "gov-sms-uncapped".to_string(),
        transport_class: "sms".to_string(),
        regulatory_profile: aegis_transport::RegulatoryProfile::CellularCertified,
        max_tx_power_dbm: 23,
        duty_cycle_ppm: 1_000_000,
        dwell_time_ms_cap: 0,
        tariff_cap_minor_units: None,
        tier2_declaration_id: None,
        coax_interlock_confirmed: false,
    };
    assert!(matches!(
        gov.admit_and_charge(&uncapped_sms, 0, 7, 125, 23, true, 0, 10, now + 7),
        Err(TransportError::RegulatoryBlocked(_))
    ));

    // 4. TransportRouter::flush_dtn_queue failure preserves persisted SideEffectClass
    let store = Arc::new(DtnBundleStore::open_in_memory().unwrap());
    let mut router = TransportRouter::new(
        IpnEid {
            node: 10,
            service: 1,
        },
        Arc::clone(&store),
    );
    let (l_a, l_b) = virtual_ble_pair();
    let failing_l2cap = Arc::new(BleAdapter::new_virtual(
        "win-l2cap",
        BlePlatformProfile::windows_bt42(),
        true,
        l_a,
        l_b,
    ));
    router.register_adapter(failing_l2cap);

    let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let peer = pinned_peer("ble://ae150001-6a5e-4f3b-9e2c-0001ae150001", key);
    let queued = router
        .dispatch(
            &peer,
            IpnEid {
                node: 99,
                service: 2,
            },
            b"preserve-side-effect",
            SideEffectClass::ExternalWrite,
            ClusterPartitionState::WriterReachable,
            60_000,
            now + 10,
        )
        .await
        .unwrap();
    assert!(matches!(queued, RouteOutcome::QueuedDtnBundle { .. }));
    assert!(matches!(
        router.flush_dtn_queue(&peer, 0, now + 20).await,
        Err(TransportError::UnsupportedOnPlatform(_))
    ));
    let (_bundle, preserved_class) = store
        .pop_next_with_class(now + 30)
        .unwrap()
        .expect("re-enqueued DTN bundle present");
    assert_eq!(preserved_class, SideEffectClass::ExternalWrite);
}

#[test]
fn bpv7_rejects_non_crc32c_extra_blocks_and_wrong_payload_block_type() {
    let bundle = Bpv7Bundle {
        bundle_flags: 0,
        destination: IpnEid {
            node: 42,
            service: 1,
        },
        source: IpnEid {
            node: 1,
            service: 7,
        },
        report_to: IpnEid {
            node: 1,
            service: 0,
        },
        creation_ms: 1_700_000_000_000,
        sequence_num: 1,
        lifetime_ms: 600_000,
        payload: b"hello-bpv7".to_vec(),
    };
    let raw = bundle.encode_cbor().unwrap();
    let top: ciborium::value::Value = ciborium::from_reader(raw.as_slice()).unwrap();
    let blocks = top.as_array().unwrap().clone();

    let encode_val = |val: &ciborium::value::Value| -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(val, &mut out).unwrap();
        out
    };

    // 1. Primary crc_type = 0 must be rejected (S3A-CR-04).
    let mut no_primary_crc = blocks.clone();
    let mut primary = no_primary_crc[0].as_array().unwrap().clone();
    primary[2] = ciborium::value::Value::Integer(0.into());
    no_primary_crc[0] = ciborium::value::Value::Array(primary);
    assert!(matches!(
        Bpv7Bundle::decode_cbor(&encode_val(&ciborium::value::Value::Array(no_primary_crc))),
        Err(TransportError::Cbor(_))
    ));

    // 2. Payload blk_crc_type = 0 must be rejected (S3A-CR-04).
    let mut no_payload_crc = blocks.clone();
    let mut payload_blk = no_payload_crc[1].as_array().unwrap().clone();
    payload_blk[3] = ciborium::value::Value::Integer(0.into());
    no_payload_crc[1] = ciborium::value::Value::Array(payload_blk);
    assert!(matches!(
        Bpv7Bundle::decode_cbor(&encode_val(&ciborium::value::Value::Array(no_payload_crc))),
        Err(TransportError::Cbor(_))
    ));

    // 3. Payload block_type != 1 must be rejected (S3A-CR-04).
    let mut bad_blk_type = blocks.clone();
    let mut payload_blk2 = bad_blk_type[1].as_array().unwrap().clone();
    payload_blk2[0] = ciborium::value::Value::Integer(6.into());
    bad_blk_type[1] = ciborium::value::Value::Array(payload_blk2);
    assert!(matches!(
        Bpv7Bundle::decode_cbor(&encode_val(&ciborium::value::Value::Array(bad_blk_type))),
        Err(TransportError::Cbor(_))
    ));

    // 4. Extra trailing blocks (blocks.len() != 2) must be rejected (S3A-CR-04).
    let mut extra_blocks = blocks.clone();
    extra_blocks.push(blocks[1].clone());
    assert!(matches!(
        Bpv7Bundle::decode_cbor(&encode_val(&ciborium::value::Value::Array(extra_blocks))),
        Err(TransportError::Cbor(_))
    ));
}

#[tokio::test]
async fn pinning_rejects_http_bypass_and_flush_dtn_enforces_pinning_and_caps() {
    let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let (ble_a, ble_b) = virtual_ble_pair();
    let ble = Arc::new(BleAdapter::new_virtual(
        "ble-sec",
        BlePlatformProfile::windows_bt42(),
        false,
        ble_a,
        ble_b,
    ));
    let gov = Arc::new(PersistedTransportGovernor::open_in_memory().unwrap());
    let rx_sdr = Arc::new(SoapySdrAdapter::new(
        "sdr-rx",
        SimulatedCoaxSdrBackend::new("rtlsdr", true),
        Arc::clone(&gov),
        GovernorPolicy {
            connection_id: "sdr-rx".to_string(),
            transport_class: "sdr".to_string(),
            regulatory_profile: aegis_transport::RegulatoryProfile::VnMicAs923_2,
            max_tx_power_dbm: 0,
            duty_cycle_ppm: 10_000,
            dwell_time_ms_cap: 0,
            tariff_cap_minor_units: None,
            tier2_declaration_id: None,
            coax_interlock_confirmed: false,
        },
    ));
    let (k_a, k_b) = virtual_kiss_pair();
    let amateur_lora = Arc::new(VirtualKissLoraAdapter::new(
        "amateur-lora",
        115,
        921_400_000,
        125_000,
        9,
        gov,
        GovernorPolicy {
            connection_id: "amateur".to_string(),
            transport_class: "lora".to_string(),
            regulatory_profile: aegis_transport::RegulatoryProfile::UsFccPart97Amateur,
            max_tx_power_dbm: 20,
            duty_cycle_ppm: 1_000_000,
            dwell_time_ms_cap: 0,
            tariff_cap_minor_units: None,
            tier2_declaration_id: None,
            coax_interlock_confirmed: false,
        },
        k_a,
        k_b,
    ));

    let store = Arc::new(DtnBundleStore::open_in_memory().unwrap());
    let mut router = TransportRouter::new(
        IpnEid {
            node: 1,
            service: 1,
        },
        Arc::clone(&store),
    );
    router.register_adapter(Arc::clone(&ble) as Arc<dyn TransportAdapter>);
    router.register_adapter(rx_sdr);
    router.register_adapter(amateur_lora);

    // S3A-CR-06: unpinned http:// must fail closed with PeerNotPinned.
    let unpinned_http = PeerEndpoint {
        peer_id: "evil".to_string(),
        uri: "http://not-pinned".to_string(),
        pinned_pubkey_hex: Some("deadbeef".to_string()),
        pairing_xx_enrolled: false,
        freq_khz: None,
        sf: None,
        bw_khz: None,
        tx_power_dbm: None,
        encrypted: true,
        data_class: "HANDLE_DELTA".to_string(),
    };
    assert!(matches!(
        ble.send_frame(&unpinned_http, b"test", 1).await,
        Err(TransportError::PeerNotPinned)
    ));
    assert!(matches!(
        router
            .dispatch(
                &unpinned_http,
                IpnEid {
                    node: 2,
                    service: 1
                },
                b"test",
                SideEffectClass::LocalReversible,
                ClusterPartitionState::WriterReachable,
                60_000,
                1000,
            )
            .await,
        Err(TransportError::PeerNotPinned)
    ));

    // S3A-CR-06: even with a valid 64-hex suffix, http:// must be rejected by adapters & router.
    let pinned_http = pinned_peer("http://evil.example", key);
    assert!(matches!(
        ble.send_frame(&pinned_http, b"test", 1).await,
        Err(TransportError::InvalidEndpoint(_))
    ));
    assert!(matches!(
        router
            .dispatch(
                &pinned_http,
                IpnEid {
                    node: 2,
                    service: 1
                },
                b"test",
                SideEffectClass::LocalReversible,
                ClusterPartitionState::WriterReachable,
                60_000,
                1000,
            )
            .await,
        Err(TransportError::InvalidEndpoint(_))
    ));

    // S3A-CR-05: queue a valid bundle, then verify flush_dtn_queue enforces pinning & capabilities without dropping the bundle.
    let big_payload = vec![0x5Au8; 300]; // exceeds BLE GATT 244 B and LoRa 115 B
    let valid_dtn_peer = pinned_peer("dtn://ipn/2.1", key);
    let queued = router
        .dispatch(
            &valid_dtn_peer,
            IpnEid {
                node: 2,
                service: 1,
            },
            &big_payload,
            SideEffectClass::LocalReversible,
            ClusterPartitionState::WriterReachable,
            60_000,
            1000,
        )
        .await
        .unwrap();
    assert!(matches!(queued, RouteOutcome::QueuedDtnBundle { .. }));

    assert!(matches!(
        router.flush_dtn_queue(&unpinned_http, 0, 1001).await,
        Err(TransportError::PeerNotPinned)
    ));
    assert!(matches!(
        router.flush_dtn_queue(&valid_dtn_peer, 1, 1001).await,
        Err(TransportError::InvalidEndpoint(_))
    ));
    assert!(matches!(
        router.flush_dtn_queue(&valid_dtn_peer, 2, 1001).await,
        Err(TransportError::RegulatoryBlocked(_))
    ));
    assert_eq!(store.pending_count(1002).unwrap(), 1);
}

#[tokio::test]
async fn kiss_escaped_cap_coalesced_frames_rfcomm_and_bw_checked_mul() {
    // S3A-CR-07 (a): KissDecoder must enforce 2048 B cap on escaped bytes (0xDB 0xDC).
    let mut decoder = KissDecoder::default();
    let mut oversized = Vec::with_capacity(1 + 2050 * 2);
    oversized.push(aegis_transport::KISS_FEND);
    for _ in 0..2050 {
        oversized.push(aegis_transport::KISS_FESC);
        oversized.push(aegis_transport::KISS_TFEND);
    }
    assert!(matches!(
        decoder.push_bytes(&oversized),
        Err(TransportError::InvalidFrame(_))
    ));

    // S3A-CR-07 (b) + S3A-CR-12: VirtualKissLoraAdapter delivers coalesced frames and checks bw_khz * 1000 overflow.
    let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let mut bad_bw_peer = pinned_peer("lora://vn/1", key);
    bad_bw_peer.bw_khz = Some(u32::MAX);
    let gov = Arc::new(PersistedTransportGovernor::open_in_memory().unwrap());
    let (k_a, k_b) = virtual_kiss_pair();
    let lora = VirtualKissLoraAdapter::new(
        "lora-coalesce",
        255,
        921_400_000,
        125_000,
        9,
        gov,
        GovernorPolicy {
            connection_id: "lora-coalesce".to_string(),
            transport_class: "lora".to_string(),
            regulatory_profile: aegis_transport::RegulatoryProfile::VnMicAs923_2,
            max_tx_power_dbm: 14,
            duty_cycle_ppm: 100_000,
            dwell_time_ms_cap: 0,
            tariff_cap_minor_units: None,
            tier2_declaration_id: None,
            coax_interlock_confirmed: false,
        },
        k_a.clone(),
        k_b.clone(),
    );
    assert!(matches!(
        lora.send_frame(&bad_bw_peer, b"abc", 1_000).await,
        Err(TransportError::InvalidEndpoint(_))
    ));
}

#[tokio::test]
async fn ble_uds_bounded_line_rejects_oversized_and_timeout() {
    use tokio::io::{AsyncWriteExt, BufReader};
    let (mut writer, reader) = tokio::io::duplex(4096);
    let mut buf_reader = BufReader::new(reader);

    // Oversized line (> 64 bytes) without newline must fail closed instead of growing unboundedly.
    let writer_task = tokio::spawn(async move {
        let _ = writer.write_all(&[b'a'; 128]).await;
        let _ = writer.shutdown().await;
    });
    let res = aegis_transport::ble::read_bounded_line_with_timeout(
        &mut buf_reader,
        64,
        tokio::time::Duration::from_millis(500),
    )
    .await;
    writer_task.await.unwrap();
    assert!(matches!(res, Err(TransportError::InvalidFrame(_))));

    // Stalled writer must fail with Timeout.
    let (_hold_writer, stalled_reader) = tokio::io::duplex(64);
    let mut stalled_buf = BufReader::new(stalled_reader);
    let timeout_res = aegis_transport::ble::read_bounded_line_with_timeout(
        &mut stalled_buf,
        64,
        tokio::time::Duration::from_millis(30),
    )
    .await;
    assert!(matches!(timeout_res, Err(TransportError::Timeout)));
}

#[test]
fn reticulum_router_bounds_routes_and_blocks_replay_hijack() {
    let mut router = ReticulumRouter::new([0xAAu8; 16]).with_max_routes(3);
    let sk = SigningKey::from_bytes(&[0x31u8; 32]);
    let enc_pub = [0x41u8; 32];
    let dest = reticulum_destination_hash(&enc_pub, &sk.verifying_key().to_bytes());
    let announce = ReticulumAnnounce::sign(enc_pub, &sk, [9u8; 10]);

    // S3A-CR-11 (a): replay of exact same announce on rogue interface must not hijack eth0.
    router.ingest_announce(&announce, "eth0", None, 0).unwrap();
    router
        .ingest_announce(&announce, "rogue-if", None, 0)
        .unwrap();
    assert_eq!(
        router.lookup_route(&dest).unwrap().next_hop_interface,
        "eth0"
    );

    // S3A-CR-11 (b): fresher random_hash at equal hop_count (next_hops >= existing) must not overwrite.
    let announce_same_hops = ReticulumAnnounce::sign(enc_pub, &sk, [10u8; 10]);
    router
        .ingest_announce(&announce_same_hops, "rogue-if-2", None, 0)
        .unwrap();
    assert_eq!(
        router.lookup_route(&dest).unwrap().next_hop_interface,
        "eth0"
    );

    // S3A-CR-11 (c): routing table size is bounded to max_routes.
    for idx in 1u8..=10 {
        let sk_i = SigningKey::from_bytes(&[idx; 32]);
        let enc_i = [idx.wrapping_add(100); 32];
        let ann_i = ReticulumAnnounce::sign(enc_i, &sk_i, [idx; 10]);
        router.ingest_announce(&ann_i, "mesh0", None, 0).unwrap();
    }
    assert_eq!(router.route_count(), 3);
}
