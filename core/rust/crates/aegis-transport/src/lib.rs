//! `aegis-transport`: Asynchronous multi-transport convergence runtime for AEGIS-COGNITION.

pub mod adapter;
pub mod airgap;
pub mod ble;
pub mod cellular;
pub mod dtn_bpv7;
pub mod error;
pub mod governor;
pub mod iridium_sbd;
pub mod lora_kiss;
pub mod reticulum;
pub mod rfcomm;
pub mod router;
pub mod sdr;

pub use adapter::{
    AdapterRealizationMode, LatencyClass, LinkTelemetry, PeerEndpoint, ReceivedFrame,
    RegulatoryProfile, SendReceipt, TransportAdapter, TransportCapabilities, TransportFuture,
};
pub use airgap::{
    OpticalQrAdapter, Rs232SerialAdapter, VirtualOpticalQrBus, decode_optical_raptorq_qr_frames,
    encode_optical_raptorq_qr_frames, virtual_optical_pair,
};
#[cfg(unix)]
pub use ble::MacBtUdsBridge;
pub use ble::{
    AEGIS_BLE_RX_CHAR_UUID, AEGIS_BLE_SERVICE_UUID, AEGIS_BLE_TX_CHAR_UUID,
    BLE_GATT_MAX_PAYLOAD_512, BLE_GATT_MIN_PAYLOAD, BLE_GATT_SAFE_PAYLOAD_247, BLE_L2CAP_MAX_SDU,
    BLE_LEGACY_ADV_MAX_BYTES, BleAdapter, BlePlatformProfile, MacHelperRequest, MacHelperResponse,
    VirtualBleEndpoint, build_legacy_adv_pdu, virtual_ble_pair,
};
pub use cellular::{
    CellularSmsAdapter, NbIotUdpAdapter, SmsEncodingMode, VirtualSmsModemEndpoint,
    decode_sms_submit_binary_pdu, encode_sms_submit_binary_pdu, virtual_sms_pair,
};
pub use dtn_bpv7::{
    Bpv7Bundle, ClusterPartitionState, DtnBundleStore, IpnEid, SideEffectClass,
};
pub use error::TransportError;
pub use governor::{GovernorPolicy, PersistedTransportGovernor};
pub use iridium_sbd::{
    IRIDIUM_SBD_MO_MAX_BYTES, IRIDIUM_SBD_MT_MAX_BYTES, IridiumSbdAdapter, SbdixResponse,
    VirtualIridiumModem, build_sbdwb_command, sbdwb_checksum, virtual_iridium_pair,
};
pub use lora_kiss::{
    KISS_FEND, KISS_FESC, KISS_TFEND, KISS_TFESC, KissDecoder, KissFrame, RNODE_CMD_DATA,
    RNodeSerialAdapter, VirtualKissBus, VirtualKissLoraAdapter, build_rnode_config_sequence,
    virtual_kiss_pair,
};
pub use reticulum::{
    RNS_DEST_HASH_LEN, RNS_HEADER_TYPE_1_OVERHEAD, RNS_HEADER_TYPE_2_OVERHEAD, ReticulumAnnounce,
    ReticulumHeaderType, ReticulumPacket, ReticulumPacketType, ReticulumRouter, RouteAction,
    RouteEntry, reticulum_destination_hash,
};
pub use rfcomm::{
    RFCOMM_DEFAULT_MTU, RFCOMM_MAX_STREAM_BYTES, RfcommSppAdapter, RfcommStreamReassembler,
    VirtualRfcommEndpoint, WINSOCK_AF_BTH, WINSOCK_BTPROTO_RFCOMM, frame_rfcomm_chunks,
    virtual_rfcomm_pair,
};
pub use router::{RouteOutcome, TransportRouter};
pub use sdr::{
    SimulatedCoaxSdrBackend, SoapyIpcCommand, SoapySdrAdapter, SoapySdrBackend,
};
