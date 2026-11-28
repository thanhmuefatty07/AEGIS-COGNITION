import Foundation

/// 128-bit AEGIS GATT Service UUID (fits inside 31-byte BLE 4.2 legacy advertising PDU).
public enum AegisBluetoothConstants {
    public static let gattServiceUUIDString = "AE150001-6A5E-4F3B-9E2C-0001AE150001"
    public static let rxCharacteristicUUIDString = "AE150002-6A5E-4F3B-9E2C-0001AE150001"
    public static let txCharacteristicUUIDString = "AE150003-6A5E-4F3B-9E2C-0001AE150001"
    public static let maxFrameBytes = 65_535
}

public enum HelperRequestOp: String, Codable, Sendable {
    case status
    case startAdvertising = "start_advertising"
    case stopAdvertising = "stop_advertising"
    case startScan = "start_scan"
    case stopScan = "stop_scan"
    case publishL2cap = "publish_l2cap"
    case openL2cap = "open_l2cap"
    case sendGatt = "send_gatt"
    case sendL2cap = "send_l2cap"
}

public struct HelperRequest: Codable, Sendable {
    public let id: String
    public let op: HelperRequestOp
    public let peerId: String?
    public let psm: UInt16?
    public let payloadB64: String?
    public let localName: String?

    enum CodingKeys: String, CodingKey {
        case id
        case op
        case peerId = "peer_id"
        case psm
        case payloadB64 = "payload_b64"
        case localName = "local_name"
    }
}

public struct HelperResponse: Codable, Sendable {
    public let id: String?
    public let event: String
    public let ok: Bool
    public let authorization: String?
    public let centralState: String?
    public let peripheralState: String?
    public let psm: UInt16?
    public let peerId: String?
    public let payloadB64: String?
    public let rssi: Int?
    public let mtuBytes: Int?
    public let error: String?

    enum CodingKeys: String, CodingKey {
        case id
        case event
        case ok
        case authorization
        case centralState = "central_state"
        case peripheralState = "peripheral_state"
        case psm
        case peerId = "peer_id"
        case payloadB64 = "payload_b64"
        case rssi
        case mtuBytes = "mtu_bytes"
        case error
    }
}
