@preconcurrency import CoreBluetooth
import Foundation

/// CoreBluetooth bridge running inside an Aqua GUI `.app` session so macOS TCC
/// Bluetooth authorization (`NSBluetoothAlwaysUsageDescription`) resolves cleanly.
///
/// Supports:
/// - Universal BLE 4.2+ GATT Server (`CBPeripheralManager`) & Client (`CBCentralManager`)
/// - Opportunistic BLE L2CAP Credit-Based Channels (`publishL2CAPChannel(withEncryption:)`
///   and `CBPeripheral.openL2CAPChannel(_:)`) for macOS/Linux/iOS high-throughput links.
public final class BluetoothBridge: NSObject, @unchecked Sendable {
    private let queue = DispatchQueue(label: "ai.aegis-cognition.bt-helper.cb")
    private var centralManager: CBCentralManager?
    private var peripheralManager: CBPeripheralManager?

    private let serviceUUID = CBUUID(string: AegisBluetoothConstants.gattServiceUUIDString)
    private let rxCharUUID = CBUUID(string: AegisBluetoothConstants.rxCharacteristicUUIDString)
    private let txCharUUID = CBUUID(string: AegisBluetoothConstants.txCharacteristicUUIDString)

    private var txCharacteristic: CBMutableCharacteristic?
    private var subscribedCentrals: [CBCentral] = []
    private var discoveredPeripherals: [UUID: CBPeripheral] = [:]
    private var peerRxCharacteristics: [UUID: CBCharacteristic] = [:]
    private var activeL2capChannels: [UUID: CBL2CAPChannel] = [:]
    private var l2capReadBuffers: [ObjectIdentifier: (UUID, Data)] = [:]
    private var publishedPsm: CBL2CAPPSM?

    private let eventSink: @Sendable (HelperResponse) -> Void

    public init(eventSink: @escaping @Sendable (HelperResponse) -> Void) {
        self.eventSink = eventSink
        super.init()
    }

    public func startManagers() {
        queue.async { [weak self] in
            guard let self else { return }
            self.centralManager = CBCentralManager(delegate: self, queue: self.queue)
            self.peripheralManager = CBPeripheralManager(delegate: self, queue: self.queue)
        }
    }

    public func handle(request: HelperRequest) {
        queue.async { [weak self] in
            guard let self else { return }
            switch request.op {
            case .status:
                self.emitStatus(requestId: request.id)
            case .startAdvertising:
                self.startAdvertising(requestId: request.id, localName: request.localName)
            case .stopAdvertising:
                self.peripheralManager?.stopAdvertising()
                self.eventSink(self.okResponse(id: request.id, event: "advertising_stopped"))
            case .startScan:
                guard let cm = self.centralManager, cm.state == .poweredOn else {
                    self.eventSink(self.errResponse(id: request.id, message: "central_not_powered_on"))
                    return
                }
                cm.scanForPeripherals(withServices: [self.serviceUUID], options: [CBCentralManagerScanOptionAllowDuplicatesKey: false])
                self.eventSink(self.okResponse(id: request.id, event: "scan_started"))
            case .stopScan:
                self.centralManager?.stopScan()
                self.eventSink(self.okResponse(id: request.id, event: "scan_stopped"))
            case .publishL2cap:
                guard let pm = self.peripheralManager, pm.state == .poweredOn else {
                    self.eventSink(self.errResponse(id: request.id, message: "peripheral_not_powered_on"))
                    return
                }
                pm.publishL2CAPChannel(withEncryption: true)
                self.eventSink(self.okResponse(id: request.id, event: "l2cap_publish_requested"))
            case .openL2cap:
                guard let peerStr = request.peerId,
                      let uuid = UUID(uuidString: peerStr),
                      let peripheral = self.discoveredPeripherals[uuid],
                      let psm = request.psm else {
                    self.eventSink(self.errResponse(id: request.id, message: "unknown_peer_or_psm"))
                    return
                }
                peripheral.openL2CAPChannel(CBL2CAPPSM(psm))
                self.eventSink(self.okResponse(id: request.id, event: "l2cap_open_requested", peerId: peerStr, psm: psm))
            case .sendGatt:
                self.handleSendGatt(request: request)
            case .sendL2cap:
                self.handleSendL2cap(request: request)
            }
        }
    }

    private func startAdvertising(requestId: String, localName: String?) {
        guard let pm = peripheralManager, pm.state == .poweredOn else {
            eventSink(errResponse(id: requestId, message: "peripheral_not_powered_on"))
            return
        }
        setupGattServiceIfNeeded(on: pm)
        // Keep payload <= 31B legacy PDU (16B service UUID + flags + optional short name).
        var adData: [String: Any] = [CBAdvertisementDataServiceUUIDsKey: [serviceUUID]]
        if let localName, !localName.isEmpty {
            adData[CBAdvertisementDataLocalNameKey] = String(localName.prefix(8))
        }
        pm.startAdvertising(adData)
        eventSink(okResponse(id: requestId, event: "advertising_requested"))
    }

    private func setupGattServiceIfNeeded(on pm: CBPeripheralManager) {
        if txCharacteristic != nil {
            return
        }
        let rx = CBMutableCharacteristic(
            type: rxCharUUID,
            properties: [.writeWithoutResponse, .write],
            value: nil,
            permissions: [.writeable]
        )
        let tx = CBMutableCharacteristic(
            type: txCharUUID,
            properties: [.notify, .read],
            value: nil,
            permissions: [.readable]
        )
        let service = CBMutableService(type: serviceUUID, primary: true)
        service.characteristics = [rx, tx]
        pm.add(service)
        txCharacteristic = tx
    }

    private func handleSendGatt(request: HelperRequest) {
        guard let b64 = request.payloadB64, let data = Data(base64Encoded: b64) else {
            eventSink(errResponse(id: request.id, message: "invalid_base64_payload"))
            return
        }
        if let peerStr = request.peerId,
           let uuid = UUID(uuidString: peerStr),
           let peripheral = discoveredPeripherals[uuid],
           let rxChar = peerRxCharacteristics[uuid] {
            let maxWrite = peripheral.maximumWriteValueLength(for: .withoutResponse)
            if data.count > maxWrite {
                eventSink(errResponse(id: request.id, message: "payload_exceeds_att_mtu_\(maxWrite)"))
                return
            }
            peripheral.writeValue(data, for: rxChar, type: .withoutResponse)
            eventSink(okResponse(id: request.id, event: "gatt_written", peerId: peerStr, mtuBytes: maxWrite))
            return
        }
        guard let pm = peripheralManager, let tx = txCharacteristic else {
            eventSink(errResponse(id: request.id, message: "gatt_service_uninitialized"))
            return
        }
        let ok = pm.updateValue(data, for: tx, onSubscribedCentrals: subscribedCentrals.isEmpty ? nil : subscribedCentrals)
        if ok {
            eventSink(okResponse(id: request.id, event: "gatt_notified"))
        } else {
            eventSink(errResponse(id: request.id, message: "gatt_notify_backpressure"))
        }
    }

    private func handleSendL2cap(request: HelperRequest) {
        guard let peerStr = request.peerId,
              let uuid = UUID(uuidString: peerStr),
              let channel = activeL2capChannels[uuid],
              let output = channel.outputStream,
              let b64 = request.payloadB64,
              let payload = Data(base64Encoded: b64),
              payload.count <= AegisBluetoothConstants.maxFrameBytes else {
            eventSink(errResponse(id: request.id, message: "l2cap_channel_or_payload_unavailable"))
            return
        }
        var lengthPrefix = UInt16(payload.count).bigEndian
        var framed = Data(bytes: &lengthPrefix, count: 2)
        framed.append(payload)
        let written = framed.withUnsafeBytes { ptr -> Int in
            guard let base = ptr.bindMemory(to: UInt8.self).baseAddress else { return -1 }
            return output.write(base, maxLength: framed.count)
        }
        if written == framed.count {
            eventSink(okResponse(id: request.id, event: "l2cap_sent", peerId: peerStr))
        } else {
            eventSink(errResponse(id: request.id, message: "l2cap_short_write_\(written)"))
        }
    }

    private func authLabel() -> String {
        switch CBManager.authorization {
        case .notDetermined: return "notDetermined"
        case .restricted: return "restricted"
        case .denied: return "denied"
        case .allowedAlways: return "allowedAlways"
        @unknown default: return "unknown"
        }
    }

    private func stateLabel(_ state: CBManagerState) -> String {
        switch state {
        case .unknown: return "unknown"
        case .resetting: return "resetting"
        case .unsupported: return "unsupported"
        case .unauthorized: return "unauthorized"
        case .poweredOff: return "poweredOff"
        case .poweredOn: return "poweredOn"
        @unknown default: return "unknown"
        }
    }

    private func emitStatus(requestId: String?) {
        let resp = HelperResponse(
            id: requestId,
            event: "status",
            ok: true,
            authorization: authLabel(),
            centralState: centralManager.map { stateLabel($0.state) } ?? "uninitialized",
            peripheralState: peripheralManager.map { stateLabel($0.state) } ?? "uninitialized",
            psm: publishedPsm,
            peerId: nil,
            payloadB64: nil,
            rssi: nil,
            mtuBytes: nil,
            error: nil
        )
        eventSink(resp)
    }

    private func okResponse(
        id: String?,
        event: String,
        peerId: String? = nil,
        psm: UInt16? = nil,
        payloadB64: String? = nil,
        rssi: Int? = nil,
        mtuBytes: Int? = nil
    ) -> HelperResponse {
        HelperResponse(
            id: id,
            event: event,
            ok: true,
            authorization: authLabel(),
            centralState: centralManager.map { stateLabel($0.state) },
            peripheralState: peripheralManager.map { stateLabel($0.state) },
            psm: psm ?? publishedPsm,
            peerId: peerId,
            payloadB64: payloadB64,
            rssi: rssi,
            mtuBytes: mtuBytes,
            error: nil
        )
    }

    private func errResponse(id: String?, message: String) -> HelperResponse {
        HelperResponse(
            id: id,
            event: "error",
            ok: false,
            authorization: authLabel(),
            centralState: centralManager.map { stateLabel($0.state) },
            peripheralState: peripheralManager.map { stateLabel($0.state) },
            psm: publishedPsm,
            peerId: nil,
            payloadB64: nil,
            rssi: nil,
            mtuBytes: nil,
            error: message
        )
    }
}

extension BluetoothBridge: CBCentralManagerDelegate {
    public func centralManagerDidUpdateState(_ central: CBCentralManager) {
        emitStatus(requestId: nil)
    }

    public func centralManager(
        _ central: CBCentralManager,
        didDiscover peripheral: CBPeripheral,
        advertisementData: [String: Any],
        rssi RSSI: NSNumber
    ) {
        discoveredPeripherals[peripheral.identifier] = peripheral
        peripheral.delegate = self
        eventSink(okResponse(
            id: nil,
            event: "peer_discovered",
            peerId: peripheral.identifier.uuidString,
            rssi: RSSI.intValue,
            mtuBytes: peripheral.maximumWriteValueLength(for: .withoutResponse)
        ))
        central.connect(peripheral, options: nil)
    }

    public func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        peripheral.discoverServices([serviceUUID])
        eventSink(okResponse(
            id: nil,
            event: "peer_connected",
            peerId: peripheral.identifier.uuidString,
            mtuBytes: peripheral.maximumWriteValueLength(for: .withoutResponse)
        ))
    }
}

extension BluetoothBridge: CBPeripheralDelegate {
    public func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        guard error == nil, let services = peripheral.services else { return }
        for service in services where service.uuid == serviceUUID {
            peripheral.discoverCharacteristics([rxCharUUID, txCharUUID], for: service)
        }
    }

    public func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        guard error == nil, let chars = service.characteristics else { return }
        for ch in chars {
            if ch.uuid == rxCharUUID {
                peerRxCharacteristics[peripheral.identifier] = ch
            } else if ch.uuid == txCharUUID {
                peripheral.setNotifyValue(true, for: ch)
            }
        }
    }

    public func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        guard error == nil, let data = characteristic.value else { return }
        eventSink(okResponse(
            id: nil,
            event: "rx_frame",
            peerId: peripheral.identifier.uuidString,
            payloadB64: data.base64EncodedString(),
            mtuBytes: peripheral.maximumWriteValueLength(for: .withoutResponse)
        ))
    }

    public func peripheral(_ peripheral: CBPeripheral, didOpen channel: CBL2CAPChannel?, error: Error?) {
        if let error {
            eventSink(errResponse(id: nil, message: "l2cap_open_failed_\(error.localizedDescription)"))
            return
        }
        guard let channel else { return }
        attachL2capStreams(channel, peerId: peripheral.identifier)
        eventSink(okResponse(
            id: nil,
            event: "l2cap_opened",
            peerId: peripheral.identifier.uuidString,
            psm: UInt16(channel.psm)
        ))
    }
}

extension BluetoothBridge: StreamDelegate {
    private func attachL2capStreams(_ channel: CBL2CAPChannel, peerId: UUID) {
        activeL2capChannels[peerId] = channel
        if let input = channel.inputStream {
            l2capReadBuffers[ObjectIdentifier(input)] = (peerId, Data())
            input.delegate = self
            input.schedule(in: .main, forMode: .common)
            input.open()
        }
        channel.outputStream?.open()
    }

    public func stream(_ aStream: Stream, handle eventCode: Stream.Event) {
        guard eventCode == .hasBytesAvailable, let input = aStream as? InputStream else { return }
        let key = ObjectIdentifier(input)
        var buf = [UInt8](repeating: 0, count: 4096)
        let readLen = input.read(&buf, maxLength: buf.count)
        guard readLen > 0 else { return }
        let chunk = Data(buf[0..<readLen])
        queue.async { [weak self] in
            guard let self else { return }
            guard var entry = self.l2capReadBuffers[key] else { return }
            entry.1.append(chunk)
            while entry.1.count >= 2 {
                let frameLen = Int(UInt16(entry.1[0]) << 8 | UInt16(entry.1[1]))
                if frameLen == 0 || frameLen > AegisBluetoothConstants.maxFrameBytes {
                    entry.1.removeAll()
                    break
                }
                if entry.1.count < 2 + frameLen {
                    break
                }
                let frame = entry.1.subdata(in: 2..<(2 + frameLen))
                entry.1.removeSubrange(0..<(2 + frameLen))
                self.eventSink(self.okResponse(
                    id: nil,
                    event: "rx_frame",
                    peerId: entry.0.uuidString,
                    payloadB64: frame.base64EncodedString()
                ))
            }
            self.l2capReadBuffers[key] = entry
        }
    }
}

extension BluetoothBridge: CBPeripheralManagerDelegate {
    public func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
        emitStatus(requestId: nil)
    }

    public func peripheralManager(_ peripheral: CBPeripheralManager, didPublishL2CAPChannel PSM: CBL2CAPPSM, error: Error?) {
        if let error {
            eventSink(errResponse(id: nil, message: "l2cap_publish_failed_\(error.localizedDescription)"))
            return
        }
        publishedPsm = PSM
        eventSink(okResponse(id: nil, event: "l2cap_published", psm: UInt16(PSM)))
    }

    public func peripheralManager(_ peripheral: CBPeripheralManager, didOpen channel: CBL2CAPChannel?, error: Error?) {
        guard error == nil, let channel else { return }
        let peerId = channel.peer.identifier
        attachL2capStreams(channel, peerId: peerId)
        eventSink(okResponse(
            id: nil,
            event: "l2cap_accepted",
            peerId: peerId.uuidString,
            psm: UInt16(channel.psm)
        ))
    }

    public func peripheralManager(_ peripheral: CBPeripheralManager, central: CBCentral, didSubscribeTo characteristic: CBCharacteristic) {
        if !subscribedCentrals.contains(where: { $0.identifier == central.identifier }) {
            subscribedCentrals.append(central)
        }
    }

    public func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveWrite requests: [CBATTRequest]) {
        for req in requests {
            if let data = req.value {
                eventSink(okResponse(
                    id: nil,
                    event: "rx_frame",
                    peerId: req.central.identifier.uuidString,
                    payloadB64: data.base64EncodedString(),
                    mtuBytes: req.central.maximumUpdateValueLength
                ))
            }
            peripheral.respond(to: req, withResult: .success)
        }
    }
}
