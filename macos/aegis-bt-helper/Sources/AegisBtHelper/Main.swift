import AppKit
import Foundation

@main
@MainActor
struct AegisBtHelperMain {
    static func main() {
        let envSocket = ProcessInfo.processInfo.environment["AEGIS_BT_UDS_PATH"]
        let defaultSocket = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Caches/aegis-bt-helper.sock")
            .path
        let socketPath = (envSocket?.isEmpty == false ? envSocket : nil) ?? defaultSocket

        let socketDir = (socketPath as NSString).deletingLastPathComponent
        try? FileManager.default.createDirectory(atPath: socketDir, withIntermediateDirectories: true)

        let server = UdsJsonLineServer(socketPath: socketPath)
        let bridge = BluetoothBridge { response in
            server.broadcast(response: response)
        }

        do {
            try server.start { request in
                bridge.handle(request: request)
            }
        } catch {
            fputs("aegis-bt-helper failed to bind UDS \(socketPath): \(error)\n", stderr)
            exit(1)
        }

        bridge.startManagers()
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        app.run()
    }
}
