import Darwin
import Foundation

/// Local AF_UNIX JSON-line IPC server bridging headless `aegis-transport` clients
/// to the macOS Aqua GUI `BluetoothBridge` instance.
public final class UdsJsonLineServer: @unchecked Sendable {
    private let socketPath: String
    private var listenFd: Int32 = -1
    private var clientFds: [Int32] = []
    private let lock = NSLock()

    public init(socketPath: String) {
        self.socketPath = socketPath
    }

    public func start(onRequest: @escaping @Sendable (HelperRequest) -> Void) throws {
        unlink(socketPath)
        listenFd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard listenFd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let utf8 = Array(socketPath.utf8CString)
        guard utf8.count <= MemoryLayout.size(ofValue: addr.sun_path) else {
            close(listenFd)
            listenFd = -1
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENAMETOOLONG))
        }
        withUnsafeMutablePointer(to: &addr.sun_path) { sunPathPtr in
            let rawPtr = UnsafeMutableRawPointer(sunPathPtr).assumingMemoryBound(to: CChar.self)
            for (idx, byte) in utf8.enumerated() {
                rawPtr[idx] = byte
            }
        }

        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                bind(listenFd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindRes == 0 else {
            let err = Int(errno)
            close(listenFd)
            listenFd = -1
            throw NSError(domain: NSPOSIXErrorDomain, code: err)
        }
        chmod(socketPath, S_IRUSR | S_IWUSR)
        guard listen(listenFd, 8) == 0 else {
            let err = Int(errno)
            close(listenFd)
            listenFd = -1
            throw NSError(domain: NSPOSIXErrorDomain, code: err)
        }

        let fd = listenFd
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            while let self {
                var clientAddr = sockaddr_un()
                var clientLen = socklen_t(MemoryLayout<sockaddr_un>.size)
                let clientFd = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                        accept(fd, sockPtr, &clientLen)
                    }
                }
                if clientFd < 0 {
                    if errno == EINTR { continue }
                    break
                }
                self.lock.lock()
                self.clientFds.append(clientFd)
                self.lock.unlock()
                self.readClientLoop(clientFd: clientFd, onRequest: onRequest)
            }
        }
    }

    private func readClientLoop(clientFd: Int32, onRequest: @escaping @Sendable (HelperRequest) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let decoder = JSONDecoder()
            var buffer = Data()
            var chunk = [UInt8](repeating: 0, count: 4096)
            while true {
                let n = read(clientFd, &chunk, chunk.count)
                if n <= 0 {
                    break
                }
                buffer.append(contentsOf: chunk[0..<n])
                while let newlineIdx = buffer.firstIndex(of: 0x0A) {
                    let lineData = buffer.subdata(in: 0..<newlineIdx)
                    buffer.removeSubrange(0...newlineIdx)
                    if lineData.isEmpty { continue }
                    if let req = try? decoder.decode(HelperRequest.self, from: lineData) {
                        onRequest(req)
                    }
                }
            }
            close(clientFd)
            self?.lock.lock()
            self?.clientFds.removeAll { $0 == clientFd }
            self?.lock.unlock()
        }
    }

    public func broadcast(response: HelperResponse) {
        guard var data = try? JSONEncoder().encode(response) else { return }
        data.append(0x0A)
        lock.lock()
        let targets = clientFds
        lock.unlock()
        for fd in targets {
            data.withUnsafeBytes { ptr in
                guard let base = ptr.baseAddress else { return }
                _ = write(fd, base, data.count)
            }
        }
    }

    public func stop() {
        if listenFd >= 0 {
            close(listenFd)
            listenFd = -1
        }
        unlink(socketPath)
    }
}
