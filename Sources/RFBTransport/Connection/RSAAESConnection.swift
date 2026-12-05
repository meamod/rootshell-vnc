import Foundation
import RFBProtocol

/// The RFB byte stream after an RSA-AES handshake. Everything written is
/// framed and encrypted with ``RSAAESMessageCipher``, and reads return the
/// decrypted bytes, so the rest of the session sees an ordinary connection.
public actor RSAAESConnection: RFBConnection {
    private let inner: any RFBConnection
    private var reader: RSAAESMessageCipher
    private var writer: RSAAESMessageCipher
    private var buffer = Data()
    private var offset = 0

    // Each direction's cipher state moves message by message, so reads (and
    // sends) must not interleave across the awaits on the inner connection.
    private var readBusy = false
    private var readWaiters: [CheckedContinuation<Void, Never>] = []
    private var sendBusy = false
    private var sendWaiters: [CheckedContinuation<Void, Never>] = []

    init(inner: any RFBConnection, reader: RSAAESMessageCipher, writer: RSAAESMessageCipher) {
        self.inner = inner
        self.reader = reader
        self.writer = writer
    }

    public func connect() async throws {}

    public func read(exactly count: Int) async throws -> Data {
        guard count >= 0, count <= TCPConnection.maxExactReadBytes else {
            throw VNCProtocolError.protocolViolation(
                "Server demanded a \(count)-byte read; refusing "
                    + "(stream desynchronized or hostile)")
        }
        await acquireRead()
        defer { releaseRead() }
        while buffered < count {
            try await readMessage()
        }
        return consume(count)
    }

    public func read(upTo maxCount: Int) async throws -> Data {
        guard maxCount > 0 else {
            throw VNCProtocolError.protocolViolation("Read length must be positive")
        }
        await acquireRead()
        defer { releaseRead() }
        while buffered == 0 {
            try await readMessage()
        }
        return consume(min(buffered, maxCount))
    }

    public func send(_ data: Data) async throws {
        await acquireSend()
        defer { releaseSend() }
        try await inner.send(try writer.seal(data))
    }

    public func close() async {
        await inner.close()
        buffer.removeAll()
        offset = 0
    }

    public func setDisconnectHandler(
        _ handler: (@Sendable (VNCProtocolError) -> Void)?
    ) async {
        await inner.setDisconnectHandler(handler)
    }

    public func pathCharacteristics() async -> NetworkPathCharacteristics? {
        await inner.pathCharacteristics()
    }

    public func remoteEndpointHost() async -> String? {
        await inner.remoteEndpointHost()
    }

    // MARK: - Messages

    private var buffered: Int { buffer.count - offset }

    private func readMessage() async throws {
        let header = try await inner.read(exactly: 2)
        let length = Int(header[header.startIndex]) << 8 | Int(header[header.startIndex + 1])
        let body = try await inner.read(exactly: length + AESEAX.tagLength)
        let plaintext = try reader.open(header: header, body: body)
        if buffered == 0 {
            buffer = plaintext
            offset = 0
        } else {
            buffer.append(plaintext)
        }
    }

    private func consume(_ count: Int) -> Data {
        let start = buffer.startIndex + offset
        let result = buffer.subdata(in: start..<(start + count))
        offset += count
        if offset == buffer.count {
            buffer.removeAll(keepingCapacity: true)
            offset = 0
        } else if offset > 64 * 1024 {
            buffer.removeSubrange(buffer.startIndex..<(buffer.startIndex + offset))
            offset = 0
        }
        return result
    }

    private func acquireRead() async {
        if readBusy {
            await withCheckedContinuation { readWaiters.append($0) }
        } else {
            readBusy = true
        }
    }

    private func releaseRead() {
        if readWaiters.isEmpty { readBusy = false } else { readWaiters.removeFirst().resume() }
    }

    private func acquireSend() async {
        if sendBusy {
            await withCheckedContinuation { sendWaiters.append($0) }
        } else {
            sendBusy = true
        }
    }

    private func releaseSend() {
        if sendWaiters.isEmpty { sendBusy = false } else { sendWaiters.removeFirst().resume() }
    }
}
