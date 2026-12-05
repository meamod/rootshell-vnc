import CryptoKit
import Foundation
import Security
import XCTest
import RFBProtocol
@testable import RFBTransport

final class RSAAESTests: XCTestCase {

    // MARK: - EAX

    private func bytes(_ hex: String) -> [UInt8] { [UInt8](hexData(hex)) }

    /// Test vectors from the EAX paper (Bellare, Rogaway, Wagner), appendix.
    func testEAXMatchesPublishedVectors() throws {
        let vectors: [(msg: String, key: String, nonce: String, header: String, cipher: String)] = [
            ("", "233952DEE4D5ED5F9B9C6D6FF80FF478", "62EC67F9C3A4A407FCB2A8C49031A8B3",
             "6BFB914FD07EAE6B", "E037830E8389F27B025A2D6527E79D01"),
            ("F7FB", "91945D3F4DCBEE0BF45EF52255F095A4", "BECAF043B0A23D843194BA972C66DEBD",
             "FA3BFD4806EB53FA", "19DD5C4C9331049D0BDAB0277408F67967E5"),
            ("1A47CB4933", "01F74AD64077F2E704C0F60ADA3DD523", "70C3DB4F0D26368400A10ED05D2BFF5E",
             "234A3463C1264AC6", "D851D5BAE03A59F238A23E39199DC9266626C40F80"),
            ("481C9E39B1", "D07CF6CBB7F313BDDE66B727AFD3C5E8", "8408DFFF3C1A2B1292DC199E46B7D617",
             "33CCE2EABFF5A79D", "632A9D131AD4C168A4225D8E1FF755939974A7BEDE"),
            ("40D0C07DA5E4", "35B6D0580005BBC12B0587124557D2C2", "FDB6B06676EEDC5C61D74276E1F8E816",
             "AEB96EAEBE2970E9", "071DFE16C675CB0677E536F73AFE6A14B74EE49844DD"),
        ]
        for vector in vectors {
            let eax = try AESEAX(key: bytes(vector.key))
            let expected = bytes(vector.cipher)
            let sealed = try eax.seal(bytes(vector.msg), nonce: bytes(vector.nonce),
                                      header: bytes(vector.header))
            XCTAssertEqual(sealed.ciphertext + sealed.tag, expected, "vector \(vector.msg)")
            let split = expected.count - AESEAX.tagLength
            let opened = try eax.open(Array(expected[..<split]), tag: Array(expected[split...]),
                                      nonce: bytes(vector.nonce), header: bytes(vector.header))
            XCTAssertEqual(opened, bytes(vector.msg))
        }
    }

    func testEAXRejectsATamperedMessage() throws {
        var writer = try RSAAESMessageCipher(key: [UInt8](repeating: 7, count: 16))
        var reader = try RSAAESMessageCipher(key: [UInt8](repeating: 7, count: 16))
        var wire = try writer.seal(Data("hello".utf8))
        wire[wire.startIndex + 3] ^= 1
        XCTAssertThrowsError(try reader.open(header: wire.prefix(2), body: wire.dropFirst(2)))
    }

    func testMessageCipherCountsAndSplitsLongMessages() throws {
        let key = [UInt8](repeating: 3, count: 32)
        var writer = try RSAAESMessageCipher(key: key)
        var reader = try RSAAESMessageCipher(key: key)
        let plaintext = Data((0..<20_000).map { UInt8(truncatingIfNeeded: $0) })
        var wire = try writer.seal(plaintext) + writer.seal(Data([1, 2, 3]))
        var received = Data()
        var messages = 0
        while !wire.isEmpty {
            let length = Int(wire[wire.startIndex]) << 8 | Int(wire[wire.startIndex + 1])
            XCTAssertLessThanOrEqual(length, RSAAESMessageCipher.maxMessageLength)
            let end = 2 + length + AESEAX.tagLength
            received += try reader.open(header: wire.prefix(2), body: wire[(wire.startIndex + 2)..<(wire.startIndex + end)])
            wire = Data(wire.dropFirst(end))
            messages += 1
        }
        XCTAssertEqual(messages, 4)
        XCTAssertEqual(received, plaintext + Data([1, 2, 3]))
    }

    // MARK: - Handshake

    /// Signs in against a server written from the protocol description, then
    /// reads the encrypted SecurityResult and checks traffic both ways.
    func testHandshakeAgainstScriptedServer() async throws {
        for (keyLength, subtype) in [(16, UInt8(1)), (32, UInt8(2))] {
            let connection = ScriptedRFBConnection()
            let server = try FakeRSAAESServer(keyLength: keyLength, subtype: subtype)
            await connection.enqueueServerBytes(server.publicKeyWire)
            await connection.setOnSend { server.receive($0) }

            let seenKey = LockedBox<Data?>(nil)
            let authenticator = RSAAESAuthenticator(
                keyLength: keyLength, host: "server", port: 5900,
                username: "alice", password: "secret",
                serverKeyValidationHandler: { request in
                    seenKey.value = request.serverPublicKey
                    return .acceptOnce
                },
                clientKeyBits: 1024)
            let result = try await authenticator.authenticate(connection: connection)

            XCTAssertEqual(seenKey.value, server.publicKeyWire)
            XCTAssertEqual(result.encryptedConnectionKeyBits, keyLength * 8)
            let secure = try XCTUnwrap(result.encryptedConnection)
            let securityResult = try await secure.read(exactly: 4)
            XCTAssertEqual(securityResult, Data([0, 0, 0, 0]))
            XCTAssertEqual(server.credentials,
                           subtype == 1 ? ["alice", "secret"] : ["", "secret"])

            try await secure.send(Data("client init".utf8))
            XCTAssertEqual(server.lastPlaintext, Data("client init".utf8))
        }
    }

    /// The whole session runs through the encrypted connection: SecurityResult,
    /// ServerInit and the client's setup messages.
    func testTransportSessionSwitchesToTheEncryptedStream() async throws {
        let connection = ScriptedRFBConnection()
        var serverInit = Data([0, 6, 0, 4])
        serverInit.append(PixelFormat.bgra8888.wireBytes())
        serverInit.append(contentsOf: [0, 0, 0, 4])
        serverInit.append(Data("test".utf8))
        let server = try FakeRSAAESServer(keyLength: 32, subtype: 2,
                                          sendsBeforeHandshake: 2, serverInit: serverInit)
        var script = ProtocolVersion.v3_8.wireBytes()
        script.append(contentsOf: [2, SecurityType.vncAuthentication.rawValue,
                                   SecurityType.rsaAES256.rawValue])
        script.append(server.publicKeyWire)
        await connection.enqueueServerBytes(script)
        await connection.setOnSend { server.receive($0) }

        let session = TransportSession(
            host: "rsa-aes.test", port: 5900, password: "secret",
            preferredEncodings: [.raw], connection: connection)
        try await session.connect()

        let info = await session.handshakeInfo
        XCTAssertEqual(info.selectedSecurityType, .rsaAES256)
        XCTAssertEqual(info.contentEncryption, .rsaAES(keyLength: 256))
        XCTAssertEqual(server.credentials, ["", "secret"])
        // ClientInit (shared) and then SetEncodings (type 2) arrived encrypted.
        let gotSetEncodings = await Self.waitUntil { server.sessionPlaintext.contains(2) }
        XCTAssertTrue(gotSetEncodings)
        XCTAssertEqual(server.sessionPlaintext.first, 1)
        await session.disconnect()
    }

    private static func waitUntil(_ condition: @Sendable () async -> Bool) async -> Bool {
        for _ in 0..<200 {
            if await condition() { return true }
            try? await Task.sleep(for: .milliseconds(10))
        }
        return false
    }

    func testRejectedServerKeyStopsBeforeSendingAnything() async throws {
        let connection = ScriptedRFBConnection()
        let server = try FakeRSAAESServer(keyLength: 16, subtype: 1)
        await connection.enqueueServerBytes(server.publicKeyWire)
        let authenticator = RSAAESAuthenticator(
            keyLength: 16, host: "server", port: 5900, username: nil, password: "x",
            serverKeyValidationHandler: { _ in .reject })
        do {
            _ = try await authenticator.authenticate(connection: connection)
            XCTFail("Expected the rejected key to stop the sign-in")
        } catch let error as VNCProtocolError {
            guard case .authenticationFailed = error else { return XCTFail("\(error)") }
        }
        let sent = await connection.sentBytes()
        XCTAssertTrue(sent.isEmpty)
    }

    func testServerHashMismatchFails() async throws {
        let connection = ScriptedRFBConnection()
        let server = try FakeRSAAESServer(keyLength: 16, subtype: 1, corruptHash: true)
        await connection.enqueueServerBytes(server.publicKeyWire)
        await connection.setOnSend { server.receive($0) }
        let authenticator = RSAAESAuthenticator(
            keyLength: 16, host: "server", port: 5900, username: nil, password: "x",
            clientKeyBits: 1024)
        do {
            _ = try await authenticator.authenticate(connection: connection)
            XCTFail("Expected the key check to fail")
        } catch let error as VNCProtocolError {
            guard case .authenticationFailed = error else { return XCTFail("\(error)") }
        }
    }
}

final class LockedBox<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Value
    init(_ value: Value) { stored = value }
    var value: Value {
        get { lock.withLock { stored } }
        set { lock.withLock { stored = newValue } }
    }
}

/// The server side of RSA-AES, from the RFB protocol description.
final class FakeRSAAESServer: @unchecked Sendable {
    let publicKeyWire: Data
    private let privateKey: SecKey
    private let keyLength: Int
    private let subtype: UInt8
    private let corruptHash: Bool
    private let lock = NSLock()
    private var step = 0
    private var clientKeyWire = Data()
    private var reader: RSAAESMessageCipher?
    private var writer: RSAAESMessageCipher?
    private(set) var credentials: [String] = []
    private(set) var lastPlaintext: Data?
    /// Everything the client sent after the SecurityResult, decrypted.
    private(set) var sessionPlaintext = Data()
    /// Client sends to let through before the RSA-AES exchange (version, type).
    private var sendsBeforeHandshake: Int
    /// Sent, encrypted, in answer to ClientInit.
    private let serverInit: Data?

    init(keyLength: Int, subtype: UInt8, corruptHash: Bool = false,
         sendsBeforeHandshake: Int = 0, serverInit: Data? = nil) throws {
        self.sendsBeforeHandshake = sendsBeforeHandshake
        self.serverInit = serverInit
        let key = try RSAKeyMaterial.generate(bits: 2048)
        privateKey = key.privateKey
        publicKeyWire = key.wire
        self.keyLength = keyLength
        self.subtype = subtype
        self.corruptHash = corruptHash
    }

    private func hash(_ data: Data) -> Data {
        keyLength == 32 ? Data(SHA256.hash(data: data)) : Data(Insecure.SHA1.hash(data: data))
    }

    private func openOne(_ wire: Data) -> Data {
        let body = wire.dropFirst(2)
        return try! reader!.open(header: wire.prefix(2), body: body)
    }

    func receive(_ data: Data) -> Data? {
        lock.withLock {
            if sendsBeforeHandshake > 0 {
                sendsBeforeHandshake -= 1
                return nil
            }
            defer { step += 1 }
            switch step {
            case 0:
                // Client key, then the client's random number.
                var rest = data
                let bits = Int(rest.prefix(4).reduce(0) { $0 << 8 | UInt32($1) })
                let byteCount = (bits + 7) / 8
                clientKeyWire = Data(rest.prefix(4 + 2 * byteCount))
                rest = Data(rest.dropFirst(4 + 2 * byteCount))
                let modulus = clientKeyWire.subdata(in: 4..<(4 + byteCount))
                let exponent = clientKeyWire.subdata(in: (4 + byteCount)..<(4 + 2 * byteCount))
                let length = Int(rest[rest.startIndex]) << 8 | Int(rest[rest.startIndex + 1])
                let clientRandom = try! RSAKeyMaterial.decrypt(Data(rest.dropFirst(2).prefix(length)),
                                                              with: privateKey)
                let serverRandom = Data((0..<keyLength).map { _ in UInt8.random(in: 0...255) })
                let clientKey = try! RSAKeyMaterial.publicKey(modulus: modulus, exponent: exponent)
                let encrypted = try! RSAKeyMaterial.encrypt(serverRandom, with: clientKey)
                writer = try! RSAAESMessageCipher(
                    key: [UInt8](hash(serverRandom + clientRandom).prefix(keyLength)))
                reader = try! RSAAESMessageCipher(
                    key: [UInt8](hash(clientRandom + serverRandom).prefix(keyLength)))
                var serverHash = hash(publicKeyWire + clientKeyWire)
                if corruptHash { serverHash[serverHash.startIndex] ^= 1 }
                // The hash and the subtype as separate messages, as TigerVNC does.
                return Data([UInt8(encrypted.count >> 8), UInt8(encrypted.count & 0xFF)]) + encrypted
                    + (try! writer!.seal(serverHash)) + (try! writer!.seal(Data([subtype])))
            case 1:
                precondition(openOne(data) == hash(clientKeyWire + publicKeyWire))
                return nil
            case 2:
                var fields = openOne(data)
                let nameLength = Int(fields.removeFirst())
                let name = String(decoding: fields.prefix(nameLength), as: UTF8.self)
                fields = Data(fields.dropFirst(nameLength))
                let passwordLength = Int(fields.removeFirst())
                credentials = [name, String(decoding: fields.prefix(passwordLength), as: UTF8.self)]
                return try! writer!.seal(Data([0, 0, 0, 0]))
            default:
                // One send can carry several messages.
                var wire = data
                while wire.count >= 2 {
                    let length = Int(wire[wire.startIndex]) << 8 | Int(wire[wire.startIndex + 1])
                    let end = 2 + length + AESEAX.tagLength
                    let plaintext = openOne(wire.prefix(end))
                    lastPlaintext = plaintext
                    sessionPlaintext += plaintext
                    wire = Data(wire.dropFirst(end))
                }
                if step == 3, let serverInit { return try! writer!.seal(serverInit) }
                return nil
            }
        }
    }
}
