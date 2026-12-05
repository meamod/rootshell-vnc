import CryptoKit
import Foundation
import RFBProtocol
import Security

/// RSA-AES (RFB security types 5 and 129, TigerVNC's "RA2" and "RA2_256"):
/// the two sides swap RSA public keys and encrypted random numbers, derive
/// one AES key per direction, prove they saw the same keys, and from then on
/// every message is AES-EAX encrypted, including the user name and password
/// and the rest of the session.
///
/// There is no certificate: the server's key is passed to the certificate
/// validation handler (``VNCCertificateValidationRequest/serverPublicKey``)
/// so the client can remember it and notice when it changes. Without a
/// handler any key is accepted.
public struct RSAAESAuthenticator: Authenticator, Sendable {
    private enum Subtype: UInt8 {
        case usernameAndPassword = 1
        case password = 2
    }

    /// AES key length in bytes: 16 for type 5, 32 for type 129.
    private let keyLength: Int
    private let host: String
    private let port: UInt16
    private let username: String?
    private let password: String
    private let serverKeyValidationHandler: VNCCertificateValidationHandler?
    /// Our key's length; nil matches the server's, as TigerVNC does.
    private let clientKeyBits: Int?
    private let log = VNCLogger(category: "RSA-AES")

    static let minimumServerKeyBits = 1024
    static let maximumServerKeyBits = 8192

    public init(
        keyLength: Int,
        host: String,
        port: UInt16,
        username: String?,
        password: String,
        serverKeyValidationHandler: VNCCertificateValidationHandler? = nil,
        clientKeyBits: Int? = nil
    ) {
        self.keyLength = keyLength
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.serverKeyValidationHandler = serverKeyValidationHandler
        self.clientKeyBits = clientKeyBits
    }

    public func authenticate(connection: any RFBConnection) async throws -> AuthenticationResult {
        // 1. The server's public key.
        let lengthField = try await connection.read(exactly: 4)
        let serverBits = Int(Self.uint32(lengthField))
        guard (Self.minimumServerKeyBits...Self.maximumServerKeyBits).contains(serverBits) else {
            throw VNCProtocolError.protocolViolation(
                "The server's RSA key is \(serverBits) bits long")
        }
        let serverBytes = (serverBits + 7) / 8
        let modulus = try await connection.read(exactly: serverBytes)
        let exponent = try await connection.read(exactly: serverBytes)
        let serverKeyWire = lengthField + modulus + exponent
        let serverKey = try RSAKeyMaterial.publicKey(modulus: modulus, exponent: exponent)

        if let serverKeyValidationHandler {
            let request = VNCCertificateValidationRequest(
                host: host, port: port, certificateChainDER: [],
                serverPublicKey: serverKeyWire, serverKeyKind: .rsaAES)
            if await serverKeyValidationHandler(request) == .reject {
                throw VNCProtocolError.authenticationFailed("The server's key was not trusted")
            }
        }

        // 2. Our key, and our random number encrypted with the server's key.
        // TigerVNC's client matches the server's key length. Keep it between
        // 2048 and 4096 bits so making the key stays quick on a phone.
        let client = try RSAKeyMaterial.generate(
            bits: clientKeyBits ?? min(max(serverBits, 2048), 4096))
        let clientRandom = try Self.randomBytes(keyLength)
        let encryptedClientRandom = try RSAKeyMaterial.encrypt(clientRandom, with: serverKey)
        try await connection.send(
            client.wire + Self.uint16Data(encryptedClientRandom.count) + encryptedClientRandom)

        // 3. The server's random number, encrypted with our key.
        let randomLength = Int(Self.uint16(try await connection.read(exactly: 2)))
        guard randomLength == client.byteCount else {
            throw VNCProtocolError.protocolViolation(
                "The server's random number is \(randomLength) bytes long")
        }
        let serverRandom = try RSAKeyMaterial.decrypt(
            try await connection.read(exactly: randomLength), with: client.privateKey)
        guard serverRandom.count == keyLength else {
            throw VNCProtocolError.protocolViolation(
                "The server's random number decrypts to \(serverRandom.count) bytes")
        }

        // 4. One key per direction.
        let clientSessionKey = hash(clientRandom + serverRandom).prefix(keyLength)
        let serverSessionKey = hash(serverRandom + clientRandom).prefix(keyLength)
        let secure = RSAAESConnection(
            inner: connection,
            reader: try RSAAESMessageCipher(key: [UInt8](serverSessionKey)),
            writer: try RSAAESMessageCipher(key: [UInt8](clientSessionKey)))

        // 5. Each side proves which two public keys it used.
        try await secure.send(hash(client.wire + serverKeyWire))
        let expected = hash(serverKeyWire + client.wire)
        let serverHash = try await secure.read(exactly: expected.count)
        guard serverHash == expected else {
            throw VNCProtocolError.authenticationFailed(
                "The server's key check failed; the connection may have been intercepted")
        }

        // 6. Credentials.
        let subtypeByte = try await secure.read(exactly: 1)
        guard let subtype = subtypeByte.first.flatMap(Subtype.init(rawValue:)) else {
            throw VNCProtocolError.protocolViolation(
                "Unknown RSA-AES subtype \(subtypeByte.first.map(String.init) ?? "")")
        }
        let name = subtype == .usernameAndPassword ? Data((username ?? "").utf8) : Data()
        let secret = Data(password.utf8)
        guard name.count <= 255, secret.count <= 255 else {
            throw VNCProtocolError.authenticationFailed(
                "The user name or password is longer than 255 bytes")
        }
        try await secure.send(
            Data([UInt8(name.count)]) + name + Data([UInt8(secret.count)]) + secret)
        log.info("RSA-AES-\(keyLength * 8) keys agreed (server key \(serverBits) bits)")

        // The SecurityResult and the rest of the session are encrypted too.
        return AuthenticationResult(encryptedConnection: secure,
                                    encryptedConnectionKeyBits: keyLength * 8)
    }

    private func hash(_ data: Data) -> Data {
        keyLength == 32 ? Data(SHA256.hash(data: data)) : Data(Insecure.SHA1.hash(data: data))
    }

    private static func randomBytes(_ count: Int) throws -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        guard SecRandomCopyBytes(kSecRandomDefault, count, &bytes) == errSecSuccess else {
            throw VNCProtocolError.ioError("No random numbers available")
        }
        return Data(bytes)
    }

    private static func uint32(_ data: Data) -> UInt32 {
        data.reduce(0) { $0 << 8 | UInt32($1) }
    }

    private static func uint16(_ data: Data) -> UInt16 {
        data.reduce(0) { $0 << 8 | UInt16($1) }
    }

    private static func uint16Data(_ value: Int) -> Data {
        Data([UInt8(truncatingIfNeeded: value >> 8), UInt8(truncatingIfNeeded: value)])
    }
}

/// RSA keys in RSA-AES's wire form, through Security.framework.
enum RSAKeyMaterial {
    struct ClientKey {
        let privateKey: SecKey
        /// 32-bit length in bits, then the modulus and exponent padded to it.
        let wire: Data
        let byteCount: Int
    }

    static func publicKey(modulus: Data, exponent: Data) throws -> SecKey {
        let der = derSequence(derInteger(modulus) + derInteger(exponent))
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(der as CFData, attributes as CFDictionary, &error) else {
            let reason = error?.takeRetainedValue().localizedDescription ?? "unknown error"
            throw VNCProtocolError.protocolViolation("The server's RSA key is not usable: \(reason)")
        }
        return key
    }

    static func generate(bits: Int) throws -> ClientKey {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: bits,
        ]
        var error: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error),
              let publicKey = SecKeyCopyPublicKey(privateKey),
              let der = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            let reason = error?.takeRetainedValue().localizedDescription ?? "unknown error"
            throw VNCProtocolError.ioError("Could not make an RSA key: \(reason)")
        }
        let (modulus, exponent) = try parsePKCS1PublicKey(der)
        let byteCount = (bits + 7) / 8
        let wire = Data([UInt8(truncatingIfNeeded: bits >> 24), UInt8(truncatingIfNeeded: bits >> 16),
                         UInt8(truncatingIfNeeded: bits >> 8), UInt8(truncatingIfNeeded: bits)])
            + leftPad(modulus, to: byteCount) + leftPad(exponent, to: byteCount)
        return ClientKey(privateKey: privateKey, wire: wire, byteCount: byteCount)
    }

    static func encrypt(_ data: Data, with key: SecKey) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let result = SecKeyCreateEncryptedData(
            key, .rsaEncryptionPKCS1, data as CFData, &error) as Data? else {
            let reason = error?.takeRetainedValue().localizedDescription ?? "unknown error"
            throw VNCProtocolError.ioError("RSA encryption failed: \(reason)")
        }
        return result
    }

    static func decrypt(_ data: Data, with key: SecKey) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let result = SecKeyCreateDecryptedData(
            key, .rsaEncryptionPKCS1, data as CFData, &error) as Data? else {
            throw VNCProtocolError.authenticationFailed(
                "The server's random number could not be decrypted")
        }
        return result
    }

    // MARK: - DER

    private static func stripLeadingZeros(_ data: Data) -> Data {
        let bytes = data.drop { $0 == 0 }
        return bytes.isEmpty ? Data([0]) : Data(bytes)
    }

    private static func leftPad(_ data: Data, to count: Int) -> Data {
        let value = stripLeadingZeros(data)
        guard value.count < count else { return value.suffix(count) }
        return Data(repeating: 0, count: count - value.count) + value
    }

    private static func derLength(_ count: Int) -> Data {
        if count < 0x80 { return Data([UInt8(count)]) }
        var bytes: [UInt8] = []
        var remaining = count
        while remaining > 0 {
            bytes.insert(UInt8(remaining & 0xFF), at: 0)
            remaining >>= 8
        }
        return Data([0x80 | UInt8(bytes.count)] + bytes)
    }

    private static func derInteger(_ data: Data) -> Data {
        var value = stripLeadingZeros(data)
        if let first = value.first, first & 0x80 != 0 { value.insert(0, at: value.startIndex) }
        return Data([0x02]) + derLength(value.count) + value
    }

    private static func derSequence(_ content: Data) -> Data {
        Data([0x30]) + derLength(content.count) + content
    }

    /// RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
    static func parsePKCS1PublicKey(_ der: Data) throws -> (modulus: Data, exponent: Data) {
        var bytes = [UInt8](der)[...]
        func element(_ tag: UInt8) throws -> ArraySlice<UInt8> {
            guard bytes.count >= 2, bytes.removeFirst() == tag else { throw malformed }
            var length = Int(bytes.removeFirst())
            if length & 0x80 != 0 {
                let count = length & 0x7F
                guard count <= 4, bytes.count >= count else { throw malformed }
                length = 0
                for _ in 0..<count { length = length << 8 | Int(bytes.removeFirst()) }
            }
            guard bytes.count >= length else { throw malformed }
            let value = bytes.prefix(length)
            bytes = bytes.dropFirst(length)
            return value
        }
        bytes = try element(0x30)
        let modulus = try element(0x02)
        let exponent = try element(0x02)
        return (stripLeadingZeros(Data(modulus)), stripLeadingZeros(Data(exponent)))
    }

    private static let malformed = VNCProtocolError.ioError("Malformed RSA public key")
}
