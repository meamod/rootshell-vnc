import Foundation
import RFBProtocol

/// TightVNC's own security type (16), which TightVNC servers offer, often
/// alone. It wraps a choice of tunnel (we take none) and of authentication
/// (none, or the ordinary VNC password), each a list of 16-byte capability
/// records: a 32-bit code, a 4-byte vendor and an 8-byte name.
///
/// The session that negotiated it also gets a list of the server's message
/// and encoding capabilities after ServerInit, which `TransportSession`
/// reads past.
public struct TightAuthenticator: Authenticator, Sendable {
    private static let noTunneling: UInt32 = 0
    private static let authNone: UInt32 = 1
    private static let authVNC: UInt32 = 2
    /// No server sends more than a handful; refuse lists that could only be
    /// a desynchronized or hostile stream.
    private static let maxCapabilities: UInt32 = 1024

    private let password: String
    private let log = VNCLogger(category: "Tight")

    public init(password: String) {
        self.password = password
    }

    public func authenticate(connection: any RFBConnection) async throws -> AuthenticationResult {
        let tunnels = try await readCapabilityCodes(connection, what: "tunnel")
        if !tunnels.isEmpty {
            log.info("Server offers tunnels \(tunnels); using none")
            try await connection.send(Self.uint32Data(Self.noTunneling))
        }

        let methods = try await readCapabilityCodes(connection, what: "authentication")
        // An empty list means no authentication; the session still reads the
        // SecurityResult that RFB 3.8 sends.
        guard !methods.isEmpty else {
            log.info("Server asks for no authentication")
            return AuthenticationResult()
        }
        if methods.contains(Self.authVNC) {
            try await connection.send(Self.uint32Data(Self.authVNC))
            return try await VNCAuthenticator(password: password)
                .authenticate(connection: connection)
        }
        if methods.contains(Self.authNone) {
            try await connection.send(Self.uint32Data(Self.authNone))
            return AuthenticationResult()
        }
        throw VNCProtocolError.authenticationFailed(
            "The server offered no supported TightVNC sign-in (\(methods.map(String.init).joined(separator: ", ")))")
    }

    private func readCapabilityCodes(_ connection: any RFBConnection,
                                     what: String) async throws -> [UInt32] {
        let count = Self.uint32(try await connection.read(exactly: 4))
        guard count <= Self.maxCapabilities else {
            throw VNCProtocolError.protocolViolation(
                "The server listed \(count) TightVNC \(what) types")
        }
        guard count > 0 else { return [] }
        let records = try await connection.read(exactly: Int(count) * 16)
        return stride(from: 0, to: records.count, by: 16).map {
            Self.uint32(records.subdata(in: (records.startIndex + $0)..<(records.startIndex + $0 + 4)))
        }
    }

    private static func uint32(_ data: Data) -> UInt32 {
        data.reduce(0) { $0 << 8 | UInt32($1) }
    }

    private static func uint32Data(_ value: UInt32) -> Data {
        Data([UInt8(truncatingIfNeeded: value >> 24), UInt8(truncatingIfNeeded: value >> 16),
              UInt8(truncatingIfNeeded: value >> 8), UInt8(truncatingIfNeeded: value)])
    }
}
