import Foundation
import RFBProtocol

/// Key material or channel state established by an authentication exchange.
public struct AuthenticationResult: Sendable, Equatable {
    /// Apple DH/SRP session key material usable for the post-auth encrypted
    /// control stream when the server enables it.
    public let appleSessionKey: Data?

    /// RSA-AES: the connection that encrypts everything from here on,
    /// SecurityResult included. The session reads and writes through it in
    /// place of the original connection.
    public let encryptedConnection: (any RFBConnection)?

    /// The AES key length of ``encryptedConnection`` in bits.
    public let encryptedConnectionKeyBits: Int?

    public init(
        appleSessionKey: Data? = nil,
        encryptedConnection: (any RFBConnection)? = nil,
        encryptedConnectionKeyBits: Int? = nil
    ) {
        self.appleSessionKey = appleSessionKey
        self.encryptedConnection = encryptedConnection
        self.encryptedConnectionKeyBits = encryptedConnectionKeyBits
    }

    public static func == (lhs: AuthenticationResult, rhs: AuthenticationResult) -> Bool {
        lhs.appleSessionKey == rhs.appleSessionKey
            && (lhs.encryptedConnection == nil) == (rhs.encryptedConnection == nil)
            && lhs.encryptedConnectionKeyBits == rhs.encryptedConnectionKeyBits
    }
}

/// Protocol for VNC authentication mechanisms.
///
/// Each supported security type (VNC Auth, Apple DH, SRP) provides an
/// implementation that performs the complete authentication exchange
/// over the connection.
public protocol Authenticator: Sendable {

    /// Perform the authentication handshake over the given connection.
    ///
    /// This method should read any challenge data from the server, compute
    /// the response, and send it. It should NOT read the SecurityResult —
    /// that is handled by the transport session.
    ///
    /// - Parameter connection: The transport connection to the VNC server.
    /// - Throws: ``VNCProtocolError`` on authentication protocol errors.
    func authenticate(connection: any RFBConnection) async throws -> AuthenticationResult
}
