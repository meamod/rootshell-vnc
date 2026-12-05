import Foundation
import RFBProtocol

/// Which kind of key ``VNCCertificateValidationRequest/serverPublicKey`` is.
public enum VNCServerKeyKind: String, Sendable, Equatable {
    /// RSA-AES (security types 5 and 129): a 32-bit length in bits, then the
    /// modulus and the exponent.
    case rsaAES
    /// Apple's Mac sign-in (security type 33): the DER-encoded RSA public key the
    /// Mac encrypts the credentials to. A Mac keeps it between connections, so it
    /// can be remembered like an SSH host key; without checking it, anything that
    /// answers as a Mac receives the password.
    case appleSignIn
}

/// Certificate details supplied when platform trust rejects a VeNCrypt peer,
/// or the server's RSA key during an RSA-AES or Mac sign-in handshake.
public struct VNCCertificateValidationRequest: Sendable {
    public let host: String
    public let port: UInt16
    /// The VeNCrypt certificate chain, leaf first. Empty for RSA-AES.
    public let certificateChainDER: [Data]
    /// RSA-AES: the server's public key exactly as it was sent (a 32-bit key
    /// length in bits, then the modulus and the exponent, each that many bits
    /// long). There is no certificate, so the key itself is what a client
    /// remembers or shows as a fingerprint. Nil for VeNCrypt.
    public let serverPublicKey: Data?
    /// What `serverPublicKey` is; nil for VeNCrypt.
    public let serverKeyKind: VNCServerKeyKind?

    public init(host: String, port: UInt16, certificateChainDER: [Data],
                serverPublicKey: Data? = nil, serverKeyKind: VNCServerKeyKind? = nil) {
        self.host = host
        self.port = port
        self.certificateChainDER = certificateChainDER
        self.serverPublicKey = serverPublicKey
        self.serverKeyKind = serverPublicKey == nil ? nil : (serverKeyKind ?? .rsaAES)
    }
}

public enum VNCCertificateValidationResult: Sendable, Equatable {
    /// Accept this handshake without changing persistent trust.
    case acceptOnce
    /// Accept this handshake after the validation handler has persisted its
    /// trust decision. The transport deliberately owns no credential store;
    /// handlers must complete persistence before returning this result.
    case acceptAndStore
    case reject
}

public typealias VNCCertificateValidationHandler = @Sendable (
    VNCCertificateValidationRequest
) async -> VNCCertificateValidationResult

public struct RFBTLSConfiguration: Sendable {
    public let serverHostname: String
    public let serverPort: UInt16
    public let certificateValidationHandler: VNCCertificateValidationHandler?

    public init(
        serverHostname: String,
        serverPort: UInt16,
        certificateValidationHandler: VNCCertificateValidationHandler? = nil
    ) {
        self.serverHostname = serverHostname
        self.serverPort = serverPort
        self.certificateValidationHandler = certificateValidationHandler
    }
}

/// A reliable, ordered byte stream carrying one RFB session.
///
/// `TCPConnection` is the default implementation; hosts may inject their own
/// (an SSH direct-tcpip channel, a tssh tunnel, ...) through
/// `VNCConfiguration.transportProvider`. The transport session, authenticators,
/// and crypto channels are all written against this surface, so a conforming
/// type gets the complete RFB feature set except Apple's UDP media path.
///
/// Contracts implementations must uphold:
/// - **Buffering**: `read(upTo:)` must drain any user-space receive buffer
///   before touching the wire — earlier large receives may already hold bytes
///   that arrived glued to previous records, and bypassing the buffer would
///   reorder the stream. `read(exactly:)` returns exactly `count` bytes or
///   throws.
/// - **Errors**: throw ``VNCProtocolError`` where possible; use
///   `.connectionClosed` for EOF (including a partial read truncated by EOF)
///   and `.ioError` for transport failures. Reads and sends after `close()`
///   throw `.connectionClosed`.
/// - **Close**: `close()` must be idempotent and prompt — it releases any
///   suspended reads (which then throw `.connectionClosed`) and must not
///   invoke the disconnect handler for a locally requested close.
/// - **Disconnect handler**: report terminal transport-level failures that
///   occur outside an awaited read (for example a socket failed while the app
///   was suspended). At most one handler is installed at a time; installing
///   `nil` removes it.
public protocol RFBConnection: Sendable {

    /// Establish the transport. Throws on failure or timeout.
    func connect() async throws

    /// Read exactly `count` bytes. Throws on error or EOF.
    func read(exactly count: Int) async throws -> Data

    /// Read at least 1 and up to `maxCount` bytes, serving buffered bytes
    /// before the wire. Useful when the exact size is unknown.
    func read(upTo maxCount: Int) async throws -> Data

    /// Send data to the server. Throws on error.
    func send(_ data: Data) async throws

    /// Close the transport. Idempotent; safe to call at any time.
    func close() async

    /// Observe terminal transport failures that a pending read cannot report.
    func setDisconnectHandler(
        _ handler: (@Sendable (VNCProtocolError) -> Void)?
    ) async

    /// Snapshot the network route carrying this connection, when known.
    /// Tunneled transports typically cannot describe the underlying path
    /// and use the default `nil`.
    func pathCharacteristics() async -> NetworkPathCharacteristics?

    /// Numeric address of the peer selected by the connected transport.
    ///
    /// Apple's UDP media sockets normally target this exact address rather
    /// than resolving the user-entered hostname again: a dual-stack hostname
    /// can otherwise put TCP on IPv6 and UDP on IPv4. Implementations should
    /// keep an IPv6 scope identifier (for example `%en0`) when one is present.
    /// The session may retain an overlay hostname when its resolver has a
    /// required media-family preference. Tunneled transports normally use the
    /// default `nil`.
    func remoteEndpointHost() async -> String?

    /// Whether this byte stream can install TLS after the plaintext RFB
    /// version/security exchange used by VeNCrypt.
    func supportsTLSUpgrade() async -> Bool

    /// Upgrade the existing byte stream in-place. Reads and writes after this
    /// returns carry decrypted/encrypted application bytes respectively.
    func startTLS(configuration: RFBTLSConfiguration) async throws
}

extension RFBConnection {
    public func pathCharacteristics() async -> NetworkPathCharacteristics? {
        nil
    }

    public func remoteEndpointHost() async -> String? { nil }

    public func supportsTLSUpgrade() async -> Bool { false }

    public func startTLS(configuration _: RFBTLSConfiguration) async throws {
        throw VNCProtocolError.protocolViolation(
            "This connection transport cannot upgrade to TLS")
    }
}
