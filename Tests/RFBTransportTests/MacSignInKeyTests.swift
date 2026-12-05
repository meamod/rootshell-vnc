import Foundation
import Security
import XCTest
import RFBProtocol
@testable import RFBTransport

/// Require encryption with a Mac, and checking the Mac's sign-in key (type 33)
/// before any credentials are sent.
final class MacSignInKeyTests: XCTestCase {

    private func selection(_ types: [SecurityType], username: Bool,
                           version: ProtocolVersion = .apple) -> SecurityType? {
        var sm = ConnectionStateMachine(securityPolicy: .requireEncryption, hasUsername: username)
        _ = sm.handle(event: .connected)
        _ = sm.handle(event: .receivedProtocolVersion(version))
        _ = sm.handle(event: .receivedSecurityTypes(types))
        return sm.selectedSecurityType
    }

    /// What macOS Screen Sharing offers.
    private let macTypes: [SecurityType] = [.apple30, .macAuthentication, .appleSRP, .vncAuthentication, .srp]

    func testRequireEncryptionTakesTheMacSignInWithAUserName() {
        XCTAssertEqual(selection(macTypes, username: true), .macAuthentication)
    }

    func testRequireEncryptionFallsBackToAppleSRP() {
        XCTAssertEqual(selection([.apple30, .appleSRP, .vncAuthentication], username: true), .appleSRP)
    }

    func testRequireEncryptionNeverTakesAppleDiffieHellmanOrTheVNCPassword() {
        XCTAssertNil(selection([.apple30, .vncAuthentication], username: true))
    }

    func testRequireEncryptionWithoutAUserNameRefusesAMac() {
        XCTAssertNil(selection(macTypes, username: false))
    }

    func testRequireEncryptionIgnoresAppleTypesFromAServerThatIsNotAMac() {
        XCTAssertNil(selection([.macAuthentication, .appleSRP, .vncAuthentication],
                               username: true, version: .v3_8))
    }

    // MARK: The sign-in key

    private static func macKeyDER() throws -> Data {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
        ]
        var error: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error),
              let publicKey = SecKeyCopyPublicKey(privateKey),
              let der = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            throw error!.takeRetainedValue() as Error
        }
        return der
    }

    /// The Mac's reply to the RSA1 request: version, key length, DER key, one trailing byte.
    private static func keyReply(_ der: Data) -> Data {
        var body = Data([0x01, 0x00])
        body.append(contentsOf: withUnsafeBytes(of: UInt32(der.count).bigEndian, Array.init))
        body.append(der)
        body.append(0)
        var message = Data(withUnsafeBytes(of: UInt32(body.count).bigEndian, Array.init))
        message.append(body)
        return message
    }

    private final class Seen: @unchecked Sendable {
        var request: VNCCertificateValidationRequest?
    }

    func testRejectedKeySendsNoCredentials() async throws {
        let der = try Self.macKeyDER()
        let connection = ScriptedRFBConnection()
        await connection.enqueueServerBytes(Self.keyReply(der))
        let seen = Seen()
        let authenticator = MacAuthenticator(
            username: "user", password: "secret", host: "mac.test", port: 5900,
            serverKeyValidationHandler: { request in
                seen.request = request
                return .reject
            })
        do {
            _ = try await authenticator.authenticate(connection: connection)
            XCTFail("Expected the untrusted key to end the sign-in")
        } catch {}
        XCTAssertEqual(seen.request?.serverPublicKey, der)
        XCTAssertEqual(seen.request?.serverKeyKind, .appleSignIn)
        XCTAssertEqual(seen.request?.host, "mac.test")
        // Only the type byte and the 14-byte RSA1 request went out.
        let sent = await connection.sentBytes()
        XCTAssertEqual(sent.count, 1 + 4 + 10)
    }

    func testTrustedKeyGoesOnToSignIn() async throws {
        let der = try Self.macKeyDER()
        let connection = ScriptedRFBConnection()
        await connection.enqueueServerBytes(Self.keyReply(der) + Data([0, 0, 0, 0]))
        let authenticator = MacAuthenticator(
            username: "user", password: "secret", host: "mac.test", port: 5900,
            serverKeyValidationHandler: { _ in .acceptOnce })
        let result = try await authenticator.authenticate(connection: connection)
        XCTAssertNotNil(result.appleSessionKey)
        let sent = await connection.sentBytes()
        XCTAssertGreaterThan(sent.count, 1 + 4 + 10)
    }
}
