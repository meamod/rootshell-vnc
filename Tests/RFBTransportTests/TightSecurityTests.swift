import Foundation
import XCTest
import RFBProtocol
@testable import RFBTransport

/// TightVNC's security type 16, as TightVNC 2.x for Windows offers it alone.
final class TightSecurityTests: XCTestCase {

    private static func capability(_ code: UInt32, _ vendor: String, _ name: String) -> Data {
        uint32(code) + Data(vendor.utf8) + Data(name.utf8)
    }

    private static func uint32(_ value: UInt32) -> Data {
        Data((0..<4).reversed().map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) })
    }

    private func runSession(tunnels: [Data], auth: [Data], challenge: Bool) async throws
        -> (TransportSession, ScriptedRFBConnection) {
        let connection = ScriptedRFBConnection()
        var script = ProtocolVersion.v3_8.wireBytes()
        script.append(contentsOf: [1, SecurityType.tight.rawValue])
        script.append(Self.uint32(UInt32(tunnels.count)))
        tunnels.forEach { script.append($0) }
        script.append(Self.uint32(UInt32(auth.count)))
        auth.forEach { script.append($0) }
        if challenge { script.append(Data(repeating: 9, count: 16)) }
        script.append(Self.uint32(0))  // SecurityResult: OK
        // ServerInit, then the interaction capabilities: 1 server message,
        // 1 client message, 2 encodings, padding, and their records.
        script.append(Data([0, 6, 0, 4]))
        script.append(PixelFormat.bgra8888.wireBytes())
        script.append(Self.uint32(5) + Data("tight".utf8))
        script.append(Data([0, 1, 0, 1, 0, 2, 0, 0]))
        script.append(Self.capability(130, "TGHT", "FTS_LSDT"))
        script.append(Self.capability(130, "TGHT", "FTC_LSRQ"))
        script.append(Self.capability(7, "TGHT", "TIGHT___"))
        script.append(Self.capability(0xFFFFFF00, "TGHT", "COMPRLVL"))
        await connection.enqueueServerBytes(script)

        let session = TransportSession(
            host: "tight.test", port: 5900, password: "password",
            preferredEncodings: [.raw], connection: connection)
        try await session.connect()
        return (session, connection)
    }

    func testTightWithVNCPasswordReachesServerInit() async throws {
        let (session, connection) = try await runSession(
            tunnels: [Self.capability(0, "TGHT", "NOTUNNEL")],
            auth: [Self.capability(2, "STDV", "VNCAUTH_")],
            challenge: true)
        let info = await session.handshakeInfo
        XCTAssertEqual(info.selectedSecurityType, .tight)
        let sent = await connection.sentBytes()
        // Version, type 16, tunnel 0, auth 2, the 16-byte response, ClientInit.
        let afterVersion = sent.dropFirst(12)
        XCTAssertEqual(Array(afterVersion.prefix(9)), [16, 0, 0, 0, 0, 0, 0, 0, 2])
        XCTAssertEqual(afterVersion.count >= 9 + 16 + 1, true)
        XCTAssertEqual(afterVersion[afterVersion.startIndex + 25], 1)  // ClientInit shared
        await session.disconnect()
    }

    func testTightWithoutAuthenticationOrTunnels() async throws {
        let (session, connection) = try await runSession(tunnels: [], auth: [], challenge: false)
        let info = await session.handshakeInfo
        XCTAssertEqual(info.selectedSecurityType, .tight)
        let sent = await connection.sentBytes()
        // Version, type 16, then straight to ClientInit.
        XCTAssertEqual(Array(sent.dropFirst(12).prefix(2)), [16, 1])
        await session.disconnect()
    }

    func testAutomaticTakesTightOnlyWithoutAPlainPassword() {
        var sm = ConnectionStateMachine()
        _ = sm.handle(event: .connected)
        _ = sm.handle(event: .receivedProtocolVersion(.v3_8))
        _ = sm.handle(event: .receivedSecurityTypes([.tight, .none]))
        XCTAssertEqual(sm.selectedSecurityType, .tight)

        var both = ConnectionStateMachine()
        _ = both.handle(event: .connected)
        _ = both.handle(event: .receivedProtocolVersion(.v3_8))
        _ = both.handle(event: .receivedSecurityTypes([.tight, .vncAuthentication]))
        XCTAssertEqual(both.selectedSecurityType, .vncAuthentication)
    }
}
