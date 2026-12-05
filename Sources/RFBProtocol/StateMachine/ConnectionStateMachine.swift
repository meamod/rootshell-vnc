import Foundation

/// A pure, synchronous state machine for the RFB connection lifecycle.
///
/// Given the current state and an event, `handle(event:)` returns a list
/// of actions the transport layer should perform and transitions the
/// internal state accordingly.
///
/// This type has no I/O dependencies and is safe to use from any context.
public struct ConnectionStateMachine: Sendable {

    // MARK: - State

    /// The current connection state.
    public private(set) var state: ConnectionState = .idle

    /// The negotiated protocol version (set after version exchange).
    public private(set) var negotiatedVersion: ProtocolVersion?

    /// The version the server reported, before client selection.
    public private(set) var serverReportedVersion: ProtocolVersion?

    /// The security type selected during handshake.
    public private(set) var selectedSecurityType: SecurityType?

    /// Security types the server offered. On the RFB 3.3 server-selected
    /// path this holds just the server's choice.
    public private(set) var offeredSecurityTypes: [SecurityType] = []

    /// The server's initialization info (set after ServerInit).
    public private(set) var serverInit: ServerInit?

    /// Current framebuffer geometry. Unlike `serverInit`, these values track
    /// successful DesktopSize changes for all later update requests.
    public private(set) var framebufferWidth: UInt16 = 0
    public private(set) var framebufferHeight: UInt16 = 0

    /// The preferred pixel format to request from the server.
    public var preferredPixelFormat: PixelFormat

    /// The preferred encoding list to request from the server.
    public var preferredEncodings: [Encoding]

    public var securityPolicy: VNCSecurityPolicy
    public var hasUsername: Bool

    public static let defaultPreferredEncodings: [Encoding] = [
        // Prefer copyRect (cheap) then raw (simple, reliable).
        // ZRLE/Zlib are available through the renderer but left to higher-level
        // configuration so tests and callers can choose their own risk profile.
        .copyRect, .raw,
        // Pseudo-encodings (informational, server-initiated).
        .cursor, .xCursor, .desktopSize, .extendedDesktopSize,
        .encryptionInfo, .serverDisplayInfo,
        .mediaStreamOffer, .mediaStreamAnswer,
    ]

    // MARK: - Init

    public init(
        preferredPixelFormat: PixelFormat = .bgra8888,
        preferredEncodings: [Encoding] = ConnectionStateMachine.defaultPreferredEncodings,
        securityPolicy: VNCSecurityPolicy = .automatic,
        hasUsername: Bool = false
    ) {
        self.preferredPixelFormat = preferredPixelFormat
        self.preferredEncodings = preferredEncodings
        self.securityPolicy = securityPolicy
        self.hasUsername = hasUsername
    }

    // MARK: - Event handling

    /// Process an event and return the actions the transport layer should perform.
    public mutating func handle(event: ConnectionEvent) -> [ConnectionAction] {
        switch (state, event) {

        // MARK: idle / connecting → waitingForProtocolVersion

        case (.idle, .connected):
            state = .waitingForProtocolVersion
            return []

        case (.connecting, .connected):
            state = .waitingForProtocolVersion
            return []

        // MARK: waitingForProtocolVersion → waitingForSecurityTypes

        case (.waitingForProtocolVersion, .receivedProtocolVersion(let serverVersion)):
            serverReportedVersion = serverVersion
            let ourVersion: ProtocolVersion
            if serverVersion.isApple {
                // Apple ARD: echo back their version to activate Apple extensions.
                ourVersion = serverVersion
            } else if serverVersion.isAtLeast(.v3_8) {
                ourVersion = .v3_8
            } else if serverVersion.isAtLeast(.v3_7) {
                ourVersion = .v3_7
            } else if serverVersion.isAtLeast(.v3_3) {
                ourVersion = .v3_3
            } else {
                state = .failed(.unsupportedVersion)
                return [.reportError(.unsupportedVersion)]
            }

            negotiatedVersion = ourVersion
            state = .waitingForSecurityTypes
            return [.sendProtocolVersion(ourVersion)]

        // MARK: waitingForSecurityTypes → authenticating / waitingForAuthResult

        case (.waitingForSecurityTypes, .receivedSecurityTypes(let types)):
            offeredSecurityTypes = types
            guard !types.isEmpty else {
                let error = VNCProtocolError.authenticationFailed("Server offered no security types")
                state = .failed(error)
                return [.reportError(error)]
            }

            guard let selected = selectBestSecurityType(from: types) else {
                let error = VNCProtocolError.authenticationFailed(
                    requiresUsername(types)
                        ? "This server requires a user name and password"
                        : "The server does not offer the requested security method "
                            + "(it offers \(types.map(\.wireDescription).joined(separator: ", ")))")
                state = .failed(error)
                return [.reportError(error)]
            }
            selectedSecurityType = selected

            switch selected {
            case .none:
                // No authentication needed.
                // For 3.8+ the server still sends a SecurityResult.
                // For 3.3/3.7 it may go straight to ServerInit.
                if let v = negotiatedVersion, v.isAtLeast(.v3_8) {
                    state = .waitingForAuthResult
                    return [.sendSecurityType(selected)]
                } else {
                    state = .waitingForServerInit
                    return [.sendSecurityType(selected), .requestServerInit]
                }

            default:
                state = .authenticating(selected)
                return [.sendSecurityType(selected)]
            }

        case (.waitingForSecurityTypes, .receivedServerSelectedSecurityType(let selected)):
            offeredSecurityTypes = [selected]
            guard securityTypeIsAllowed(selected) else {
                let error = VNCProtocolError.authenticationFailed(
                    "The server selected a security method that violates the configured policy")
                state = .failed(error)
                return [.reportError(error)]
            }
            selectedSecurityType = selected
            switch selected {
            case .none:
                state = .waitingForServerInit
                return [.requestServerInit]
            default:
                state = .authenticating(selected)
                return []
            }

        // MARK: authenticating

        case (.authenticating(let secType), .receivedAuthChallenge(let challenge)):
            return [.performAuthentication(secType, challenge)]

        case (.authenticating, .authenticationSucceeded):
            state = .waitingForServerInit
            return [.requestServerInit]

        case (.authenticating, .authenticationFailed(let reason)):
            let error = VNCProtocolError.authenticationFailed(reason)
            state = .failed(error)
            return [.reportError(error)]

        // MARK: waitingForAuthResult

        case (.waitingForAuthResult, .authenticationSucceeded):
            state = .waitingForServerInit
            return [.requestServerInit]

        case (.waitingForAuthResult, .authenticationFailed(let reason)):
            let error = VNCProtocolError.authenticationFailed(reason)
            state = .failed(error)
            return [.reportError(error)]

        // MARK: waitingForServerInit → operational

        case (.waitingForServerInit, .receivedServerInit(let si)):
            serverInit = si
            framebufferWidth = si.framebufferWidth
            framebufferHeight = si.framebufferHeight
            state = .operational

            return [
                .sendSetPixelFormat(preferredPixelFormat),
                .sendSetEncodings(preferredEncodings),
                .sendFramebufferUpdateRequest(
                    incremental: false,
                    width: si.framebufferWidth,
                    height: si.framebufferHeight
                ),
            ]

        // MARK: operational

        case (.operational, .receivedFramebufferUpdate(let rects)):
            if let resize = rects.last(where: \.isSuccessfulDesktopResize) {
                framebufferWidth = resize.width
                framebufferHeight = resize.height
            }
            var actions: [ConnectionAction] = [.updateFramebuffer(rects)]
            if framebufferWidth > 0, framebufferHeight > 0 {
                actions.append(.sendFramebufferUpdateRequest(
                    incremental: true,
                    width: framebufferWidth,
                    height: framebufferHeight
                ))
            }
            return actions

        case (.operational, .receivedBell):
            return [.notifyBell]

        case (.operational, .receivedServerCutText(let text)):
            return [.notifyClipboard(text)]

        case (.operational, .receivedEncryptionInfo):
            return [.sendEncryptionResponse]

        case (.operational, .receivedAppleDisplayInfo):
            // Display info is informational; no response action needed.
            return []

        case (.operational, .receivedMediaStreamOffer(let offer)):
            let answer = AppleMediaStreamAnswer(streamID: offer.streamID, accepted: true)
            return [.sendMediaStreamAnswer(answer)]

        // MARK: disconnect (from any state)

        case (_, .userRequestedDisconnect):
            state = .disconnecting
            return [.disconnect]

        case (_, .connectionLost(let error)):
            state = .failed(error)
            return [.reportError(error)]

        // MARK: unexpected events

        default:
            return [.reportError(.unexpectedMessage)]
        }
    }

    // MARK: - Helpers

    /// Transition from idle to connecting (for callers that track
    /// the TCP establishment separately).
    public mutating func beginConnecting() {
        state = .connecting
    }

    // MARK: - Security type selection

    private func selectBestSecurityType(from types: [SecurityType]) -> SecurityType? {
        // A diagnostic override must never downgrade an explicitly encrypted
        // session. Handle this policy before consulting process state.
        if securityPolicy == .requireEncryption {
            return encryptedChoice(from: types)
        }

        if let forced = ProcessInfo.processInfo.environment["ROOTSHELL_VNC_SECURITY_TYPE"] {
            let selected: SecurityType? = {
                switch forced.lowercased() {
                case "none": return SecurityType.none
                case "vnc", "vncAuthentication".lowercased(): return .vncAuthentication
                case "apple30", "dh": return .apple30
                case "mac", "macAuthentication".lowercased(), "type33": return .macAuthentication
                case "applesrp", "type36": return .appleSRP
                default:
                    if let raw = UInt8(forced) {
                        return SecurityType(rawValue: raw)
                    }
                    return nil
                }
            }()
            if let selected, types.contains(selected) {
                return selected
            }
        }

        switch securityPolicy {
        case .none:
            return types.contains(.none) ? SecurityType.none : nil
        case .vncAuthentication:
            return types.contains(.vncAuthentication) ? .vncAuthentication : nil
        case .apple30:
            return types.contains(.apple30) ? .apple30 : nil
        case .macAuthentication:
            return types.contains(.macAuthentication) ? .macAuthentication : nil
        case .appleSRP:
            return types.contains(.appleSRP) ? .appleSRP : nil
        case .requireEncryption:
            // Handled before diagnostic overrides above.
            return encryptedChoice(from: types)
        case .automatic:
            if negotiatedVersion?.isApple == true, hasUsername {
                if types.contains(.macAuthentication) { return .macAuthentication }
                if types.contains(.apple30) { return .apple30 }
                if types.contains(.appleSRP) { return .appleSRP }
            }
            // RSA-AES encrypts the whole session with no certificate to
            // manage, so it wins over a plain VNC password where offered
            // (TigerVNC 1.13 and later, wayvnc).
            if let rsaAES = SecurityType.encryptingRSAAES.first(where: types.contains) {
                return rsaAES
            }
            // TigerVNC commonly offers anonymous TLSVnc alongside VncAuth.
            // NIOSSL cannot negotiate anonymous cipher suites, so take the
            // interoperable choice when both outer types are present. X509-
            // only servers (including secured wayvnc) still select VeNCrypt.
            if types.contains(.vncAuthentication) { return .vncAuthentication }
            if types.contains(.vencrypt) { return .vencrypt }
            // TightVNC servers often offer only their own type, which wraps
            // None or the VNC password.
            if types.contains(.tight) { return .tight }
            if types.contains(.none) { return SecurityType.none }
            return nil
        }
    }

    /// Types that encrypt the whole session: RSA-AES first (it needs no
    /// certificate), then VeNCrypt. A Mac signed in to with a user name may also
    /// use its own sign-in (type 33, whose RSA key the client can check) or Apple
    /// SRP (type 36, which never gives the server the password); the Mac then
    /// encrypts the session. Apple's Diffie-Hellman sign-in (type 30) is never
    /// chosen here: it has no key to check, so it hands the password to whatever
    /// answers as a Mac.
    private func encryptedChoice(from types: [SecurityType]) -> SecurityType? {
        if negotiatedVersion?.isApple == true, hasUsername {
            if types.contains(.macAuthentication) { return .macAuthentication }
            if types.contains(.appleSRP) { return .appleSRP }
        }
        if let rsaAES = SecurityType.encryptingRSAAES.first(where: types.contains) {
            return rsaAES
        }
        return types.contains(.vencrypt) ? .vencrypt : nil
    }

    /// Automatic selection skipped Apple types only because no username was set.
    private func requiresUsername(_ types: [SecurityType]) -> Bool {
        securityPolicy == .automatic
            && negotiatedVersion?.isApple == true
            && !hasUsername
            && types.contains { [.apple30, .macAuthentication, .appleSRP].contains($0) }
    }

    /// RFB 3.3 does not let the client choose a type, but a server-selected
    /// type still has to satisfy the user's policy before any authentication
    /// or ClientInit bytes are sent.
    private func securityTypeIsAllowed(_ type: SecurityType) -> Bool {
        switch securityPolicy {
        case .requireEncryption:
            if negotiatedVersion?.isApple == true, hasUsername,
               type == .macAuthentication || type == .appleSRP {
                return true
            }
            return type == .vencrypt || SecurityType.encryptingRSAAES.contains(type)
        case .none:
            return type == .none
        case .vncAuthentication:
            return type == .vncAuthentication
        case .apple30:
            return type == .apple30
        case .macAuthentication:
            return type == .macAuthentication
        case .appleSRP:
            return type == .appleSRP
        case .automatic:
            switch type {
            case .none, .vncAuthentication, .vencrypt, .apple30, .macAuthentication, .appleSRP,
                 .rsaAES, .rsaAES256, .tight:
                return true
            default:
                return false
            }
        }
    }

    /// Commit usable framebuffer bounds supplied by a negotiated extension.
    /// Package-scoped so transport implementations can keep request geometry
    /// coherent without adding an extension-specific public event case.
    package mutating func acceptFramebufferGeometry(
        width: UInt16,
        height: UInt16
    ) {
        guard state == .operational, width > 0, height > 0 else { return }
        framebufferWidth = width
        framebufferHeight = height
    }
}
