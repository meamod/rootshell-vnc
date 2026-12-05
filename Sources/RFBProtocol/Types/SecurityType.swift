import Foundation

/// RFB security types used during the handshake phase.
public enum SecurityType: Sendable, Equatable, Hashable {
    case none
    case vncAuthentication
    /// RSA-AES with AES-128 (TigerVNC "RA2"): the whole session is encrypted.
    case rsaAES
    /// RSA-AES that encrypts only the sign-in ("RA2ne"). Not negotiated.
    case rsaAESUnencrypted
    /// RSA-AES with a second key exchange. Not negotiated.
    case rsaAESTwoStep
    /// RSA-AES with AES-256 (TigerVNC "RA2_256").
    case rsaAES256
    /// RSA-AES-256 that encrypts only the sign-in ("RA2ne_256"). Not negotiated.
    case rsaAES256Unencrypted
    /// RSA-AES-256 with a second key exchange. Not negotiated.
    case rsaAES256TwoStep
    case tight
    case vencrypt
    case apple30
    case macAuthentication
    case srp
    case appleSRP
    case unknown(UInt8)

    // MARK: - Raw value mapping

    /// The byte value transmitted on the wire for this security type.
    public var rawValue: UInt8 {
        switch self {
        case .none:                return 1
        case .vncAuthentication:   return 2
        case .rsaAES:              return 5
        case .rsaAESUnencrypted:   return 6
        case .rsaAESTwoStep:       return 13
        case .rsaAES256:           return 129
        case .rsaAES256Unencrypted: return 130
        case .rsaAES256TwoStep:    return 133
        case .tight:               return 16
        case .vencrypt:            return 19
        case .apple30:             return 30
        case .macAuthentication:   return 33
        case .srp:                 return 35
        case .appleSRP:            return 36
        case .unknown(let v):      return v
        }
    }

    /// Create a `SecurityType` from its wire byte value.
    public init(rawValue: UInt8) {
        switch rawValue {
        case 1:  self = .none
        case 2:  self = .vncAuthentication
        case 5:  self = .rsaAES
        case 6:  self = .rsaAESUnencrypted
        case 13: self = .rsaAESTwoStep
        case 129: self = .rsaAES256
        case 130: self = .rsaAES256Unencrypted
        case 133: self = .rsaAES256TwoStep
        case 16: self = .tight
        case 19: self = .vencrypt
        case 30: self = .apple30
        case 33: self = .macAuthentication
        case 35: self = .srp
        case 36: self = .appleSRP
        default: self = .unknown(rawValue)
        }
    }

    /// Generic preference order for supported types (higher = more preferred).
    /// Returns `nil` for types this client cannot negotiate. The built-in
    /// automatic policy also considers server context and interoperability, so
    /// it does not select solely by this value.
    public var negotiationPriority: Int? {
        switch self {
        case .none:                return 0
        case .vncAuthentication:   return 1
        // TightVNC's wrapper around None or the VNC password.
        case .tight:               return 1
        case .apple30:             return 2
        case .appleSRP:            return 2
        case .macAuthentication:   return 3
        case .vencrypt:            return 4
        case .rsaAES:              return 5
        case .rsaAES256:           return 6
        // Not yet implemented:
        case .rsaAESUnencrypted, .rsaAESTwoStep,
             .rsaAES256Unencrypted, .rsaAES256TwoStep:
            return nil
        case .srp:                 return nil
        case .unknown:             return nil
        }
    }
}

/// User-facing policy for selecting the outer RFB security type.
///
/// `.automatic` is deliberately compatibility-first: Apple authentication is
/// considered only for Apple servers with a username, while conventional
/// servers use VNC Authentication when available and VeNCrypt when it is the
/// server's only supported authenticated option.
public enum VNCSecurityPolicy: String, Sendable, Equatable, Hashable, CaseIterable {
    case automatic
    case requireEncryption
    case none
    case vncAuthentication
    case apple30
    case macAuthentication
    case appleSRP
}

extension SecurityType {
    /// The wire number with a known name, for error messages: "16 Tight".
    public var wireDescription: String {
        let name: String
        switch rawValue {
        case 1: name = "None"
        case 2: name = "VNC password"
        case 5: name = "RSA-AES"
        case 6: name = "RSA-AES sign-in only"
        case 13: name = "RSA-AES two-step"
        case 16: name = "Tight"
        case 17: name = "Ultra"
        case 18: name = "TLS"
        case 19: name = "VeNCrypt"
        case 20: name = "GTK-VNC SASL"
        case 21: name = "MD5 hash"
        case 22: name = "xvp"
        case 30: name = "Apple Diffie-Hellman"
        case 33: name = "Apple sign-in"
        case 35: name = "SRP"
        case 36: name = "Apple SRP"
        case 113: name = "UltraVNC MS-Logon II"
        case 129: name = "RSA-AES-256"
        case 130: name = "RSA-AES-256 sign-in only"
        case 133: name = "RSA-AES-256 two-step"
        default: name = ""
        }
        return name.isEmpty ? "\(rawValue)" : "\(rawValue) \(name)"
    }

    /// RSA-AES types that encrypt the whole session, strongest first.
    public static let encryptingRSAAES: [SecurityType] = [.rsaAES256, .rsaAES]

    /// The AES key length in bytes of an RSA-AES type this client negotiates.
    public var rsaAESKeyLength: Int? {
        switch self {
        case .rsaAES: return 16
        case .rsaAES256: return 32
        default: return nil
        }
    }

    /// An Apple-protocol server offering SRP without the 30/33 types every
    /// Mac offers: Screen Sharing servers on other systems, such as wayshare.
    public static func offersAppleSRPWithoutMacTypes(_ offered: [SecurityType]) -> Bool {
        offered.contains(.appleSRP)
            && !offered.contains(.apple30)
            && !offered.contains(.macAuthentication)
    }
}
