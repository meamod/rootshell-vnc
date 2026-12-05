import CommonCrypto
import Foundation
import RFBProtocol

/// AES in EAX mode (Bellare, Rogaway and Wagner): CTR encryption with an
/// OMAC (CMAC) tag over the nonce, the header and the ciphertext. RSA-AES
/// protects every message with it.
struct AESEAX: Sendable {
    static let blockSize = 16
    static let tagLength = 16

    private let key: [UInt8]
    private let k1: [UInt8]
    private let k2: [UInt8]

    init(key: [UInt8]) throws {
        guard key.count == kCCKeySizeAES128 || key.count == kCCKeySizeAES192
            || key.count == kCCKeySizeAES256 else {
            throw VNCProtocolError.protocolViolation("AES key of \(key.count) bytes")
        }
        self.key = key
        let l = try Self.ecb(key: key, [UInt8](repeating: 0, count: Self.blockSize))
        k1 = Self.double(l)
        k2 = Self.double(k1)
    }

    /// Encrypts `plaintext` and returns the ciphertext and its tag.
    func seal(_ plaintext: [UInt8], nonce: [UInt8], header: [UInt8]) throws
        -> (ciphertext: [UInt8], tag: [UInt8]) {
        let n = try omac(0, nonce)
        let h = try omac(1, header)
        let ciphertext = try ctr(plaintext, counter: n)
        var tag = try omac(2, ciphertext)
        for i in 0..<Self.tagLength { tag[i] ^= n[i] ^ h[i] }
        return (ciphertext, tag)
    }

    /// Checks the tag and decrypts. Throws when the tag does not match.
    func open(_ ciphertext: [UInt8], tag: [UInt8], nonce: [UInt8], header: [UInt8]) throws
        -> [UInt8] {
        let n = try omac(0, nonce)
        let h = try omac(1, header)
        let c = try omac(2, ciphertext)
        guard tag.count == Self.tagLength else {
            throw VNCProtocolError.protocolViolation("RSA-AES message tag has the wrong length")
        }
        var difference: UInt8 = 0
        for i in 0..<Self.tagLength { difference |= tag[i] ^ n[i] ^ h[i] ^ c[i] }
        guard difference == 0 else {
            throw VNCProtocolError.protocolViolation(
                "An encrypted message failed its integrity check")
        }
        return try ctr(ciphertext, counter: n)
    }

    // MARK: - OMAC

    /// OMAC^t(M) = CMAC(K, [t]₁₂₈ ‖ M).
    private func omac(_ t: UInt8, _ message: [UInt8]) throws -> [UInt8] {
        var data = [UInt8](repeating: 0, count: Self.blockSize)
        data[Self.blockSize - 1] = t
        data += message
        let remainder = data.count % Self.blockSize
        let headCount: Int
        var last: [UInt8]
        if remainder == 0 {
            headCount = data.count - Self.blockSize
            last = Array(data[headCount...])
            for i in 0..<Self.blockSize { last[i] ^= k1[i] }
        } else {
            headCount = data.count - remainder
            last = Array(data[headCount...]) + [0x80]
                + [UInt8](repeating: 0, count: Self.blockSize - remainder - 1)
            for i in 0..<Self.blockSize { last[i] ^= k2[i] }
        }
        if headCount > 0 {
            let chained = try Self.cbcLastBlock(key: key, Array(data[..<headCount]))
            for i in 0..<Self.blockSize { last[i] ^= chained[i] }
        }
        return try Self.ecb(key: key, last)
    }

    private static func double(_ block: [UInt8]) -> [UInt8] {
        var result = [UInt8](repeating: 0, count: blockSize)
        var carry: UInt8 = 0
        for i in stride(from: blockSize - 1, through: 0, by: -1) {
            result[i] = (block[i] << 1) | carry
            carry = block[i] >> 7
        }
        if carry != 0 { result[blockSize - 1] ^= 0x87 }
        return result
    }

    // MARK: - AES

    private static func ecb(key: [UInt8], _ input: [UInt8]) throws -> [UInt8] {
        try crypt(key: key, input, options: CCOptions(kCCOptionECBMode), iv: nil)
    }

    /// The last block of a CBC encryption with a zero IV: the CBC-MAC chain.
    private static func cbcLastBlock(key: [UInt8], _ input: [UInt8]) throws -> [UInt8] {
        let iv = [UInt8](repeating: 0, count: blockSize)
        let output = try crypt(key: key, input, options: 0, iv: iv)
        return Array(output[(output.count - blockSize)...])
    }

    private static func crypt(key: [UInt8], _ input: [UInt8], options: CCOptions,
                              iv: [UInt8]?) throws -> [UInt8] {
        let count = input.count
        var output = [UInt8](repeating: 0, count: count)
        var moved = 0
        let status = output.withUnsafeMutableBytes { out in
            CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), options,
                    key, key.count, iv, input, count, out.baseAddress, count, &moved)
        }
        guard status == kCCSuccess, moved == count else {
            throw VNCProtocolError.ioError("AES failed (\(status))")
        }
        return output
    }

    /// AES-CTR with a 128-bit big-endian counter starting at `counter`.
    private func ctr(_ input: [UInt8], counter: [UInt8]) throws -> [UInt8] {
        guard !input.isEmpty else { return [] }
        var cryptor: CCCryptorRef?
        var status = CCCryptorCreateWithMode(
            CCOperation(kCCEncrypt), CCMode(kCCModeCTR), CCAlgorithm(kCCAlgorithmAES),
            CCPadding(ccNoPadding), counter, key, key.count, nil, 0, 0,
            CCModeOptions(kCCModeOptionCTR_BE), &cryptor)
        guard status == kCCSuccess, let cryptor else {
            throw VNCProtocolError.ioError("AES-CTR setup failed (\(status))")
        }
        defer { CCCryptorRelease(cryptor) }
        let count = input.count
        var output = [UInt8](repeating: 0, count: count)
        var moved = 0
        status = output.withUnsafeMutableBytes { out in
            CCCryptorUpdate(cryptor, input, count, out.baseAddress, count, &moved)
        }
        guard status == kCCSuccess, moved == count else {
            throw VNCProtocolError.ioError("AES-CTR failed (\(status))")
        }
        return output
    }
}

/// One direction of an RSA-AES stream: each message is a 16-bit big-endian
/// length (also the EAX header), the ciphertext and a 16-byte tag. The nonce
/// is a 16-byte little-endian message counter starting at zero.
struct RSAAESMessageCipher: Sendable {
    /// TigerVNC's own limit for one message; the length field allows 65535.
    static let maxMessageLength = 8192

    private let eax: AESEAX
    private var counter = [UInt8](repeating: 0, count: AESEAX.blockSize)

    init(key: [UInt8]) throws {
        eax = try AESEAX(key: key)
    }

    /// Frames `plaintext` as one or more messages.
    mutating func seal(_ plaintext: Data) throws -> Data {
        var wire = Data()
        let bytes = [UInt8](plaintext)
        var start = 0
        repeat {
            let end = min(start + Self.maxMessageLength, bytes.count)
            let header = [UInt8(truncatingIfNeeded: (end - start) >> 8),
                          UInt8(truncatingIfNeeded: end - start)]
            let sealed = try eax.seal(Array(bytes[start..<end]), nonce: counter, header: header)
            advance()
            wire.append(contentsOf: header)
            wire.append(contentsOf: sealed.ciphertext)
            wire.append(contentsOf: sealed.tag)
            start = end
        } while start < bytes.count
        return wire
    }

    /// Opens one message: `header` is its two length bytes and `body` the
    /// ciphertext followed by the tag.
    mutating func open(header: Data, body: Data) throws -> Data {
        let bytes = [UInt8](body)
        let split = bytes.count - AESEAX.tagLength
        let plaintext = try eax.open(Array(bytes[..<split]), tag: Array(bytes[split...]),
                                     nonce: counter, header: [UInt8](header))
        advance()
        return Data(plaintext)
    }

    private mutating func advance() {
        for i in 0..<counter.count {
            counter[i] &+= 1
            if counter[i] != 0 { break }
        }
    }
}
