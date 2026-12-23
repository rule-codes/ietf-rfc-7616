extension IETF.RFC.`7616`.Digest {

    @frozen public struct Use: Hashable {

        public let nonce: String

        public let count: UInt32

        public let cnonce: String

        public let protection: Protection

        public init(nonce: String, count: UInt32, cnonce: String, protection: Protection) {
            self.nonce = nonce
            self.count = count
            self.cnonce = cnonce
            self.protection = protection
        }
    }
}

extension IETF.RFC.`7616`.Digest.Use {

    static func text(_ count: UInt32) -> String {
        let digits = String(count, radix: 16)
        return String(repeating: "0", count: 8 - digits.utf8.count) + digits
    }

    static func count(_ text: String) -> UInt32? {
        guard text.utf8.count == 8, !text.hasPrefix("+"), !text.hasPrefix("-") else { return nil }
        return UInt32(text, radix: 16)
    }
}
