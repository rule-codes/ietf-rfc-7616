extension IETF.RFC.`7616`.Digest {

    @frozen public struct Algorithm {

        public let hash: IETF.RFC.`9110`.Token

        public let isSession: Bool

        public init(hash: IETF.RFC.`9110`.Token, isSession: Bool = false) {
            self.hash = hash
            self.isSession = isSession
        }
    }
}

extension IETF.RFC.`7616`.Digest.Algorithm {

    public static let md5 = Self(hash: IETF.RFC.`9110`.Token(unchecked: "MD5"))

    public static let sha256 = Self(hash: IETF.RFC.`9110`.Token(unchecked: "SHA-256"))

    public static let sha512256 = Self(hash: IETF.RFC.`9110`.Token(unchecked: "SHA-512-256"))

    public var session: Self { Self(hash: hash, isSession: true) }

    public init(_ name: String) throws(IETF.RFC.`9110`.Token.Error) {
        let suffix = "-sess"
        let isSession = name.lowercased().hasSuffix(suffix)
        self.init(
            hash: try IETF.RFC.`9110`.Token(isSession ? String(name.dropLast(suffix.count)) : name),
            isSession: isSession
        )
    }
}

extension IETF.RFC.`7616`.Digest.Algorithm: Hashable {

    public static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.isSession == rhs.isSession && lhs.hash.description.lowercased() == rhs.hash.description.lowercased()
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(hash.description.lowercased())
        hasher.combine(isSession)
    }
}

extension IETF.RFC.`7616`.Digest.Algorithm: CustomStringConvertible {
    public var description: String {
        isSession ? hash.description + "-sess" : hash.description
    }
}
