import Product_Macro

extension IETF.RFC.`7616`.Digest {

    @Memberwise
    @frozen public struct Challenge: Hashable {

        public let realm: String

        public let nonce: String

        @Default([Protection.authentication])
        public let protections: [Protection]

        public let algorithm: Algorithm

        @Default([])
        public let protectionSpace: [String]

        @Default(nil)
        public let opaque: String?

        @Default(false)
        public let isStale: Bool

        @Default(true)
        public let isUTF8: Bool

        @Default(false)
        public let hashesUsername: Bool
    }
}

extension IETF.RFC.`7616`.Digest.Challenge {

    public init(_ headerValue: String) throws(IETF.RFC.`7616`.Digest.Error) {
        try self.init(IETF.RFC.`7616`.Digest.Field.single(headerValue))
    }

    init(_ parameters: IETF.RFC.`7616`.Digest.Parameters) throws(IETF.RFC.`7616`.Digest.Error) {
        self.init(
            realm: try parameters.required(.realm),
            nonce: try parameters.required(.nonce),
            protections: try parameters.required(.qop)
                .split { $0 == "," || $0 == " " || $0 == "\t" }
                .compactMap { IETF.RFC.`7616`.Digest.Protection(name: String($0)) },
            algorithm: try parameters.algorithm(),
            protectionSpace: (parameters[.domain] ?? "").split(separator: " ").map { String($0) },
            opaque: parameters[.opaque],
            isStale: parameters.flag(.stale),
            isUTF8: parameters[.charset]?.lowercased() == "utf-8",
            hashesUsername: parameters.flag(.userhash)
        )
    }

    public static func all(in headerValue: String) throws(IETF.RFC.`7616`.Digest.Error) -> [Self] {
        var result: [Self] = []
        for parameters in try IETF.RFC.`7616`.Digest.Field.challenges(in: headerValue) {
            result.append(try Self(parameters))
        }
        return result
    }

    public static func strongest(among challenges: [Self], hashes: [IETF.RFC.`7616`.Digest.Hash]) -> Self? {
        var firsts: [IETF.RFC.`7616`.Digest.Algorithm: Self] = [:]
        for challenge in challenges.reversed() where !challenge.protections.isEmpty {
            firsts[IETF.RFC.`7616`.Digest.Algorithm(hash: challenge.algorithm.hash)] = challenge
        }
        for hash in hashes {
            if let match = firsts[IETF.RFC.`7616`.Digest.Algorithm(hash: hash.name)] { return match }
        }
        return nil
    }

    public func headerValue() throws(IETF.RFC.`7616`.Digest.Error) -> String {
        guard !protections.isEmpty else { throw .missing(.qop) }
        var writer = IETF.RFC.`7616`.Digest.Writer(scheme: .digest)
        try writer.quoted(.realm, realm)
        if !protectionSpace.isEmpty { try writer.quoted(.domain, protectionSpace.joined(separator: " ")) }
        try writer.quoted(.qop, protections.map { protection in protection.rawValue }.joined(separator: ", "))
        writer.plain(.algorithm, algorithm.description)
        try writer.quoted(.nonce, nonce)
        if let opaque { try writer.quoted(.opaque, opaque) }
        if isStale { writer.plain(.stale, "true") }
        if isUTF8 { writer.plain(.charset, "UTF-8") }
        if hashesUsername { writer.plain(.userhash, "true") }
        return writer.text
    }
}
