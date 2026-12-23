extension IETF.RFC.`7616`.Digest {

    @frozen public struct Secret: Sendable {

        public let hash: Hash

        public let value: String

        public init(hash: Hash, value: String) {
            self.hash = hash
            self.value = value
        }

        public init(username: String, realm: String, password: String, hash: Hash) {
            self.init(hash: hash, value: hash.hex("\(username):\(realm):\(password)"))
        }
    }
}

extension IETF.RFC.`7616`.Digest.Secret {

    public func response(
        to request: IETF.RFC.`7616`.Digest.Request,
        use: IETF.RFC.`7616`.Digest.Use,
        algorithm: IETF.RFC.`7616`.Digest.Algorithm
    ) throws(IETF.RFC.`7616`.Digest.Error) -> String {
        guard hash.computes(algorithm) else { throw .mismatch(.algorithm) }
        let key = algorithm.isSession ? hash.hex("\(value):\(use.nonce):\(use.cnonce)") : value
        var message = "\(request.method):\(request.target)"
        if use.protection == .integrity {
            guard let body = request.body else { throw .body }
            message += ":" + hash.hex(body)
        }
        let count = IETF.RFC.`7616`.Digest.Use.text(use.count)
        return hash.hex(
            "\(key):\(use.nonce):\(count):\(use.cnonce):\(use.protection.rawValue):\(hash.hex(message))"
        )
    }

    func check(
        _ response: String,
        to request: IETF.RFC.`7616`.Digest.Request,
        use: IETF.RFC.`7616`.Digest.Use,
        algorithm: IETF.RFC.`7616`.Digest.Algorithm,
        as parameter: IETF.RFC.`7616`.Digest.Parameter
    ) throws(IETF.RFC.`7616`.Digest.Error) {
        let expected = try self.response(to: request, use: use, algorithm: algorithm)
        guard Self.isEqual(expected, response) else { throw .mismatch(parameter) }
    }

    static func isEqual(_ expected: String, _ received: String) -> Bool {
        guard expected.utf8.count == received.utf8.count else { return false }
        var difference: UInt8 = 0
        for (left, right) in zip(expected.utf8, received.utf8) {
            difference |= left ^ right
        }
        return difference == 0
    }
}
