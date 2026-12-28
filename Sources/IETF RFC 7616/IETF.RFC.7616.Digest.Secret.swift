internal import CPU

extension IETF.RFC.`7616`.Digest {

    @frozen public struct Secret {

        public let hash: Hash

        public let value: String

        public init(hash: Hash, value: String) {
            self.hash = hash
            self.value = value
        }

        public init(username: String, realm: String, password: String, hash: Hash) {
            var input = Array("\(username):\(realm):".utf8)
            input.append(contentsOf: password.utf8)
            CPU.Secret.mark(input.span.bytes)
            self.init(hash: hash, value: hash.hex(input))
        }
    }
}

extension IETF.RFC.`7616`.Digest.Secret {

    public func response(
        to request: IETF.RFC.`7616`.Digest.Request,
        use: IETF.RFC.`7616`.Digest.Use,
        algorithm: IETF.RFC.`7616`.Digest.Algorithm
    ) throws(IETF.RFC.`7616`.Digest.Error) -> String {
        let response = try digest(of: request, use: use, algorithm: algorithm)
        CPU.Secret.release(response.utf8Span.span.bytes)
        return response
    }

    private func digest(
        of request: IETF.RFC.`7616`.Digest.Request,
        use: IETF.RFC.`7616`.Digest.Use,
        algorithm: IETF.RFC.`7616`.Digest.Algorithm
    ) throws(IETF.RFC.`7616`.Digest.Error) -> String {
        var key = Array(value.utf8)
        CPU.Secret.mark(key.span.bytes)
        guard hash.computes(algorithm) else { throw .mismatch(.algorithm) }
        if algorithm.isSession {
            key.append(contentsOf: ":\(use.nonce):\(use.cnonce)".utf8)
            CPU.Secret.mark(key.span.bytes)
            key = Array(hash.hex(key).utf8)
            CPU.Secret.mark(key.span.bytes)
        }
        var message = "\(request.method):\(request.target)"
        if use.protection == .integrity {
            guard let body = request.body else { throw .body }
            message += ":" + hash.hex(body)
        }
        let count = IETF.RFC.`7616`.Digest.Use.text(use.count)
        key.append(contentsOf: ":\(use.nonce):\(count):\(use.cnonce):\(use.protection.rawValue):\(hash.hex(message))".utf8)
        CPU.Secret.mark(key.span.bytes)
        return hash.hex(key)
    }

    func check(
        _ response: String,
        to request: IETF.RFC.`7616`.Digest.Request,
        use: IETF.RFC.`7616`.Digest.Use,
        algorithm: IETF.RFC.`7616`.Digest.Algorithm,
        as parameter: IETF.RFC.`7616`.Digest.Parameter
    ) throws(IETF.RFC.`7616`.Digest.Error) {
        let expected = try digest(of: request, use: use, algorithm: algorithm)
        CPU.Secret.mark(expected.utf8Span.span.bytes)
        guard Self.isEqual(expected, response) else { throw .mismatch(parameter) }
    }

    static func isEqual(_ expected: String, _ received: String) -> Bool {
        guard expected.utf8.count == received.utf8.count else { return false }
        var difference: UInt8 = 0
        for (left, right) in zip(expected.utf8, received.utf8) {
            difference |= left ^ right
        }
        return CPU.Secret.release(difference) == 0
    }
}
