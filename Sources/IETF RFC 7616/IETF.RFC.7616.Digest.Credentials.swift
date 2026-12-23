extension IETF.RFC.`7616`.Digest {

    @frozen public struct Credentials: Hashable {

        public let username: Username

        public let realm: String

        public let target: String

        public let algorithm: Algorithm

        public let use: Use

        public let opaque: String?

        public let response: String

        public init(
            username: Username,
            realm: String,
            target: String,
            algorithm: Algorithm,
            use: Use,
            opaque: String? = nil,
            response: String
        ) {
            self.username = username
            self.realm = realm
            self.target = target
            self.algorithm = algorithm
            self.use = use
            self.opaque = opaque
            self.response = response
        }
    }
}

extension IETF.RFC.`7616`.Digest.Credentials {

    public init(
        answering challenge: IETF.RFC.`7616`.Digest.Challenge,
        username: String,
        password: String,
        request: IETF.RFC.`7616`.Digest.Request,
        protection: IETF.RFC.`7616`.Digest.Protection = .authentication,
        count: UInt32,
        cnonce: String,
        hash: IETF.RFC.`7616`.Digest.Hash
    ) throws(IETF.RFC.`7616`.Digest.Error) {
        guard challenge.protections.contains(protection) else { throw .mismatch(.qop) }
        let use = IETF.RFC.`7616`.Digest.Use(
            nonce: challenge.nonce,
            count: count,
            cnonce: cnonce,
            protection: protection
        )
        let secret = IETF.RFC.`7616`.Digest.Secret(
            username: username,
            realm: challenge.realm,
            password: password,
            hash: hash
        )
        self.init(
            username: challenge.hashesUsername
                ? .hashed(hash.username(username, realm: challenge.realm)) : .plain(username),
            realm: challenge.realm,
            target: request.target,
            algorithm: challenge.algorithm,
            use: use,
            opaque: challenge.opaque,
            response: try secret.response(to: request, use: use, algorithm: challenge.algorithm)
        )
    }

    public init(_ headerValue: String) throws(IETF.RFC.`7616`.Digest.Error) {
        let parameters = try IETF.RFC.`7616`.Digest.Field.single(headerValue)
        guard let protection = try parameters.protection() else { throw .missing(.qop) }
        guard let count = try parameters.count() else { throw .missing(.nc) }
        self.init(
            username: try IETF.RFC.`7616`.Digest.Username(parameters),
            realm: try parameters.required(.realm),
            target: try parameters.required(.uri),
            algorithm: try parameters.algorithm(),
            use: IETF.RFC.`7616`.Digest.Use(
                nonce: try parameters.required(.nonce),
                count: count,
                cnonce: try parameters.required(.cnonce),
                protection: protection
            ),
            opaque: parameters[.opaque],
            response: try parameters.required(.response)
        )
    }

    public func headerValue() throws(IETF.RFC.`7616`.Digest.Error) -> String {
        var writer = IETF.RFC.`7616`.Digest.Writer(scheme: .digest)
        try username.write(to: &writer)
        try writer.quoted(.realm, realm)
        try writer.quoted(.uri, target)
        writer.plain(.algorithm, algorithm.description)
        try writer.quoted(.nonce, use.nonce)
        writer.plain(.nc, IETF.RFC.`7616`.Digest.Use.text(use.count))
        try writer.quoted(.cnonce, use.cnonce)
        writer.plain(.qop, use.protection.rawValue)
        try writer.quoted(.response, response)
        if let opaque { try writer.quoted(.opaque, opaque) }
        return writer.text
    }

    public func check(
        against challenge: IETF.RFC.`7616`.Digest.Challenge,
        secret: IETF.RFC.`7616`.Digest.Secret,
        request: IETF.RFC.`7616`.Digest.Request
    ) throws(IETF.RFC.`7616`.Digest.Error) {
        guard realm == challenge.realm else { throw .mismatch(.realm) }
        guard use.nonce == challenge.nonce else { throw .mismatch(.nonce) }
        guard opaque == challenge.opaque else { throw .mismatch(.opaque) }
        guard algorithm == challenge.algorithm else { throw .mismatch(.algorithm) }
        guard challenge.protections.contains(use.protection) else { throw .mismatch(.qop) }
        guard target == request.target else { throw .mismatch(.uri) }
        try secret.check(response, to: request, use: use, algorithm: algorithm, as: .response)
    }
}
