import Product_Macro

extension IETF.RFC.`7616`.Digest {

    @Memberwise
    @frozen public struct Info: Hashable {

        @Default(nil)
        public let nextnonce: String?

        @Default(nil)
        public let protection: Protection?

        @Default(nil)
        public let rspauth: String?

        @Default(nil)
        public let cnonce: String?

        @Default(nil)
        public let count: UInt32?
    }
}

extension IETF.RFC.`7616`.Digest.Info {

    public init(
        answering credentials: IETF.RFC.`7616`.Digest.Credentials,
        secret: IETF.RFC.`7616`.Digest.Secret,
        body: [UInt8]? = nil,
        nextnonce: String? = nil
    ) throws(IETF.RFC.`7616`.Digest.Error) {
        self.init(
            nextnonce: nextnonce,
            protection: credentials.use.protection,
            rspauth: try secret.response(
                to: IETF.RFC.`7616`.Digest.Request(method: "", target: credentials.target, body: body),
                use: credentials.use,
                algorithm: credentials.algorithm
            ),
            cnonce: credentials.use.cnonce,
            count: credentials.use.count
        )
    }

    public init(_ headerValue: String) throws(IETF.RFC.`7616`.Digest.Error) {
        let parameters = try IETF.RFC.`7616`.Digest.Field.single(
            headerValue,
            entries: [IETF.RFC.`7616`.Digest.Field.Entry(scheme: .digest)]
        )
        self.init(
            nextnonce: parameters[.nextnonce],
            protection: try parameters.protection(),
            rspauth: parameters[.rspauth],
            cnonce: parameters[.cnonce],
            count: try parameters.count()
        )
    }

    public func headerValue() throws(IETF.RFC.`7616`.Digest.Error) -> String {
        var writer = IETF.RFC.`7616`.Digest.Writer()
        if let nextnonce { try writer.quoted(.nextnonce, nextnonce) }
        if let protection { writer.plain(.qop, protection.rawValue) }
        if let rspauth { try writer.quoted(.rspauth, rspauth) }
        if let cnonce { try writer.quoted(.cnonce, cnonce) }
        if let count { writer.plain(.nc, IETF.RFC.`7616`.Digest.Use.text(count)) }
        return writer.text
    }

    public func check(
        against credentials: IETF.RFC.`7616`.Digest.Credentials,
        secret: IETF.RFC.`7616`.Digest.Secret,
        body: [UInt8]? = nil
    ) throws(IETF.RFC.`7616`.Digest.Error) {
        guard let rspauth else { throw .missing(.rspauth) }
        guard let protection else { throw .missing(.qop) }
        guard cnonce == credentials.use.cnonce else { throw .mismatch(.cnonce) }
        guard count == credentials.use.count else { throw .mismatch(.nc) }
        try secret.check(
            rspauth,
            to: IETF.RFC.`7616`.Digest.Request(method: "", target: credentials.target, body: body),
            use: IETF.RFC.`7616`.Digest.Use(
                nonce: credentials.use.nonce,
                count: credentials.use.count,
                cnonce: credentials.use.cnonce,
                protection: protection
            ),
            algorithm: credentials.algorithm,
            as: .rspauth
        )
    }
}
