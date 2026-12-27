import IETF_RFC_7616
import Testing

@Suite
struct `IETF.RFC.7616.Digest.Credentials Tests` {

    static let parameters: [(Digest.Parameter, String)] = [
        (.username, #""Mufasa""#), (.realm, #""r""#), (.uri, #""/""#), (.nonce, #""n""#),
        (.nc, "0000000a"), (.cnonce, #""c""#), (.qop, "auth"), (.response, #""00""#),
    ]

    static func field(without missing: Digest.Parameter? = nil, replacing: [Digest.Parameter: String] = [:]) -> String {
        "Digest "
            + parameters.filter { $0.0 != missing }
            .map { "\($0.0.rawValue)=\(replacing[$0.0] ?? $0.1)" }
            .joined(separator: ", ")
    }

    @Test
    func `credentials are written with the quoting of the RFC and read back`() throws {
        let credentials = try Fixture.credentials()
        let text = try credentials.headerValue()
        #expect(
            text == #"Digest username="Mufasa", realm="http-auth@example.org", uri="/dir/index.html", "#
                + #"algorithm=SHA-256, nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", nc=00000001, "#
                + #"cnonce="f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ", qop=auth, "#
                + #"response="753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1", "#
                + #"opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS""#
        )
        #expect(try Digest.Credentials(text) == credentials)
    }

    @Test(arguments: parameters.map(\.0))
    func `a required parameter that is missing is named`(parameter: Digest.Parameter) throws {
        #expect(try Digest.Credentials(Self.field()).use.count == 10)
        #expect(throws: Digest.Error.missing(parameter)) { try Digest.Credentials(Self.field(without: parameter)) }
    }

    @Test(arguments: ["1", "+0000001", "-0000000", "0000000g", "000000001", " 0000001", "0x000001"])
    func `a count that is not eight hexadecimal digits is refused`(count: String) {
        #expect(throws: Digest.Error.invalid(.nc)) { try Digest.Credentials(Self.field(replacing: [.nc: count])) }
    }

    @Test(arguments: [
        (UInt32.min, "00000000"), (1, "00000001"), (0x0123_ABCD, "0123abcd"), (.max, "ffffffff"),
    ])
    func `a count is eight lowercase digits, read in either case`(count: UInt32, text: String) throws {
        let use = Digest.Use(nonce: "n", count: count, cnonce: "c", protection: .authentication)
        let credentials = Digest.Credentials(
            username: .plain("Mufasa"),
            realm: "r",
            target: "/",
            algorithm: .md5,
            use: use,
            response: "00"
        )
        #expect(
            try credentials.headerValue() == #"Digest username="Mufasa", realm="r", uri="/", algorithm=MD5, nonce="n", "#
                + #"nc=\#(text), cnonce="c", qop=auth, response="00""#
        )
        #expect(try Digest.Credentials(Self.field(replacing: [.nc: text])).use == use)
        #expect(try Digest.Credentials(Self.field(replacing: [.nc: text.uppercased()])).use == use)
    }

    @Test
    func `an unknown protection is refused`() {
        #expect(throws: Digest.Error.invalid(.qop)) {
            try Digest.Credentials(Self.field(replacing: [.qop: "auth-conf"]))
        }
    }

    @Test
    func `a user name outside ASCII travels in the extended parameter`() throws {
        let credentials = Digest.Credentials(
            username: .plain("Jäsøn Doe"),
            realm: "r",
            target: "/",
            algorithm: .sha256,
            use: Digest.Use(nonce: "n", count: 1, cnonce: "c", protection: .authentication),
            response: "00"
        )
        let text = try credentials.headerValue()
        #expect(text.hasPrefix("Digest username*=UTF-8''J%C3%A4s%C3%B8n%20Doe, "))
        #expect(try Digest.Credentials(text) == credentials)
    }

    @Test(arguments: [
        "username*=UTF-8''a, username=\"a\"", "username*=UTF-8''a, userhash=true", "username*=latin1''a",
        "username*=UTF-8''%C3", "username*=UTF-8''%4", "username*=UTF-8''%4g", "username*=a", "username*=UTF-8'a",
        "username*=\"UTF-8''a b\"", "username*=UTF-8''a'b", "username*=UTF-8''a*b", "username*=\"UTF-8''ä\"",
    ])
    func `a wrong extended user name is refused`(username: String) {
        let text = Self.field(without: .username) + ", " + username
        #expect(throws: Digest.Error.invalid(.extendedUsername)) { try Digest.Credentials(text) }
    }

    @Test
    func `the extended parameter writes only the characters of RFC 8187 as they are`() throws {
        let literals = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$&+-.^_`|~"
        let escaped = "\u{0} \"%'()*,/:;<=>?@[\\]{}\u{7F}é"
        let credentials = Digest.Credentials(
            username: .plain(literals + escaped),
            realm: "r",
            target: "/",
            algorithm: .md5,
            use: Digest.Use(nonce: "n", count: 1, cnonce: "c", protection: .authentication),
            response: "00"
        )
        let text = try credentials.headerValue()
        #expect(
            text == "Digest username*=UTF-8''" + literals
                + "%00%20%22%25%27%28%29%2A%2C%2F%3A%3B%3C%3D%3E%3F%40%5B%5C%5D%7B%7D%7F%C3%A9, "
                + #"realm="r", uri="/", algorithm=MD5, nonce="n", nc=00000001, cnonce="c", qop=auth, response="00""#
        )
        #expect(try Digest.Credentials(text) == credentials)
    }

    static func credentials(
        realm: String = "http-auth@example.org",
        target: String = "/dir/index.html",
        algorithm: Digest.Algorithm = .sha256,
        nonce: String = Fixture.nonce,
        protection: Digest.Protection = .authentication,
        opaque: String? = Fixture.opaque,
        response: String
    ) -> Digest.Credentials {
        Digest.Credentials(
            username: .plain("Mufasa"),
            realm: realm,
            target: target,
            algorithm: algorithm,
            use: Digest.Use(nonce: nonce, count: 1, cnonce: Fixture.cnonce, protection: protection),
            opaque: opaque,
            response: response
        )
    }

    static func check(_ credentials: Digest.Credentials) throws(Digest.Error) {
        try credentials.check(against: Fixture.challenge(), secret: Fixture.secret(), request: Fixture.request)
    }

    @Test
    func `right credentials pass`() throws {
        try Self.check(Fixture.credentials())
    }

    @Test(arguments: [0, 31, 63])
    func `one different digit fails, wherever it stands`(position: Int) throws {
        var digits = Array(try Fixture.credentials().response)
        digits[position] = digits[position] == "0" ? "1" : "0"
        #expect(throws: Digest.Error.mismatch(.response)) { try Self.check(Self.credentials(response: String(digits))) }
    }

    @Test
    func `a response that is empty, cut or longer fails`() throws {
        let right = try Fixture.credentials().response
        for response in ["", String(right.dropLast()), right + "0"] {
            #expect(throws: Digest.Error.mismatch(.response)) { try Self.check(Self.credentials(response: response)) }
        }
    }

    @Test
    func `another password fails`() throws {
        let secret = Digest.Secret(
            username: "Mufasa",
            realm: "http-auth@example.org",
            password: "circle of life",
            hash: .sha256
        )
        let credentials = try Fixture.credentials()
        #expect(throws: Digest.Error.mismatch(.response)) {
            try credentials.check(against: Fixture.challenge(), secret: secret, request: Fixture.request)
        }
    }

    @Test
    func `what the server did not send or receive is named`() throws {
        let right = try Fixture.credentials().response
        let cases: [(Digest.Credentials, Digest.Parameter)] = [
            (Self.credentials(realm: "other", response: right), .realm),
            (Self.credentials(target: "/other", response: right), .uri),
            (Self.credentials(algorithm: .md5, response: right), .algorithm),
            (Self.credentials(algorithm: .sha256.session, response: right), .algorithm),
            (Self.credentials(nonce: "other", response: right), .nonce),
            (Self.credentials(opaque: nil, response: right), .opaque),
        ]
        for (credentials, parameter) in cases {
            #expect(throws: Digest.Error.mismatch(parameter)) { try Self.check(credentials) }
        }
        #expect(throws: Digest.Error.mismatch(.qop)) {
            try Self.credentials(protection: .integrity, response: right).check(
                against: Digest.Challenge(
                    realm: "http-auth@example.org",
                    nonce: Fixture.nonce,
                    algorithm: .sha256,
                    opaque: Fixture.opaque
                ),
                secret: Fixture.secret(),
                request: Fixture.request
            )
        }
    }
}
