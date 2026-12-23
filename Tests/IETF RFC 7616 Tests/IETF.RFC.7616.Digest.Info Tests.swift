import IETF_RFC_7616
import Testing

@Suite
struct `IETF.RFC.7616.Digest.Info Tests` {

    @Test
    func `the server proves the secret and names the next nonce`() throws {
        let credentials = try Fixture.credentials()
        let info = try Digest.Info(answering: credentials, secret: Fixture.secret(), nextnonce: "next")
        let text = try info.headerValue()
        #expect(
            text == #"nextnonce="next", qop=auth, "#
                + #"rspauth="86d3b25618d41854ca5039a5d7e53ff6355d5134a9b1fb088a78ac3c462195a0", "#
                + #"cnonce="f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ", nc=00000001"#
        )
        #expect(try Digest.Info(text) == info)
        try info.check(against: credentials, secret: Fixture.secret())
    }

    @Test
    func `the proof covers the body of the answer`() throws {
        let body = Array("hello".utf8)
        let credentials = try Fixture.credentials(
            request: Digest.Request(method: "POST", target: "/dir/index.html", body: []),
            protection: .integrity
        )
        let info = try Digest.Info(answering: credentials, secret: Fixture.secret(), body: body)
        #expect(info.rspauth == "321792e3b6d15d49cb353cdc72f9cb50758a6673121eaeac0d7c912dae40bc19")
        try info.check(against: credentials, secret: Fixture.secret(), body: body)
        #expect(throws: Digest.Error.mismatch(.rspauth)) {
            try info.check(against: credentials, secret: Fixture.secret(), body: [])
        }
        #expect(throws: Digest.Error.body) { try info.check(against: credentials, secret: Fixture.secret()) }
    }

    @Test(arguments: [
        ("", Digest.Error.missing(.rspauth)),
        ("rspauth=\"00\"", .missing(.qop)),
        ("rspauth=\"00\", qop=auth, nc=00000001", .mismatch(.cnonce)),
        ("rspauth=\"00\", qop=auth, cnonce=\"\(Fixture.cnonce)\"", .mismatch(.nc)),
        ("rspauth=\"00\", qop=auth, cnonce=\"\(Fixture.cnonce)\", nc=00000001", .mismatch(.rspauth)),
    ])
    func `a proof that is missing or wrong is named`(text: String, error: Digest.Error) throws {
        let credentials = try Fixture.credentials()
        let info = try Digest.Info(text)
        #expect(throws: error) { try info.check(against: credentials, secret: Fixture.secret()) }
    }

    @Test
    func `the next nonce may stand alone`() throws {
        #expect(try Digest.Info(#"nextnonce="n""#) == Digest.Info(nextnonce: "n"))
        #expect(throws: Digest.Error.malformed) { try Digest.Info(#"nextnonce="n", Digest qop=auth"#) }
    }
}
