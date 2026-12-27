import IETF_RFC_7616
import Testing

@Suite
struct `IETF.RFC.7616.Digest.Challenge Tests` {

    @Test
    func `a challenge is written with the quoting of the RFC and read back`() throws {
        let challenge = Digest.Challenge(
            realm: "http-auth@example.org",
            nonce: "abc",
            protections: [.authentication, .integrity],
            algorithm: .sha256.session,
            protectionSpace: ["/a", "https://example.org/b"],
            opaque: "xyz",
            isStale: true,
            hashesUsername: true
        )
        let text = try challenge.headerValue()
        #expect(
            text == #"Digest realm="http-auth@example.org", domain="/a https://example.org/b", qop="auth, auth-int", "#
                + #"algorithm=SHA-256-sess, nonce="abc", opaque="xyz", stale=true, charset=UTF-8, userhash=true"#
        )
        #expect(try Digest.Challenge(text) == challenge)
    }

    @Test
    func `quotes and backslashes survive`() throws {
        let realm = #"the "inner\outer" realm, a=b"#
        let challenge = Digest.Challenge(realm: realm, nonce: #"\""#, algorithm: .md5)
        let text = try challenge.headerValue()
        #expect(text.contains(#"realm="the \"inner\\outer\" realm, a=b""#))
        #expect(try Digest.Challenge(text) == challenge)
    }

    @Test
    func `a line break cannot be written`() {
        let challenge = Digest.Challenge(realm: "a\r\nSet-Cookie: b", nonce: "n", algorithm: .md5)
        #expect(throws: Digest.Error.invalid(.realm)) { try challenge.headerValue() }
    }

    @Test
    func `a challenge that offers no protection cannot be written`() {
        let challenge = Digest.Challenge(realm: "r", nonce: "n", protections: [], algorithm: .md5)
        #expect(throws: Digest.Error.missing(.qop)) { try challenge.headerValue() }
    }

    @Test(arguments: [
        (#"Digest nonce="n", qop="auth""#, Digest.Parameter.realm),
        (#"Digest realm="r", qop="auth""#, .nonce),
        (#"Digest realm="r", nonce="n""#, .qop),
    ])
    func `a required parameter that is missing is named`(text: String, parameter: Digest.Parameter) {
        #expect(throws: Digest.Error.missing(parameter)) { try Digest.Challenge(text) }
    }

    @Test
    func `the optional parameters have the defaults of the RFC`() throws {
        let challenge = try Digest.Challenge(#"digest REALM="r",nonce=n , qop="auth,token,AUTH-INT", other=1"#)
        #expect(
            challenge
                == Digest.Challenge(
                    realm: "r",
                    nonce: "n",
                    protections: [.authentication, .integrity],
                    algorithm: .md5,
                    isUTF8: false
                )
        )
    }

    @Test(arguments: [
        (#"Basic realm="r""#, Digest.Error.scheme),
        ("", .scheme),
        (#"Digest realm="r", realm="s""#, .duplicate(.realm)),
        (#"Digest realm="r" nonce="n""#, .malformed),
        (#"Digest realm="r"#, .malformed),
        (#"Digest realm="r", ="s""#, .malformed),
        (#"Digest realm="r", "s""#, .malformed),
        (#"realm="r""#, .malformed),
        (#"Digest realm="r", nonce="n", qop="auth", algorithm="a b""#, .invalid(.algorithm)),
        (#"Digest realm="r", nonce="n", qop="auth", Basic realm="r""#, .malformed),
    ])
    func `a field that is no single Digest challenge is refused`(text: String, error: Digest.Error) {
        #expect(throws: error) { try Digest.Challenge(text) }
    }

    @Test
    func `several challenges in one field, among other schemes`() throws {
        let field =
            #"Negotiate YWJj/+==, Basic realm="a, Digest b", Digest realm="r", nonce="1", qop="auth", algorithm=MD5, "#
            + #"NTLM, DIGEST realm="r", nonce="2", qop="auth", algorithm=SHA-256"#
        let challenges = try Digest.Challenge.all(in: field)
        #expect(challenges.map(\.nonce) == ["1", "2"])
        #expect(challenges.map(\.algorithm) == [.md5, .sha256])
    }

    @Test(arguments: [
        "Digest realm = \"r\", nonce\t=\t1, qop=auth",
        " ,, Digest realm=r,nonce=1 ,\t, qop=auth , ",
        "Negotiate YWJj== , Digest realm=r, nonce=1, qop=auth",
        "Digest realm=r, nonce=1, qop=auth, Negotiate YWJj==",
        "Digest realm=r, nonce=1, qop=auth, Negotiate",
    ])
    func `optional white space and empty elements change nothing`(field: String) throws {
        let challenge = Digest.Challenge(realm: "r", nonce: "1", algorithm: .md5, isUTF8: false)
        #expect(try Digest.Challenge.all(in: field) == [challenge])
    }

    @Test
    func `the strongest is the first hash the caller names that a challenge asks for`() {
        let weak = Digest.Challenge(realm: "r", nonce: "1", algorithm: .md5)
        let strong = Digest.Challenge(realm: "r", nonce: "2", algorithm: .sha256.session)
        let unusable = Digest.Challenge(realm: "r", nonce: "3", protections: [], algorithm: .sha256)
        let all = [unusable, weak, strong]
        #expect(Digest.Challenge.strongest(among: all, hashes: [.sha256, .md5]) == strong)
        #expect(Digest.Challenge.strongest(among: all, hashes: [.md5]) == weak)
        #expect(Digest.Challenge.strongest(among: [unusable], hashes: [.sha256]) == nil)
    }
}
