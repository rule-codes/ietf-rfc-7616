import IETF_RFC_7616
import Testing

@Suite
struct `IETF.RFC.7616.Digest.Secret Tests` {

    @Test
    func `the MD5 example of section 3.9.1`() throws {
        let credentials = try Fixture.credentials(Fixture.challenge(.md5), hash: .md5)
        #expect(credentials.response == "8ca523f5e9506fed4657c9700eebdbec")
    }

    @Test
    func `the SHA-256 example of section 3.9.1`() throws {
        let credentials = try Fixture.credentials()
        #expect(credentials.response == "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1")
    }

    @Test
    func `the session form derives its key from both nonces`() throws {
        let credentials = try Fixture.credentials(Fixture.challenge(.sha256.session))
        #expect(credentials.response == "2fd51b3a77ad75bad6afad6003e818d767133c46d9e2749e7f5232ae1ea3efd7")
    }

    @Test(arguments: [
        (false, "c98b95dbdb463c4483e324bced57d591946a6f84098142757b1333c52c47d62e"),
        (true, "b097196f9caf274775b76c5e5ad2221bdf75111e71e6598a385b951f12032e65"),
    ])
    func `auth-int covers the body`(isSession: Bool, expected: String) throws {
        let credentials = try Fixture.credentials(
            Fixture.challenge(isSession ? .sha256.session : .sha256),
            request: Digest.Request(method: "POST", target: "/dir/index.html", body: Array("hello".utf8)),
            protection: .integrity
        )
        #expect(credentials.response == expected)
    }

    @Test
    func `auth-int without a body is refused`() {
        #expect(throws: Digest.Error.body) { try Fixture.credentials(protection: .integrity) }
    }

    @Test
    func `a hash of another name, or a protection not offered, is refused`() {
        #expect(throws: Digest.Error.mismatch(.algorithm)) { try Fixture.credentials(hash: .md5) }
        let challenge = Digest.Challenge(realm: "r", nonce: "n", protections: [.integrity], algorithm: .sha256)
        #expect(throws: Digest.Error.mismatch(.qop)) { try Fixture.credentials(challenge) }
    }

    @Test
    func `SHA-512-256 with a hashed user name outside ASCII`() throws {
        let nonce = "5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK"
        let cnonce = "NTg6RKcb9boFIAS3KrFK9BGeh+niz/sm"
        let user = "793263caabb707a56211940d90411ea4a575adeccb7e360aeb624ed06ece9b0b"
        let key = "2d3d9f12c9f3d30011259dc5fecee005ae24de40e3e1f61806d03e65f1e6024f"
        let message = "1734b070bafdeb53ae52f93659427bb4bc545e2ef4d5e74ba247dad4861b4634"
        let response = "7a4e1192babbba02e91182d2895bfdbf7adafc6e48d4e517ca301974843d840c"
        let recorded = [
            "Jäsøn Doe:api@example.org": user,
            "Jäsøn Doe:api@example.org:Secret, or not?": key,
            "GET:/doe.json": message,
            "\(key):\(nonce):00000001:\(cnonce):auth:\(message)": response,
        ]
        let hash = Digest.Hash(IETF.RFC.`9110`.Token(unchecked: "SHA-512-256")) { bytes in
            let hex = Array(recorded[String(decoding: bytes, as: UTF8.self)] ?? "")
            return stride(from: 0, to: hex.count, by: 2).compactMap { UInt8(String(hex[$0...$0 + 1]), radix: 16) }
        }
        let credentials = try Digest.Credentials(
            answering: Digest.Challenge(
                realm: "api@example.org",
                nonce: nonce,
                algorithm: .sha512256,
                hashesUsername: true
            ),
            username: "Jäsøn Doe",
            password: "Secret, or not?",
            request: Digest.Request(method: "GET", target: "/doe.json"),
            count: 1,
            cnonce: cnonce,
            hash: hash
        )
        #expect(credentials.username == .hashed(user))
        #expect(credentials.response == response)
        #expect(try Digest.Credentials(credentials.headerValue()) == credentials)
        #expect(try credentials.headerValue().contains("userhash=true"))
    }
}
