import Byte
import IETF_RFC_7616
import NIST_FIPS_180_4

typealias Digest = IETF.RFC.`7616`.Digest

extension Digest.Hash {

    static let md5 = Self(IETF.RFC.`9110`.Token(unchecked: "MD5")) { MD5.digest($0) }

    static let sha256 = Self(IETF.RFC.`9110`.Token(unchecked: "SHA-256")) { bytes in
        NIST.FIPS.`180-4`.SHA256.digest(bytes.span.bytes).bytes.map(\.bitPattern)
    }
}

enum Fixture {

    static let nonce = "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v"

    static let cnonce = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ"

    static let opaque = "FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"

    static let request = Digest.Request(method: "GET", target: "/dir/index.html")

    static func challenge(
        _ algorithm: Digest.Algorithm = .sha256,
        hashesUsername: Bool = false
    ) -> Digest.Challenge {
        Digest.Challenge(
            realm: "http-auth@example.org",
            nonce: nonce,
            protections: [.authentication, .integrity],
            algorithm: algorithm,
            opaque: opaque,
            isUTF8: false,
            hashesUsername: hashesUsername
        )
    }

    static func secret(_ hash: Digest.Hash = .sha256) -> Digest.Secret {
        Digest.Secret(username: "Mufasa", realm: "http-auth@example.org", password: "Circle of Life", hash: hash)
    }

    static func credentials(
        _ challenge: Digest.Challenge = challenge(),
        request: Digest.Request = request,
        protection: Digest.Protection = .authentication,
        hash: Digest.Hash = .sha256
    ) throws(Digest.Error) -> Digest.Credentials {
        try Digest.Credentials(
            answering: challenge,
            username: "Mufasa",
            password: "Circle of Life",
            request: request,
            protection: protection,
            count: 1,
            cnonce: cnonce,
            hash: hash
        )
    }
}
