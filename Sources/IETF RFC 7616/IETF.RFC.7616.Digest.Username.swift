internal import IETF_RFC_3986

extension IETF.RFC.`7616`.Digest {

    @frozen public enum Username: Hashable {
        case plain(String)
        case hashed(String)
    }
}

extension IETF.RFC.`7616`.Digest.Username {

    init(_ parameters: IETF.RFC.`7616`.Digest.Parameters) throws(IETF.RFC.`7616`.Digest.Error) {
        let isHashed = parameters.flag(.userhash)
        guard let extended = parameters[.extendedUsername] else {
            let name = try parameters.required(.username)
            self = isHashed ? .hashed(name) : .plain(name)
            return
        }
        guard !isHashed, parameters[.username] == nil else { throw .invalid(.extendedUsername) }
        self = .plain(try Self.decoded(extended))
    }

    func write(to writer: inout IETF.RFC.`7616`.Digest.Writer) throws(IETF.RFC.`7616`.Digest.Error) {
        switch self {
        case .hashed(let name):
            try writer.quoted(.username, name)
            writer.plain(.userhash, "true")

        case .plain(let name) where name.utf8.allSatisfy { (0x20...0x7E).contains($0) }:
            try writer.quoted(.username, name)

        case .plain(let name):
            writer.plain(.extendedUsername, Self.encoded(name))
        }
    }

    private static let literals = IETF.RFC.`3986`.ByteSet(
        ascii: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$&+-.^_`|~"
    )

    private static func encoded(_ name: String) -> String {
        let bytes = IETF.RFC.`3986`.percentEncode(name.utf8, allowing: literals)
        return "UTF-8''" + String(decoding: bytes, as: UTF8.self)
    }

    private static func decoded(_ value: String) throws(IETF.RFC.`7616`.Digest.Error) -> String {
        let parts = value.split(separator: "'", maxSplits: 2, omittingEmptySubsequences: false)
        guard let charset = parts.first, let text = parts.dropFirst(2).first, charset.lowercased() == "utf-8",
            IETF.RFC.`3986`.Grammar.isGrammarValid(text.utf8, allowedRawByte: { literals.contains($0) }),
            let name = String(validating: IETF.RFC.`3986`.percentDecode(text.utf8), as: UTF8.self)
        else { throw .invalid(.extendedUsername) }
        return name
    }
}
