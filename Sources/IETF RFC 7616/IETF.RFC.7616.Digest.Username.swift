internal import Byte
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
            writer.plain(.extendedUsername, try Self.encoded(name))
        }
    }

    private static func isLiteral(_ byte: UInt8) -> Bool {
        IETF.RFC.`9110`.Token.isTchar(byte) && byte != 0x2A && byte != 0x27 && byte != 0x25
    }

    private static func encoded(_ name: String) throws(IETF.RFC.`7616`.Digest.Error) -> String {
        var buffer = [Byte](utf8: "UTF-8''")
        for byte in name.utf8 {
            guard !isLiteral(byte) else {
                buffer.append(Byte(bitPattern: byte))
                continue
            }
            do throws(IETF.RFC.`3986`.PercentEncoded.Error) {
                try IETF.RFC.`3986`.PercentEncoded.coder.serialize(Byte(bitPattern: byte), into: &buffer)
            } catch {
                throw .invalid(.extendedUsername)
            }
        }
        return String(decoding: buffer.map(\.bitPattern), as: UTF8.self)
    }

    private static func decoded(_ value: String) throws(IETF.RFC.`7616`.Digest.Error) -> String {
        let parts = value.split(separator: "'", maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count == 3, parts[0].lowercased() == "utf-8" else { throw .invalid(.extendedUsername) }
        var input = ArraySlice([Byte](utf8: String(parts[2])))
        var bytes: [UInt8] = []
        while let byte = input.first?.bitPattern {
            if isLiteral(byte) {
                input.removeFirst()
                bytes.append(byte)
                continue
            }
            do throws(IETF.RFC.`3986`.PercentEncoded.Error) {
                bytes.append(try IETF.RFC.`3986`.PercentEncoded.coder.parse(&input).bitPattern)
            } catch {
                throw .invalid(.extendedUsername)
            }
        }
        guard let name = String(validating: bytes, as: UTF8.self) else { throw .invalid(.extendedUsername) }
        return name
    }
}
