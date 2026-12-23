internal import Byte

extension IETF.RFC.`7616`.Digest {

    struct Field {

        private(set) var entries: [Entry]

        private var input: ArraySlice<Byte>

        init(_ text: String, entries: [Entry] = []) throws(Error) {
            self.entries = entries
            self.input = ArraySlice([Byte](utf8: text))
            var isSeparated = true
            while true {
                if skip(isSeparator: true) { isSeparated = true }
                guard !input.isEmpty else { return }
                isSeparated = try element(isSeparated: isSeparated)
            }
        }
    }
}

extension IETF.RFC.`7616`.Digest.Field {

    static func challenges(in text: String) throws(IETF.RFC.`7616`.Digest.Error) -> [IETF.RFC.`7616`.Digest.Parameters] {
        var result: [IETF.RFC.`7616`.Digest.Parameters] = []
        for entry in try Self(text).entries where entry.scheme == .digest {
            result.append(try IETF.RFC.`7616`.Digest.Parameters(entry.parameters))
        }
        return result
    }

    static func single(
        _ text: String,
        entries: [Entry] = []
    ) throws(IETF.RFC.`7616`.Digest.Error) -> IETF.RFC.`7616`.Digest.Parameters {
        let entries = try Self(text, entries: entries).entries
        guard let entry = entries.first, entry.scheme == .digest else { throw .scheme }
        guard entries.count == 1 else { throw .malformed }
        return try IETF.RFC.`7616`.Digest.Parameters(entry.parameters)
    }

    private mutating func element(isSeparated: Bool) throws(IETF.RFC.`7616`.Digest.Error) -> Bool {
        guard isSeparated else { throw .malformed }
        let name: IETF.RFC.`9110`.Token
        do throws(IETF.RFC.`9110`.Token.Error) {
            name = try IETF.RFC.`9110`.Token.coder.parse(&input)
        } catch {
            throw .malformed
        }
        skip()
        guard input.first?.bitPattern == 0x3D else {
            entries.append(Entry(scheme: IETF.RFC.`9110`.Authentication.Scheme(name.description)))
            skipToken68()
            return true
        }
        guard let last = entries.indices.last else { throw .malformed }
        input.removeFirst()
        skip()
        do throws(IETF.RFC.`9110`.Parameter.Error) {
            let value = try IETF.RFC.`9110`.Parameter.Value<ArraySlice<Byte>, [Byte]>().parse(&input)
            entries[last].parameters.append(IETF.RFC.`9110`.Parameter(name: name, value: value))
        } catch {
            throw .malformed
        }
        return false
    }

    private mutating func skipToken68() {
        let start = input
        while let byte = input.first?.bitPattern, byte == 0x2F || IETF.RFC.`9110`.Token.isTchar(byte) {
            input.removeFirst()
        }
        while input.first?.bitPattern == 0x3D {
            input.removeFirst()
        }
        skip()
        guard let next = input.first else { return }
        if next.bitPattern != 0x2C { input = start }
    }

    @discardableResult
    private mutating func skip(isSeparator: Bool = false) -> Bool {
        var hasComma = false
        while let byte = input.first?.bitPattern {
            switch byte {
            case 0x20, 0x09: break
            case 0x2C where isSeparator: hasComma = true
            default: return hasComma
            }
            input.removeFirst()
        }
        return hasComma
    }
}
