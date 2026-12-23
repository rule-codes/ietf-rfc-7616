extension IETF.RFC.`7616`.Digest {

    struct Parameters {

        private var values: [Parameter: String] = [:]

        init(_ parameters: [IETF.RFC.`9110`.Parameter]) throws(Error) {
            for parameter in parameters {
                guard let name = Parameter(rawValue: parameter.name.description.lowercased()) else { continue }
                guard values.updateValue(parameter.value, forKey: name) == nil else { throw .duplicate(name) }
            }
        }
    }
}

extension IETF.RFC.`7616`.Digest.Parameters {

    subscript(_ parameter: IETF.RFC.`7616`.Digest.Parameter) -> String? {
        values[parameter]
    }

    func required(_ parameter: IETF.RFC.`7616`.Digest.Parameter) throws(IETF.RFC.`7616`.Digest.Error) -> String {
        guard let value = values[parameter] else { throw .missing(parameter) }
        return value
    }

    func flag(_ parameter: IETF.RFC.`7616`.Digest.Parameter) -> Bool {
        values[parameter]?.lowercased() == "true"
    }

    func algorithm() throws(IETF.RFC.`7616`.Digest.Error) -> IETF.RFC.`7616`.Digest.Algorithm {
        guard let name = values[.algorithm] else { return .md5 }
        do throws(IETF.RFC.`9110`.Token.Error) {
            return try IETF.RFC.`7616`.Digest.Algorithm(name)
        } catch {
            throw .invalid(.algorithm)
        }
    }

    func protection() throws(IETF.RFC.`7616`.Digest.Error) -> IETF.RFC.`7616`.Digest.Protection? {
        guard let name = values[.qop] else { return nil }
        guard let protection = IETF.RFC.`7616`.Digest.Protection(name: name) else { throw .invalid(.qop) }
        return protection
    }

    func count() throws(IETF.RFC.`7616`.Digest.Error) -> UInt32? {
        guard let text = values[.nc] else { return nil }
        guard let count = IETF.RFC.`7616`.Digest.Use.count(text) else { throw .invalid(.nc) }
        return count
    }
}
