internal import Byte

extension IETF.RFC.`7616`.Digest {

    struct Writer {

        private(set) var text: String

        private var separator: String

        init(scheme: IETF.RFC.`9110`.Authentication.Scheme? = nil) {
            self.text = scheme?.name ?? ""
            self.separator = scheme == nil ? "" : " "
        }
    }
}

extension IETF.RFC.`7616`.Digest.Writer {

    mutating func plain(_ parameter: IETF.RFC.`7616`.Digest.Parameter, _ value: String) {
        text += "\(separator)\(parameter.rawValue)=\(value)"
        separator = ", "
    }

    mutating func quoted(
        _ parameter: IETF.RFC.`7616`.Digest.Parameter,
        _ value: String
    ) throws(IETF.RFC.`7616`.Digest.Error) {
        var buffer: [Byte] = []
        do throws(IETF.RFC.`9110`.QuotedString.Error) {
            try IETF.RFC.`9110`.QuotedString.coder.serialize(value, into: &buffer)
        } catch {
            throw .invalid(parameter)
        }
        plain(parameter, String(decoding: buffer.map(\.bitPattern), as: UTF8.self))
    }
}
