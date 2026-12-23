extension IETF.RFC.`7616`.Digest {

    @frozen public enum Error: Swift::Error, Hashable {
        case malformed
        case scheme
        case missing(Parameter)
        case duplicate(Parameter)
        case invalid(Parameter)
        case mismatch(Parameter)
        case body
    }
}
