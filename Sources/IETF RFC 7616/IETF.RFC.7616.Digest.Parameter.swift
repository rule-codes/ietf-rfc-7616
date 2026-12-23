extension IETF.RFC.`7616`.Digest {

    @frozen public enum Parameter: String, Hashable, CaseIterable {
        case realm
        case domain
        case nonce
        case opaque
        case stale
        case algorithm
        case qop
        case charset
        case userhash
        case username
        case extendedUsername = "username*"
        case uri
        case response
        case cnonce
        case nc
        case nextnonce
        case rspauth
    }
}
