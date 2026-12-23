internal import Byte

extension IETF.RFC.`7616`.Digest.Field {

    struct Entry {
        let scheme: IETF.RFC.`9110`.Authentication.Scheme
        var parameters: [IETF.RFC.`9110`.Parameter] = []
    }
}
